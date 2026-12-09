"""Catalog-wide guard against options that are advertised but never consumed."""

import ast
from functools import partial
from pathlib import Path
from unittest.mock import MagicMock

import purplesploit

from purplesploit.core.framework import Framework
from purplesploit.core.module import BaseModule
from purplesploit.modules.crack.hashcat import HashcatModule
from purplesploit.modules.network.nxc_ldap import NXCLDAPModule
from purplesploit.modules.network.nxc_smb import NXCSMBModule
from purplesploit.modules.recon.nuclei import NucleiModule
from purplesploit.modules.web.feroxbuster import FeroxbusterModule
from purplesploit.modules.web.sqlmap import SQLMapModule


_PACKAGE_ROOT = Path(purplesploit.__file__).parent
_DECLARATION_MEMBERS = {
    "_init_options",
    "_init_parameters",
    "custom_parameters",
    "parameter_profiles",
}
_DELEGATED_CONSUMERS = {
    # deploy_over_ssh reads SSH_KEY from the module passed to it.  Listing the
    # helper here makes that cross-function ownership explicit without treating
    # every string elsewhere in the helper module as a consumption.
    "deploy_over_ssh": {"SSH_KEY"},
}


def _class_node(cls):
    parts = cls.__module__.split(".")
    if not parts or parts[0] != "purplesploit":
        return None
    path = _PACKAGE_ROOT.joinpath(*parts[1:]).with_suffix(".py")
    if not path.is_file():
        return None
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return next(
        (node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == cls.__name__),
        None,
    )


def _assignment_name(node):
    if isinstance(node, ast.Assign):
        return next((target.id for target in node.targets if isinstance(target, ast.Name)), None)
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id
    return None


def _is_declaration(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return node.name in _DECLARATION_MEMBERS
    return _assignment_name(node) in _DECLARATION_MEMBERS


def _without_docstring(node):
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return node
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        if isinstance(body[0].value.value, str):
            body = body[1:]
    return ast.Module(body=body, type_ignores=[])


def _strings(node):
    return {
        child.value
        for child in ast.walk(node)
        if isinstance(child, ast.Constant) and isinstance(child.value, str)
    }


def _consumed_options(cls):
    consumed = set()
    for base in cls.__mro__:
        if base in {object, BaseModule}:
            continue
        node = _class_node(base)
        if node is None:
            continue
        for member in node.body:
            if _is_declaration(member):
                continue
            semantic_member = _without_docstring(member)
            consumed.update(_strings(semantic_member))
            names = {
                child.id for child in ast.walk(semantic_member) if isinstance(child, ast.Name)
            }
            for helper, options in _DELEGATED_CONSUMERS.items():
                if helper in names:
                    consumed.update(options)
    return consumed


def _method_nodes(cls):
    methods = {}
    for base in cls.__mro__:
        node = _class_node(base)
        if node is None:
            continue
        for member in node.body:
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                methods.setdefault(member.name, []).append(member)
    return methods


def _operation_consumed_options(cls, handler, declared_options):
    if isinstance(handler, partial):
        handler = handler.func
    handler_name = handler if isinstance(handler, str) else getattr(handler, "__name__", "")
    methods = _method_nodes(cls)
    pending = [handler_name]
    visited = set()
    consumed = set()
    while pending:
        method_name = pending.pop()
        if method_name in visited:
            continue
        visited.add(method_name)
        for node in methods.get(method_name, ()):
            consumed.update(_strings(node) & declared_options)
            for call in (child for child in ast.walk(node) if isinstance(child, ast.Call)):
                called_name = None
                if isinstance(call.func, ast.Attribute):
                    if isinstance(call.func.value, ast.Name) and call.func.value.id == "self":
                        called_name = call.func.attr
                    elif (
                        isinstance(call.func.value, ast.Call)
                        and isinstance(call.func.value.func, ast.Name)
                        and call.func.value.func.id == "super"
                    ):
                        called_name = call.func.attr
                elif isinstance(call.func, ast.Name):
                    called_name = call.func.id
                if called_name in methods:
                    pending.append(called_name)
                consumed.update(_DELEGATED_CONSUMERS.get(called_name, ()))
    return consumed


def test_every_discovered_option_has_a_consumer(tmp_path):
    """Fail when a module exposes an option no handler, command, or manifest reads.

    BaseModule's legacy network fields are deliberately not treated as consumed
    merely because generic context code knows their names: if a concrete module
    exposes one, that module or one of its real execution mixins must read it.
    """
    framework = Framework(
        db_path=str(tmp_path / "options.db"),
        plugins_dir=tmp_path / "plugins",
        plugin_config_dir=tmp_path / "plugin-config",
    )
    try:
        discovered = framework.discover_modules()
        errors = [entry for entry in framework.log_messages if entry["level"] == "warning"]
        assert discovered == 49, errors
        unused = {}
        for module_path, metadata in sorted(framework.modules.items()):
            module = metadata.instance(framework)
            consumed = _consumed_options(type(module))
            missing = [option for option in module.options if option not in consumed]
            if missing:
                unused[module_path] = missing
        assert unused == {}
    finally:
        framework.database.close()


def test_every_operation_declares_only_reachable_options(tmp_path):
    """Operation schemas are explicit deny-by-default handler contracts."""
    framework = Framework(
        db_path=str(tmp_path / "operation-options.db"),
        plugins_dir=tmp_path / "plugins",
        plugin_config_dir=tmp_path / "plugin-config",
    )
    try:
        assert framework.discover_modules() == 49
        missing_contracts = []
        unreachable = {}
        for module_path, metadata in sorted(framework.modules.items()):
            module = metadata.instance(framework)
            for operation in module.get_operations():
                if "optional" not in operation:
                    missing_contracts.append((module_path, operation.get("name")))
            for operation in module.get_operation_manifest():
                required = set(operation.get("requires", ()))
                optional = set(operation.get("optional", ()))
                assert not required & optional, (module_path, operation["id"])
                declared = required | optional
                assert declared <= set(module.options), (module_path, operation["id"])
                consumed = _operation_consumed_options(
                    type(module), operation.get("handler"), set(module.options),
                )
                extra = sorted(declared - consumed)
                if extra:
                    unreachable[(module_path, operation["id"])] = extra
        assert missing_contracts == []
        assert unreachable == {}
    finally:
        framework.database.close()


def test_hashcat_does_not_advertise_irrelevant_network_options(mock_framework_minimal):
    module = HashcatModule(mock_framework_minimal)
    assert {"RHOST", "RPORT", "URL"}.isdisjoint(module.options)


def test_nxc_uses_protocol_port_options(mock_framework_minimal):
    ldap = NXCLDAPModule(mock_framework_minimal)
    ldap.set_option("RHOST", "192.0.2.10")
    ldap.set_option("RPORT", "1389")
    ldap.execute_command = MagicMock(return_value={"success": True, "stdout": ""})
    ldap._run_nxc("ldap", authenticate=False)
    assert ldap.execute_command.call_args.args[0] == [
        "nxc", "ldap", "192.0.2.10", "--port", "1389",
    ]

    smb = NXCSMBModule(mock_framework_minimal)
    smb.set_option("RHOST", "192.0.2.11")
    smb.set_option("SMB_PORT", "1445")
    smb.execute_command = MagicMock(return_value={"success": True, "stdout": ""})
    smb._run_nxc("smb", authenticate=False)
    assert smb.execute_command.call_args.args[0] == [
        "nxc", "smb", "192.0.2.11", "--port", "1445",
    ]


def test_nxc_explicit_port_switch_wins_over_option(mock_framework_minimal):
    module = NXCLDAPModule(mock_framework_minimal)
    module.set_option("RHOST", "192.0.2.12")
    module.set_option("RPORT", "1389")
    module.execute_command = MagicMock(return_value={"success": True, "stdout": ""})
    module._run_nxc("ldap", ["--port", "1636"], authenticate=False)
    assert module.execute_command.call_args.args[0].count("--port") == 1
    assert module.execute_command.call_args.args[0][-2:] == ["--port", "1636"]


def test_sqlmap_batch_option_controls_argv(mock_framework_minimal):
    module = SQLMapModule(mock_framework_minimal)
    module.set_option("URL", "https://example.test/?id=1")
    module.set_option("BATCH", "false")
    assert "--batch" not in module.build_argv()
    module.set_option("BATCH", "true")
    assert "--batch" in module.build_argv()


def test_nuclei_only_advertises_its_structured_output_control(mock_framework_minimal):
    module = NucleiModule(mock_framework_minimal)
    assert "OUTPUT_FORMAT" not in module.options
    assert "JSON_FLAG" in module.options


def test_feroxbuster_consumes_shared_request_options(mock_framework_minimal):
    module = FeroxbusterModule(mock_framework_minimal)
    module.set_option("URL", "https://example.test")
    module.set_option("HEADERS", "Authorization: Bearer fixture")
    module.set_option("COOKIES", "session=fixture")
    module.set_option("USER_AGENT", "PurpleSploit-Test")
    argv = module.build_argv()
    assert argv[argv.index("-H") + 1] == "Authorization: Bearer fixture"
    assert argv[argv.index("-b") + 1] == "session=fixture"
    assert argv[argv.index("-a") + 1] == "PurpleSploit-Test"

"""Unified CLI registry commands over the same broker used by TUI and web."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from getpass import GetPassWarning, getpass
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import warnings

from purplesploit.registry import Runtime, build_registry
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.credentials import CredentialResolver
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import AuthorizedLabProvider, SubprocessRunner


@contextmanager
def _public_output_only():
    # Same boundary as RegistryConsole, without importing optional TUI packages.
    with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
        yield


def _secret(prompt):
    # Match RegistryConsole: never accept getpass's echoing fallback.
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse errors can echo arbitrary argv, including credential values.
        super().error("invalid registry arguments; use --help for syntax")


def _context_flags(parser):
    parser.add_argument("--domain")
    parser.add_argument("--dc-ip")
    parser.add_argument("--kdc-host")
    parser.add_argument("--dns-server")
    parser.add_argument("--user")
    secrets = parser.add_mutually_exclusive_group()
    secrets.add_argument("--password", nargs="?", const=True,
                         help="password; omit the value for hidden input")
    secrets.add_argument("--hash", nargs="?", const=True,
                         help="NTLM hash; omit the value for hidden input")
    secrets.add_argument("--aes-key", nargs="?", const=True,
                         help="AES key; omit the value for hidden input")
    parser.add_argument("--as-cred", metavar="SELECTOR",
                        help="stored principal, principal@domain, or zero-based index")
    parser.add_argument("--target", help="finding host, module host/URL, or provider scope")
    parser.add_argument("--output", default="./validation-run")
    parser.add_argument("--cred-store-dir")
    parser.add_argument("--cred-store-file")
    parser.add_argument("--unauthorized", action="store_true",
                        help="mark the scope unauthorized (authorizer denies execution)")
    parser.add_argument("--timeout", type=int, default=300)


def _parser():
    parser = _Parser(prog="purplesploit-cli registry",
                     description="Discover and execute the shared capability registry.")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="catalog grouped by surface and category")
    listing.add_argument("--surface", choices=["technique", "module", "aranum"])
    listing.add_argument("--category")
    explain = commands.add_parser("explain", help="metadata, bound schema, and operator guide")
    explain.add_argument("id")
    _context_flags(explain)
    run = commands.add_parser("run", help="execute through the shared broker; public JSON only")
    run.add_argument("id")
    _context_flags(run)
    run.add_argument("--param", action="append", default=[], metavar="KEY=VALUE",
                     help="bound capability parameter (repeatable)")
    run.add_argument("--prompt", action="store_true",
                     help="prompt for remaining bound parameters; secrets use hidden input")
    run.add_argument("--yes", action="store_true", help="use defaults without prompting")
    run.add_argument("--allow-destructive", "--confirm-destructive", action="store_true",
                     help="explicitly confirm mutating/destructive execution for this run")
    run.add_argument("--engagement-id")
    run.add_argument("--approval-id")
    return parser


def _build(cap_id=None):
    framework = None
    if cap_id is None or cap_id.startswith("module/"):
        from purplesploit.core.framework import Framework

        framework = Framework()
    registry = build_registry(framework, include_aranum=True, include_fleet=True,
                              include_secrets_scan=True)
    # Match the web composition root's opt-in policy enforcement. An empty
    # enforced policy fails closed; the broker owns all authorization decisions.
    policy = None
    if os.getenv("PURPLESPLOIT_ENFORCE_POLICY", "").strip().lower() in {"1", "true", "yes", "on"}:
        from purplesploit.core.policy import PolicyEngine

        policy = PolicyEngine()
    return ExecutionBroker(registry, policy=policy), framework


def _invocation(args, spec, framework):
    output = Path(args.output)
    store_config = SimpleNamespace(output_dir=output, cred_store_dir=args.cred_store_dir,
                                   cred_store_file=args.cred_store_file)
    config = None
    if spec["surface_kind"] == "technique":
        # Explain can bind an illustrative form without requiring a live scope.
        if args.command == "run" and (not args.domain or not args.dc_ip):
            raise ValueError("validation_scope_required")
        config = ValidationConfig(
            domain=args.domain or "example.test", dc_ip=args.dc_ip or "<dc-ip>",
            kdc_host=args.kdc_host, dns_server=args.dns_server,
            output_dir=output, cred_store_dir=args.cred_store_dir,
            cred_store_file=args.cred_store_file, tool_timeout_s=args.timeout,
            authorized=not args.unauthorized)
    with _public_output_only():
        resolver = CredentialResolver.from_config(config or store_config)
    if args.as_cred:
        if any(value is not None for value in (args.user, args.password, args.hash, args.aes_key)):
            raise ValueError("conflicting_credential_selection")
        selection = {"selector": args.as_cred}
    else:
        selection = {"username": args.user, "domain": args.domain, "dc_ip": args.dc_ip}
        for flag, key in (("password", "password"), ("hash", "nt_hash"), ("aes_key", "aes_key")):
            value = getattr(args, flag)
            if value is True:
                value = _secret("Credential secret (hidden): ")
                if not value:
                    raise ValueError("credential_secret_required")
            selection[key] = value
    # Keep resolver/provider diagnostics out of the command's public stream.
    with _public_output_only():
        resolved = resolver.resolve(selection)
    runtime = Runtime(framework=framework, validation_config=config, output_dir=output,
                      command_runner=SubprocessRunner(default_timeout=args.timeout),
                      authorizer=AuthorizedLabProvider(not args.unauthorized))
    target = args.target
    if target and spec["surface_kind"] == "module":
        target = {"type": "web" if "://" in target else "network",
                  "url" if "://" in target else "ip": target}
    return runtime, target, resolved.credential_ref if resolved else None


def _inputs(args, form):
    inputs = {}
    for item in args.param:
        key, separator, value = item.partition("=")
        if not separator or not key.strip():
            raise ValueError("invalid_parameter_assignment")
        inputs[key.strip()] = value
    if args.prompt and not args.yes:
        for param in form["params"]:
            name = param["name"]
            if name in inputs:
                continue
            # Prompts go to stderr so stdout remains one public result object.
            if param["secret"]:
                value = _secret(f"{name} (hidden; Enter keeps binding): ")
            else:
                print(f"{name} ({param['kind']}): {param['description']}", file=sys.stderr)
                if param.get("choices") is not None:
                    print("Choices: " + ", ".join(map(str, param["choices"])), file=sys.stderr)
                default = param.get("default")
                suffix = f" [{default}]" if default is not None else ""
                print(f"{name}{suffix}: ", end="", file=sys.stderr, flush=True)
                value = input()
            if value != "":
                inputs[name] = value
    # Defaults, types, required fields, and unknown keys are validated by the
    # broker's fresh preparation, not a second CLI-owned schema implementation.
    return inputs


def _operator_doc(spec):
    # Keep the validation surface's guide aliases rather than copying them.
    from purplesploit.validation.technique_help import _DOC_ALIASES

    name = spec["id"].rsplit("/", 1)[-1]
    name = _DOC_ALIASES.get(name, name)
    if spec["id"] == "aranum/fleet-privesc":
        name = "FLEET-PRIVESC"
    relative = Path("docs") / f"{name}-OPERATOR.md"
    if (Path(__file__).resolve().parents[2] / relative).is_file():
        return relative.as_posix()
    return None


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        with _public_output_only():
            broker, framework = _build(getattr(args, "id", None))
            if args.command == "list":
                catalog = broker.catalog(args.surface)
            else:
                spec = broker.describe(args.id)
        if args.command == "list":
            catalog = [s for s in catalog if args.category is None or s["category"] == args.category]
            for surface, category in sorted({(s["surface_kind"], s["category"]) for s in catalog}):
                print(f"{surface} / {category}")
                for spec in sorted(catalog, key=lambda s: s["id"]):
                    if (spec["surface_kind"], spec["category"]) == (surface, category):
                        print(f"  {spec['id']}  {spec['name']}  [{spec['execution_mode']}]")
            if not catalog:
                print("No registry capabilities")
            return 0
        runtime, target, credential = _invocation(args, spec, framework)
        with _public_output_only():
            form = broker.form(args.id, runtime, target, credential)
        if args.command == "explain":
            print(json.dumps({**spec, "bound_schema": form, "operator_doc": _operator_doc(spec),
                              "binding": "Illustrative defaults when scope is omitted; run binds a fresh schema."}, indent=2))
            return 0
        inputs = _inputs(args, form)
        with _public_output_only():
            result = broker.run(args.id, runtime, target_or_finding=target,
                                credential_ref=credential, inputs=inputs,
                                engagement_id=args.engagement_id, approval_id=args.approval_id,
                                confirm_destructive=args.allow_destructive)
        try:
            print(json.dumps(result.to_dict(), indent=2))
            return 0 if result.status == "complete" else 1
        finally:
            with _public_output_only():
                broker.release(result.job_id)
    except (EOFError, KeyboardInterrupt):
        print("Registry command cancelled", file=sys.stderr)
        return 130
    except Exception:
        # Neither provider failures nor invalid inputs may echo secret values.
        print("Registry command failed; check capability ID, scope, credential selection, and inputs", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

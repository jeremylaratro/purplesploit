"""Capability parity across the three operator surfaces.

Every capability must be reachable identically from the web portal/API, the CLI,
and the TUI, and all three must build their registry through the SINGLE shared
factory (``build_full_registry``) over one ``ExecutionBroker`` -- no surface may
hand-pick ``include_*`` flags and silently drop a capability the others expose.
This test is the regression guard for that contract (the SECRETS-SCAN web/TUI gap
that used to exist).
"""
from __future__ import annotations

import contextlib
import inspect
import io
import os

import pytest
from fastapi.testclient import TestClient

from purplesploit.core.framework import Framework
from purplesploit.registry import build_full_registry

# Capabilities that MUST appear on every surface -- the integrations that were
# previously dropped by surfaces that hand-picked include flags.
INTEGRATION_CAPS = (
    "aranum/network-enum",
    "aranum/privesc-enum",
    "aranum/fleet-privesc",
    "validation/SECRETS-SCAN",
    "module/network/nxc_smb#list-shares",
    "module/recon/nmap#fast-scan",
)


@pytest.fixture
def shared_ids():
    return set(build_full_registry(Framework()).ids())


def test_shared_factory_includes_every_integration(shared_ids):
    for cap in INTEGRATION_CAPS:
        assert cap in shared_ids, cap
    assert "module/smb/_compat" not in shared_ids


def test_registry_includes_every_normalized_module_operation():
    framework = Framework()
    registry = build_full_registry(framework)
    expected = set()
    for path, metadata in framework.modules.items():
        for operation in metadata.instance(framework).get_operation_manifest():
            expected.add(f"module/{path}#{operation['id']}")
    assert expected
    assert expected <= set(registry.ids())


def test_web_registry_exposes_the_full_shared_set(monkeypatch, shared_ids):
    monkeypatch.delenv("PURPLESPLOIT_API_TOKEN", raising=False)
    from purplesploit.services.server import build_application
    client = TestClient(build_application(insecure=True), raise_server_exceptions=False)
    body = client.get("/api/v1/registry/capabilities")
    assert body.status_code == 200
    web_ids = {entry["id"] for entry in body.json()["capabilities"]}
    assert web_ids == shared_ids
    for cap in INTEGRATION_CAPS:
        assert cap in web_ids, f"web is missing {cap}"


def test_cli_registry_list_exposes_the_full_shared_set(shared_ids):
    from purplesploit import registry_cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        registry_cli.main(["list"])
    out = buf.getvalue()
    missing = sorted(cap for cap in shared_ids if cap not in out)
    assert not missing, f"cli registry list is missing: {missing[:10]}"
    for cap in INTEGRATION_CAPS:
        assert cap in out, f"cli is missing {cap}"


def test_all_surfaces_build_through_the_shared_factory():
    # Source-level guard: every registry-building surface -- web, CLI, TUI, and the
    # registry diagnostic CLI -- must construct via build_full_registry, and none may
    # call build_registry with hand-picked include flags (which is how surfaces
    # diverged before, dropping SECRETS-SCAN from web/TUI).
    import purplesploit.services.server as web
    import purplesploit.registry_cli as cli
    import purplesploit.ui.registry_commands as tui
    import purplesploit.registry.cli as diag_cli
    for module in (web, cli, tui, diag_cli):
        src = inspect.getsource(module)
        assert "build_full_registry" in src, f"{module.__name__} does not use the shared factory"
        assert "include_aranum" not in src and "include_secrets_scan" not in src, (
            f"{module.__name__} hand-picks include flags instead of the shared factory"
        )


def test_registry_diagnostic_cli_can_describe_every_integration(capsys):
    # The `python -m purplesploit.registry.cli` diagnostic surface must resolve the
    # integration capabilities too (regression: it used to raise CapabilityNotFound).
    from purplesploit.registry import cli as diag_cli
    for cap in INTEGRATION_CAPS:
        assert diag_cli.main(["describe", cap]) == 0
        assert cap in capsys.readouterr().out


def test_insecure_mode_disables_cors(monkeypatch):
    # Owner directive: insecure mode disables CORS entirely -- reflect any Origin,
    # allow credentials, and answer preflight -- so a browser on any origin works.
    monkeypatch.delenv("PURPLESPLOIT_API_TOKEN", raising=False)
    from purplesploit.services.server import build_application
    client = TestClient(build_application(insecure=True), raise_server_exceptions=False)
    foreign = "http://some.other.host:9999"
    r = client.get("/api/v1/capabilities", headers={"Origin": foreign})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == foreign
    assert r.headers.get("access-control-allow-credentials") == "true"
    pre = client.options("/api/v1/registry/run", headers={
        "Origin": foreign,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    })
    assert pre.status_code in (200, 204)
    assert pre.headers.get("access-control-allow-origin") == foreign


def test_secure_mode_does_not_add_permissive_cors(monkeypatch):
    # Secure mode keeps the strict Origin guard -- no wildcard CORS reflection.
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", "a" * 20)
    from purplesploit.services.server import build_application
    client = TestClient(build_application(insecure=False), raise_server_exceptions=False)
    r = client.get("/api/v1/capabilities", headers={"Origin": "http://some.other.host:9999"})
    assert r.status_code in (401, 403)
    assert r.headers.get("access-control-allow-origin") in (None, "")

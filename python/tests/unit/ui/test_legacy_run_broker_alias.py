"""The historical ``use; run|exploit`` workflow is a broker alias."""
from __future__ import annotations

from io import StringIO
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from purplesploit.core.framework import Framework
from purplesploit.registry import CapabilityRegistry, build_full_registry
from purplesploit.services.broker import ExecutionBroker, PublicJobResult
from purplesploit.ui.commands import CommandHandler
from purplesploit.ui.registry_commands import RegistryConsole


@pytest.fixture
def legacy_console(tmp_path):
    framework = Framework(
        db_path=str(tmp_path / "framework.db"),
        plugins_dir=tmp_path / "plugins",
        plugin_config_dir=tmp_path / "plugin-state",
    )
    framework.discover_modules()
    framework.session.targets.add({
        "type": "network", "name": "lab-rdp", "ip": "192.0.2.40",
    })
    framework.session.targets.set_current("lab-rdp")
    framework.session.credentials.add({
        "name": "alice", "username": "alice", "password": "fixture-password",
        "domain": "LAB",
    })
    framework.session.credentials.set_current("alice")
    with patch("purplesploit.ui.commands.InteractiveSelector"):
        handler = CommandHandler(framework)
    output = StringIO()
    handler.display.console = Console(file=output, width=160, color_system=None)
    assert handler.cmd_use(["network/nxc_rdp"])
    broker = ExecutionBroker(build_full_registry(framework))
    handler._registry_console = RegistryConsole(
        framework, handler.display, broker=broker,
    )
    yield handler, framework, broker, output
    broker.release_all()
    framework.cleanup()


@pytest.mark.parametrize("command", [
    "run Test Authentication",
    "exploit Test Authentication",
])
def test_real_discovered_module_delegates_without_direct_command_dispatch(
        legacy_console, monkeypatch, command):
    handler, framework, broker, _ = legacy_console
    public = PublicJobResult(
        "module/network/nxc_rdp#test-auth", "module", "success", "broker-job",
        {"capability_id": "module/network/nxc_rdp#test-auth", "success": True,
         "outcome": "success", "exit_code": 0},
    )
    broker_run = MagicMock(return_value=public)
    monkeypatch.setattr(broker, "run", broker_run)
    release = MagicMock(wraps=broker.release)
    monkeypatch.setattr(broker, "release", release)
    direct_module = MagicMock(side_effect=AssertionError("direct module bypass"))
    direct_operation = MagicMock(side_effect=AssertionError("direct operation bypass"))
    monkeypatch.setattr(framework, "run_module", direct_module)
    monkeypatch.setattr(framework, "run_operation", direct_operation)

    with patch("purplesploit.ui.registry_commands._prompt", return_value="yes"):
        assert handler.execute(command)

    broker_run.assert_called_once()
    call = broker_run.call_args
    assert call.args[0] == "module/network/nxc_rdp#test-auth"
    assert call.kwargs["target_or_finding"]["type"] == "network"
    assert call.kwargs["target_or_finding"]["ip"] == "192.0.2.40"
    assert call.kwargs["credential_ref"]["username"] == "alice"
    assert call.kwargs["credential_ref"]["password"] == "fixture-password"
    assert call.kwargs["confirm_destructive"] is True
    direct_module.assert_not_called()
    direct_operation.assert_not_called()
    release.assert_called_once_with("broker-job")


def test_unconfirmed_legacy_run_is_denied_before_module_execution(
        legacy_console, monkeypatch):
    handler, _, broker, output = legacy_console
    monkeypatch.setattr(
        "subprocess.run",
        lambda *args, **kwargs: pytest.fail("unconfirmed module executed"),
    )
    with patch("purplesploit.ui.registry_commands._prompt", return_value="no"):
        assert handler.execute("run Test Authentication")

    assert "destructive_unconfirmed" in output.getvalue()
    assert broker.tracked_ids() == []


def test_discovered_module_missing_from_registry_fails_closed_without_fallback(
        legacy_console, monkeypatch):
    handler, framework, _, output = legacy_console
    handler._registry_console.broker = ExecutionBroker(CapabilityRegistry())
    direct_module = MagicMock(side_effect=AssertionError("direct module bypass"))
    direct_operation = MagicMock(side_effect=AssertionError("direct operation bypass"))
    monkeypatch.setattr(framework, "run_module", direct_module)
    monkeypatch.setattr(framework, "run_operation", direct_operation)

    assert handler.execute("run Test Authentication")

    assert "capability_registry_incomplete" in output.getvalue()
    direct_module.assert_not_called()
    direct_operation.assert_not_called()


def test_selected_nmap_background_option_reaches_shared_broker(
        legacy_console, monkeypatch):
    handler, framework, broker, _ = legacy_console
    assert handler.cmd_use(["recon/nmap"])
    assert framework.session.current_module.get_option("BACKGROUND") == "true"
    public = PublicJobResult(
        "module/recon/nmap#fast-scan", "module", "running", "nmap-job",
        {"capability_id": "module/recon/nmap#fast-scan", "success": True,
         "outcome": "running", "exit_code": None},
    )
    broker_run = MagicMock(return_value=public)
    monkeypatch.setattr(broker, "run", broker_run)
    release = MagicMock(wraps=broker.release)
    monkeypatch.setattr(broker, "release", release)
    direct_module = MagicMock(side_effect=AssertionError("direct module bypass"))
    direct_operation = MagicMock(side_effect=AssertionError("direct operation bypass"))
    monkeypatch.setattr(framework, "run_module", direct_module)
    monkeypatch.setattr(framework, "run_operation", direct_operation)

    assert handler.execute("run Fast Scan")

    broker_run.assert_called_once()
    call = broker_run.call_args
    assert call.args[0] == "module/recon/nmap#fast-scan"
    assert call.kwargs["inputs"]["BACKGROUND"] == "true"
    direct_module.assert_not_called()
    direct_operation.assert_not_called()
    release.assert_called_once_with("nmap-job")

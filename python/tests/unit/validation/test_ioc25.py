"""Keep the first operational-capability tranche exact and honest."""
import json
import os
from contextlib import nullcontext

from purplesploit.capabilities.ioc import ioc25_manifest, ioc25_status
from purplesploit.validation.cli import main
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import REGISTRY
from purplesploit.validation.identity import resolve_credential
from purplesploit.validation.orchestrator import ValidationOrchestrator


def test_ioc25_is_25_distinct_techniques_with_smb_and_nfs():
    rows = ioc25_manifest()["techniques"]
    assert len(rows) == len({row["id"] for row in rows}) == 25
    assert {row["id"] for row in rows if row["id"] not in REGISTRY} == set()
    assert next(row for row in rows if row["id"] == "SHARE-LOOT")["required_variants"] == ["smb", "nfs"]


def test_ioc_status_does_not_confuse_recipe_with_gate_completion():
    status = ioc25_status()
    assert status["registered"] == 25
    assert status["recipe_verified"] == sum(
        bool(REGISTRY[row["id"]].verified_recipe)
        for row in ioc25_manifest()["techniques"] if row["id"] in REGISTRY
    )
    assert status["gate"] == "open"
    assert status["ioc_certified"] == 0
    assert all(not row["ioc_certified"] for row in status["techniques"])


def test_ioc_command_needs_no_target_or_credentials(capsys):
    assert main(["ioc"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["selected"] == 25
    assert output["gate"] == "open"


def test_relay_method_and_callback_are_public_scan_selectors(tmp_path, monkeypatch, capsys):
    captured = {}

    def discover(self, hosts, **kwargs):
        captured.update(kwargs)
        return {"proposals": [], "score": {}, "exploited": []}

    monkeypatch.setattr(ValidationOrchestrator, "discover", discover)
    assert main(["discover", "--domain", "example.test", "--dc-ip", "192.0.2.10",
                 "--output", str(tmp_path), "--param", "ESC8.method=petitpotam",
                 "--param", "ESC8.listener_host=192.0.2.20"]) == 0
    capsys.readouterr()
    assert captured["params"]["ESC8"] == {
        "method": "petitpotam", "listener_host": "192.0.2.20"}


def test_operator_can_add_private_starting_credential_without_secret_in_output(
        tmp_path, capsys, monkeypatch):
    import builtins
    import getpass

    actual_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda path, *args, **kwargs:
                        nullcontext(object()) if path == "/dev/tty" else
                        actual_open(path, *args, **kwargs))
    monkeypatch.setattr(getpass, "getpass", lambda *args, **kwargs: "private-value")
    assert main(["creds", "add", "--output", str(tmp_path), "--domain", "example.test",
                 "--user", "analyst", "--type", "password"]) == 0
    output = capsys.readouterr().out
    assert "private-value" not in output
    assert json.loads(output)["added"]
    store = CredentialStore(tmp_path / "cred-store" / "creds.json")
    assert resolve_credential(store, "analyst@example.test")["value"] == "private-value"
    assert os.stat(store.path).st_mode & 0o777 == 0o600


def test_operator_hash_entry_rejects_invalid_material_without_echo(
        tmp_path, capsys, monkeypatch):
    import builtins
    import getpass

    actual_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda path, *args, **kwargs:
                        nullcontext(object()) if path == "/dev/tty" else
                        actual_open(path, *args, **kwargs))
    monkeypatch.setattr(getpass, "getpass", lambda *args, **kwargs: "invalid-secret")
    assert main(["creds", "add", "--output", str(tmp_path), "--domain", "example.test",
                 "--user", "analyst", "--type", "nthash"]) == 2
    assert "invalid-secret" not in capsys.readouterr().out
    assert not (tmp_path / "cred-store" / "creds.json").exists()


def test_operator_credential_prompt_rejects_terminal_controls(tmp_path, capsys):
    assert main(["creds", "add", "--output", str(tmp_path), "--domain", "example.test",
                 "--user", "bad\x1b[2Jname"]) == 2
    assert "\x1b" not in capsys.readouterr().out

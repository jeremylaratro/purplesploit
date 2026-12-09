"""Phase 2: private session persistence and real CLI dispatch with fake tools."""
from __future__ import annotations

import base64
import json
import os
import stat
from dataclasses import replace

import pytest

from purplesploit.validation import cli, credential_store, discovery, engine, states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore, FrameworkCredentialStore
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, Capability, Credential, ExecutorContext, SecretReveal,
    CAP_AES_KEY, CAP_CCACHE, CAP_NT_HASH, CAP_PASSWORD, CAP_PFX, CAP_PRINCIPAL,
)
from purplesploit.validation.inputs import finding_from_inputs
from purplesploit.validation.probes import ProbeResult

from .test_show_flag import _Runner, TARGETS, _args, dispatch


SENTINEL = "STORED_ONLY_SENTINEL!"


def _credential(**overrides):
    cap = Credential(states.cred_for("svc_sql"), CAP_PASSWORD, SENTINEL, "svc_sql",
                     domain="example.test", secret_type="password", source_technique="SHARE-LOOT")
    return replace(cap, **overrides)


def _store(output):
    return CredentialStore.from_config(ValidationConfig("example.test", "192.0.2.1", output_dir=output))


def _legacy_store_args(output) -> list[str]:
    """Select the per-test JSON backend explicitly; production defaults canonical."""
    return ["--cred-store-file", str(_store(output).path)]


def test_store_load_upsert_dedup_and_clear(tmp_path):
    store = _store(tmp_path)
    assert store.load() == store.list() == []
    assert not store.path.exists()
    store.upsert([_credential()])
    original, = store.load()
    assert set(original) == {"principal", "domain", "is_machine", "auth_usable", "secret_type",
                             "source_technique", "value", "first_seen", "auth_scope", "auth_host",
                             "auth_service"}
    assert original["value"] == SENTINEL
    # A fresh instance reads the same session, preserving the original timestamp.
    store = CredentialStore(store.path)
    store.upsert([_credential(value="ROTATED!", source_technique="LAPS")])
    updated, = store.load()
    assert updated == {**original, "value": "ROTATED!", "source_technique": "LAPS"}
    store.upsert([_credential(principal="DC$", is_machine=True),
                  _credential(domain="other.test"),
                  _credential(channel=CAP_NT_HASH, secret_type="nthash")])
    assert len(store.load()) == 4
    assert any(e["is_machine"] for e in store.load())
    store.clear()
    assert CredentialStore(store.path).load() == []


def test_framework_store_is_one_physical_inventory_for_all_materials(tmp_path):
    from purplesploit.core.framework import Framework
    from purplesploit.validation.identity import resolve_credential

    framework = Framework(
        db_path=str(tmp_path / "framework.db"),
        plugins_dir=tmp_path / "plugins",
        plugin_config_dir=tmp_path / "plugin-state",
    )
    framework.add_credential(
        "operator", password="initial", domain="lab.test", dcip="192.0.2.10",
        dns="192.0.2.11", name="lab operator", scope="domain",
    )
    row = framework.database.get_credentials()[0]
    store = FrameworkCredentialStore(framework.database)
    store.upsert([
        _credential(principal="operator", domain="lab.test", value="rotated"),
        _credential(principal="operator", domain="lab.test", channel=CAP_NT_HASH,
                    secret_type="nthash", value="a" * 32),
        _credential(principal="operator", domain="lab.test", channel=CAP_AES_KEY,
                    secret_type="aeskey", value="b" * 32),
    ])

    refreshed = framework.database.get_credentials()
    assert len(refreshed) == 1
    assert refreshed[0]["password"] == "rotated"
    assert refreshed[0]["hash"] == "a" * 32
    assert refreshed[0]["metadata"]["validation_materials"][0]["value"] == "b" * 32
    assert {entry["secret_type"] for entry in store.load()} == {
        "password", "nthash", "aeskey",
    }
    selected = resolve_credential(store, f'{row["account_ref"]}#password')
    assert selected["value"] == "rotated"
    assert selected["dc_ip"] == "192.0.2.10"
    assert selected["dns_server"] == "192.0.2.11"
    assert all("value" not in entry for entry in store.list())


def test_framework_store_normalizes_and_folds_qualified_principals(tmp_path):
    from purplesploit.core.framework import Framework

    framework = Framework(
        db_path=str(tmp_path / "framework.db"),
        plugins_dir=tmp_path / "plugins",
        plugin_config_dir=tmp_path / "plugin-state",
    )
    framework.add_credential(
        "sql_svc", hash_value="a" * 32, domain="essos.local",
        name="sql_svc", scope="domain",
    )
    canonical_ref = framework.database.get_credentials()[0]["account_ref"]
    framework.add_credential(
        "ESSOS\\sql_svc", password="service-password", domain="ESSOS",
        name="ESSOS\\sql_svc", scope="domain",
    )

    store = FrameworkCredentialStore(framework.database)
    row, = framework.database.get_credentials()
    assert row["account_ref"] == canonical_ref
    assert row["username"] == row["name"] == "sql_svc"
    assert row["domain"] == "essos.local"
    assert row["password"] == "service-password"
    assert row["hash"] == "a" * 32

    store.upsert([_credential(
        principal="ESSOS\\sql_svc", domain="essos.local", value="rotated",
    )])
    row, = framework.database.get_credentials()
    assert row["username"] == "sql_svc"
    assert row["password"] == "rotated"
    assert {entry["principal"] for entry in store.load()} == {"sql_svc"}


def test_store_only_collects_secret_credentials(tmp_path):
    store = _store(tmp_path)
    store.upsert([Capability("legacy", CAP_PASSWORD, "IGNORE_ME"),
                  _credential(channel=CAP_PRINCIPAL)])
    assert not store.path.exists()


def test_location_only_secret_stored_but_cannot_be_used_for_auth(tmp_path):
    from purplesploit.validation.identity import CredentialScopeError, resolve_credential

    store = _store(tmp_path)
    store.upsert([_credential(principal="host/share/.env", auth_usable=False)])
    assert store.list()[0]["auth_usable"] is False
    with pytest.raises(CredentialScopeError, match="as_cred_unresolved_principal"):
        resolve_credential(store, "0")
    # Existing operator stores written before the flag also retain the boundary.
    old = store.load()
    old[0].pop("auth_usable")
    store._save(old)
    assert store.list()[0]["auth_usable"] is False
    with pytest.raises(CredentialScopeError, match="as_cred_unresolved_principal"):
        resolve_credential(store, "0")


def test_store_uses_exclusive_0600_creation_for_every_write(tmp_path, monkeypatch):
    store = _store(tmp_path)
    real_open = os.open
    writes = []

    def opened(path, flags, mode=0o777):
        writes.append((flags, mode))
        fd = real_open(path, flags, mode)
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
        return fd

    monkeypatch.setattr(credential_store.os, "open", opened)
    for action in (lambda: store.upsert([_credential()]),
                   lambda: store.upsert([_credential(value="UPDATED!")]), store.clear):
        action()
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert writes == [(os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)] * 3


def test_exclusive_collision_and_failed_write_preserve_existing_store(tmp_path, monkeypatch):
    store = _store(tmp_path)
    store.upsert([_credential()])
    original = store.path.read_bytes()
    monkeypatch.setattr(credential_store.secrets, "token_hex", lambda n: "collision")
    collision = store.path.with_name(f".{store.path.name}-collision")
    collision.write_text("do not overwrite")
    with pytest.raises(FileExistsError):
        store.upsert([_credential(value="NEW!")])
    assert collision.read_text() == "do not overwrite"
    assert store.path.read_bytes() == original
    collision.unlink()

    def failed(*args, **kwargs):
        raise OSError(SENTINEL)

    monkeypatch.setattr(credential_store.json, "dump", failed)
    with pytest.raises(OSError):
        store.upsert([_credential(value="NEW!")])
    assert store.path.read_bytes() == original
    assert not collision.exists()


@pytest.mark.parametrize("channel,kind", [(CAP_CCACHE, "ccache"), (CAP_PFX, "pfx")])
def test_file_credential_survives_snapshot_removal(tmp_path, channel, kind):
    snapshot = tmp_path / "snapshot"
    snapshot.write_bytes(b"private bearer material")
    store = _store(tmp_path)
    store.upsert([_credential(channel=channel, secret_type=kind, value=str(snapshot))])
    snapshot.unlink()
    entry, = CredentialStore(store.path).load()
    assert base64.b64decode(entry["value"]) == b"private bearer material"


@pytest.mark.parametrize("channel,kind", [(CAP_CCACHE, "ccache"), (CAP_PFX, "pfx")])
def test_creds_export_materializes_private_file_without_reveal(tmp_path, capsys, channel, kind):
    snapshot = tmp_path / "snapshot"
    snapshot.write_bytes(b"private bearer material")
    store = _store(tmp_path)
    store.upsert([_credential(channel=channel, secret_type=kind, value=str(snapshot))])
    snapshot.unlink()
    exported = tmp_path / f"retained.{kind}"
    assert cli.main(["creds", "export", "0", "--output", str(tmp_path),
                     "--file", str(exported)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report == {"exported": True, "file": str(exported),
                      "secret_type": kind, "principal": "svc_sql"}
    assert exported.read_bytes() == b"private bearer material"
    assert stat.S_IMODE(exported.stat().st_mode) == 0o600
    assert cli.main(["creds", "export", "0", "--output", str(tmp_path),
                     "--file", str(exported)]) == 2
    assert exported.read_bytes() == b"private bearer material"
    assert "private bearer material" not in capsys.readouterr().out


def test_creds_export_rejects_non_file_and_invalid_index(tmp_path, capsys):
    store = _store(tmp_path)
    store.upsert([_credential()])
    # index 0 exists but is a password (not exportable); 1/-1 are out of range.
    expected_reason = {"0": "not_exportable", "1": "invalid_index", "-1": "invalid_index"}
    for index in ("0", "1", "-1"):
        destination = tmp_path / f"out-{index}"
        assert cli.main(["creds", "export", index, "--output", str(tmp_path),
                         "--file", str(destination)]) == 2
        assert not destination.exists()
        assert json.loads(capsys.readouterr().out) == {        # OP-2: fixed non-secret category
            "errors": ["credential_store_error"], "reason": expected_reason[index]}


def test_store_config_paths_and_collection_defaults(tmp_path):
    cfg = ValidationConfig("example.test", "192.0.2.1", output_dir=tmp_path)
    assert cfg.collect_creds is True
    assert CredentialStore.from_config(cfg).path == tmp_path / "cred-store" / "creds.json"
    cfg.cred_store_dir = str(tmp_path / "engagement")
    assert CredentialStore.from_config(cfg).path == tmp_path / "engagement" / "creds.json"
    cfg.cred_store_file = str(tmp_path / "override.json")
    assert CredentialStore.from_config(cfg).path == tmp_path / "override.json"
    assert not {"cred_store_dir", "cred_store_file", "collect_creds"} & cfg.redacted().keys()


@pytest.mark.parametrize("show", [False, True])
def test_creds_list_metadata_only_and_terminal_reveal(tmp_path, monkeypatch, capsys, show):
    store = _store(tmp_path)
    store.upsert([_credential()])
    delivered = []
    monkeypatch.setattr(cli, "reveal_to_terminal", delivered.extend)
    assert cli.main(["creds", "list", "--output", str(tmp_path)] +
                    (["--show-flag"] if show else [])) == 0
    captured = capsys.readouterr()
    entry, = json.loads(captured.out)
    assert set(entry) == {"principal", "domain", "secret_type", "source_technique",
                          "auth_usable", "auth_scope", "auth_host", "auth_service",
                          "first_seen"}
    assert entry == store.list()[0]
    assert entry["principal"] == "svc_sql" and entry["domain"] == "example.test"
    assert SENTINEL not in captured.out + captured.err
    assert delivered == ([SecretReveal("SHARE-LOOT", "password", "svc_sql", SENTINEL)] if show else [])


@pytest.mark.parametrize("channel,kind,reveal_kind", [
    (CAP_NT_HASH, "nthash", "nt_hash"), (CAP_AES_KEY, "aeskey", "aes_key"),
    (CAP_CCACHE, "ccache", "ccache_base64"), (CAP_PFX, "pfx", "pfx_base64"),
])
def test_creds_reveal_all_secret_types(tmp_path, monkeypatch, capsys, channel, kind, reveal_kind):
    value = SENTINEL
    if channel in (CAP_CCACHE, CAP_PFX):
        snapshot = tmp_path / "snapshot"
        snapshot.write_bytes(SENTINEL.encode())
        value = str(snapshot)
    store = _store(tmp_path)
    store.upsert([_credential(channel=channel, secret_type=kind, value=value)])
    delivered = []
    monkeypatch.setattr(cli, "reveal_to_terminal", delivered.extend)
    assert cli.main(["--show-flag", "creds", "--output", str(tmp_path), "list"]) == 0
    captured = capsys.readouterr()
    assert delivered == [SecretReveal("SHARE-LOOT", reveal_kind, "svc_sql", store.load()[0]["value"])]
    assert delivered[0].value not in captured.out + captured.err


@pytest.mark.parametrize("mode", ["run", "chain", "pipeline", "discover"])
@pytest.mark.parametrize("collect", [False, True])
def test_real_dispatch_collects_without_changing_public_outputs(tmp_path, monkeypatch, dispatch,
                                                              capsys, mode, collect):
    runner = _Runner("DCSYNC")
    delivered, contexts = dispatch(runner)
    store = _store(tmp_path)
    store.upsert([_credential()])  # Seeded values must never be read into any run/report.
    args = _args(mode, tmp_path, show=False) + _legacy_store_args(tmp_path)
    if not collect:
        args += ["--no-collect-creds"]
    if mode == "run":
        args += ["DCSYNC", "--target", TARGETS["DCSYNC"]]
    elif mode == "chain":
        edge = get_executor("DCSYNC")
        edge.pre, edge.eff = frozenset({states.S0_USER_CREDS}), frozenset({states.S_DA})
        monkeypatch.setattr(cli, "default_edges", lambda: [edge])
        monkeypatch.setattr(engine, "default_edges", lambda: [edge])
    elif mode == "pipeline":
        monkeypatch.setattr(cli.ValidationOrchestrator, "enumerate", lambda orch: [finding_from_inputs(
            orch.context, get_executor("DCSYNC"), TARGETS["DCSYNC"])])
        monkeypatch.setattr("purplesploit.validation.orchestrator.run_probes",
                            lambda ctx, findings: [ProbeResult(viable=True, reason="fake viable")])
    else:
        monkeypatch.setattr(discovery, "candidate_findings", lambda cfg, hosts: [finding_from_inputs(
            ExecutorContext(cfg, runner, AuthorizedLabProvider(), tmp_path),
            get_executor("DCSYNC"), TARGETS["DCSYNC"])])
        monkeypatch.setattr(discovery, "recon", lambda ctx: discovery._Recon(None, None, False, None, False))
        monkeypatch.setattr(discovery.probes_mod, "run_probes",
                            lambda ctx, findings: [ProbeResult(viable=True, reason="fake viable")])
        args += ["--exploit"]
    assert cli.main(args) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert contexts[0].config.collect_creds is collect
    assert delivered == []
    entries = store.load()
    assert len(entries) == (5 if collect else 1)
    if collect:
        assert {e["value"] for e in entries} == {SENTINEL, *(r[2] for r in runner.secrets)}
    secrets = [SENTINEL, *(r[2] for r in runner.secrets)]
    for secret in secrets:
        assert secret not in captured.out + captured.err
        assert secret not in repr(report)
        for path in tmp_path.rglob("*.json"):
            if path != store.path:
                assert secret not in path.read_text()


def test_real_run_repeat_deduplicates_then_cli_clear(tmp_path, dispatch, capsys):
    dispatch(_Runner("LAPS"))
    args = (_args("run", tmp_path, show=False) + _legacy_store_args(tmp_path)
            + ["LAPS", "--target", TARGETS["LAPS"]])
    assert cli.main(args) == 0
    first_output = capsys.readouterr().out
    store = _store(tmp_path)
    original = store.load()
    assert cli.main(args) == 0
    assert capsys.readouterr().out == first_output
    assert store.load() == original and len(original) == 1
    assert cli.main(["creds", "clear", "--output", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == {"cleared": True}
    assert store.load() == []


def test_collection_opt_out_preserves_receipt_bytes(tmp_path, dispatch, capsys):
    dispatch(_Runner("LAPS"))
    args = (_args("run", tmp_path, show=False) + _legacy_store_args(tmp_path)
            + ["LAPS", "--target", TARGETS["LAPS"]])
    assert cli.main(args + ["--no-collect-creds"]) == 0
    disabled = capsys.readouterr().out
    receipt = (tmp_path / "receipts" / "LAPS.json").read_bytes()
    assert not _store(tmp_path).path.exists()
    assert cli.main(args) == 0
    assert capsys.readouterr().out == disabled
    assert (tmp_path / "receipts" / "LAPS.json").read_bytes() == receipt
    assert _store(tmp_path).load()


@pytest.mark.parametrize("action", ["list", "clear"])
def test_store_errors_never_print_exception_values(tmp_path, monkeypatch, capsys, action):
    def failed(*args):
        raise OSError(SENTINEL)

    monkeypatch.setattr(CredentialStore, action, failed)
    assert cli.main(["creds", action, "--output", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    # OP-2: a fixed non-secret reason is added; the raw OSError(SENTINEL) must still
    # never reach the operator (the secret-safety guarantee this test exists for).
    assert json.loads(captured.out) == {"errors": ["credential_store_error"], "reason": "store_io"}
    assert SENTINEL not in captured.out + captured.err


def test_collection_error_leaves_receipt_intact(tmp_path, monkeypatch, dispatch, capsys):
    dispatch(_Runner("LAPS"))

    def failed(*args):
        raise OSError(SENTINEL)

    monkeypatch.setattr(CredentialStore, "upsert", failed)
    assert cli.main(_args("run", tmp_path, show=False) + _legacy_store_args(tmp_path)
                    + ["LAPS", "--target", TARGETS["LAPS"]]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["complete"] is True
    assert SENTINEL not in captured.out + captured.err

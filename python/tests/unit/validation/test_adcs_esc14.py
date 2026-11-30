"""ESC14 strong mapping, target-bound login, and restoration."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization.pkcs12 import serialize_key_and_certificates
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import ADCSESC14Executor
from purplesploit.validation.executors.base import (
    CAP_CCACHE,
    AuthorizedLabProvider,
    Credential,
    ExecutorContext,
    RunResult,
)
from purplesploit.validation.findings import NormalizedFinding


def _pfx(*, upn=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture-computer")])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
    )
    if upn:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.OtherName(ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), b"\x0c\x04user")]
            ),
            False,
        )
    cert = builder.sign(key, hashes.SHA256())
    return serialize_key_and_certificates(b"victim", key, cert, None, serialization.NoEncryption())


class _Runner:
    def __init__(self, pfx, *, occupied=False, sticky=False, login="target", foreign=False):
        self.pfx = pfx
        self.mapping = ["X509:<SKI>prior", "X509:<I>second"] if occupied else []
        self.sticky = sticky
        self.login = login
        self.foreign = foreign
        self.set_calls = 0

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        if argv[0] == "bloodyAD":
            if "get" in argv:
                return RunResult(0, json.dumps([{
                    "distinguishedName": "CN=target,CN=Users,DC=example,DC=test",
                    "altSecurityIdentities": self.mapping,
                }]))
            if "set" in argv:
                self.set_calls += 1
                requested = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-v"]
                if not self.sticky or self.set_calls == 1:
                    self.mapping = requested
                if self.foreign and self.set_calls == 1:
                    self.mapping.append("X509:<I>concurrent")
                return RunResult(0, "set")
        if argv[:2] == ["certipy-ad", "req"]:
            (Path(cwd) / "enrolled.pfx").write_bytes(self.pfx)
            return RunResult(0, "Saved certificate and private key to enrolled.pfx")
        if argv[:2] == ["certipy-ad", "auth"]:
            assert input_data == "Y\nY\n"
            (Path(cwd) / "target.ccache").write_bytes(b"target ticket fixture")
            return RunResult(
                0, f"Got TGT for {self.login}\nSaved credential cache to target.ccache"
            )
        if argv[:2] == ["nxc", "smb"]:
            return RunResult(0, f"SMB [+] EXAMPLE\\{self.login} from ccache")
        raise AssertionError(argv[:2])


def _run(tmp_path, runner, *, retain=False):
    edge = ADCSESC14Executor()
    cfg = ValidationConfig(
        domain="example.test",
        dc_ip="198.51.100.10",
        username="victim$",
        password="fixture-password",
        output_dir=tmp_path,
        retain_access=retain,
    )
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={},
        finding_id="esc14-test",
        host="198.51.100.20",
        technique=edge.technique,
        technique_class=edge.technique_class,
        entity={},
        _overrides={
            "ca_host": "198.51.100.20",
            "ca": "Example-CA",
            "template": "Machine",
            "target_account": "target",
            "reauth_target": "198.51.100.10",
        },
    )
    receipt = edge.run(ctx, finding)
    return edge, ctx, finding, receipt


def test_esc14_proves_target_and_produces_typed_ticket(tmp_path):
    runner = _Runner(_pfx())
    edge, ctx, finding, receipt = _run(tmp_path, runner)
    assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
    assert runner.mapping == [] and runner.set_calls == 2
    products = edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)
    assert len(products) == 1 and isinstance(products[0], Credential)
    assert products[0].channel == CAP_CCACHE
    assert products[0].principal == "target@example.test"
    public = json.dumps(receipt)
    assert "fixture-password" not in public
    assert "target ticket fixture" not in public
    assert "X509:<SKI>" not in public


def test_esc14_preserves_multiple_preexisting_mappings(tmp_path):
    runner = _Runner(_pfx(), occupied=True)
    _, _, _, receipt = _run(tmp_path, runner)
    assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
    assert runner.mapping == ["X509:<SKI>prior", "X509:<I>second"]
    assert runner.set_calls == 2
    assert "X509:<SKI>prior" not in json.dumps(receipt)
    assert "X509:<I>second" not in json.dumps(receipt)


def test_esc14_preserves_mapping_with_embedded_semicolon(tmp_path):
    runner = _Runner(_pfx())
    runner.mapping = ["X509:<I>issuer; CN=First<S>subject"]
    _, _, _, receipt = _run(tmp_path, runner)
    assert receipt["complete"]
    assert runner.mapping == ["X509:<I>issuer; CN=First<S>subject"]


def test_esc14_concurrent_mapping_change_is_dirty_without_clobber(tmp_path):
    runner = _Runner(_pfx(), occupied=True, foreign=True)
    _, _, _, receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and receipt["mutation"]["dirty"]
    assert runner.set_calls == 1
    assert "X509:<I>concurrent" in runner.mapping
    assert "esc14_restore_unverified" in receipt["errors"]


def test_esc14_failed_target_login_restores_populated_baseline(tmp_path):
    runner = _Runner(_pfx(), occupied=True, login="target2")
    _, _, _, receipt = _run(tmp_path, runner)
    assert not receipt["complete"]
    assert receipt["mutation"]["rollback"]["verified"]
    assert runner.mapping == ["X509:<SKI>prior", "X509:<I>second"]
    assert "esc14_target_login_failed" in receipt["errors"]


def test_esc14_retain_access_keeps_mapping_and_private_bearers(tmp_path):
    runner = _Runner(_pfx(), occupied=True)
    _, ctx, _, receipt = _run(tmp_path, runner, retain=True)
    assert receipt["complete"] and receipt["mutation"]["retained"]
    assert not receipt["mutation"]["dirty"]
    assert runner.set_calls == 1
    assert runner.mapping[:2] == ["X509:<SKI>prior", "X509:<I>second"]
    assert len(runner.mapping) == 3
    store = CredentialStore.from_config(ctx.config)
    entries = store.load()
    assert {item["secret_type"] for item in entries} == {"pfx", "ccache"}
    assert all(base64.b64decode(item["value"]) for item in entries)
    assert store.path.stat().st_mode & 0o777 == 0o600
    public = json.dumps(receipt)
    assert "X509:<SKI>" not in public
    assert "X509:<I>" not in public
    assert "target ticket fixture" not in public
    assert not list(tmp_path.glob(".esc14-*/*.pfx"))


def test_esc14_failed_retention_restores_baseline(tmp_path, monkeypatch):
    def fail_store(*args, **kwargs):
        raise OSError("fixture failure")

    monkeypatch.setattr(ADCSESC14Executor, "_retain_credentials", fail_store)
    runner = _Runner(_pfx(), occupied=True)
    _, ctx, _, receipt = _run(tmp_path, runner, retain=True)
    assert not receipt["complete"]
    assert receipt["mutation"]["rollback"]["verified"]
    assert runner.mapping == ["X509:<SKI>prior", "X509:<I>second"]
    assert "retention_persistence_failed" in receipt["errors"]
    assert not CredentialStore.from_config(ctx.config).load()


def test_esc14_rejects_upn_san_before_mapping(tmp_path):
    runner = _Runner(_pfx(upn=True))
    _, _, _, receipt = _run(tmp_path, runner)
    assert not receipt["complete"]
    assert runner.set_calls == 0
    assert "strong_mapping_certificate_unavailable" in receipt["errors"]


def test_esc14_failed_restore_is_dirty_and_has_no_ticket(tmp_path):
    runner = _Runner(_pfx(), sticky=True)
    edge, ctx, finding, receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and receipt["mutation"]["dirty"]
    assert "esc14_restore_unverified" in receipt["errors"]
    assert not edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)


def test_esc14_rejects_different_cache_identity(tmp_path):
    runner = _Runner(_pfx(), login="target2")
    _, _, _, receipt = _run(tmp_path, runner)
    assert not receipt["complete"]
    assert runner.mapping == []
    assert "esc14_target_login_failed" in receipt["errors"]

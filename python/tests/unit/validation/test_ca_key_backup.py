"""CA key backup cleanup and typed certificate-forging handoff."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization.pkcs12 import serialize_key_and_certificates
from cryptography.x509.oid import NameOID

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.engine.chain_engine import ChainEngine
from purplesploit.validation.executors import CAKeyBackupExecutor, GoldenCertExecutor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider,
    ExecutorContext,
    RunResult,
)
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.findings import NormalizedFinding


def _pfx():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Issuing CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return serialize_key_and_certificates(b"ca", key, cert, None, serialization.NoEncryption())


class _Runner:
    def __init__(self, pfx, *, occupied=False, cleanup_ok=True):
        self.pfx = pfx
        self.occupied = occupied
        self.cleanup_ok = cleanup_ok
        self.backup_calls = 0
        self.forge_ca_path = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        if argv[:2] == ["nxc", "winrm"]:
            script = argv[-1]
            if "Write-Output" in script:
                nonce = re.search(r"PSCA:([0-9a-f]{16})", script)[1]
                flag = "1" if self.occupied else "0"
                return RunResult(0, f"PSCA:{nonce}:{flag}:{flag}:{flag}\n")
            if self.cleanup_ok:
                self.occupied = False
            return RunResult(0, "cleanup attempted")
        if argv[:3] == ["certipy-ad", "ca", "-u"]:
            self.backup_calls += 1
            self.occupied = True
            (Path(cwd) / "issued.pfx").write_bytes(self.pfx)
            return RunResult(0, "backup complete")
        if argv[:2] == ["certipy-ad", "forge"]:
            self.forge_ca_path = argv[argv.index("-ca-pfx") + 1]
            (Path(cwd) / "forged.pfx").write_bytes(self.pfx)
            return RunResult(0, "forged")
        if argv[:2] == ["certipy-ad", "auth"]:
            (Path(cwd) / "Administrator.ccache").write_bytes(b"fixture ticket bytes")
            return RunResult(
                0, "Got TGT for Administrator\nSaved credential cache to Administrator.ccache"
            )
        if argv[:2] == ["nxc", "smb"]:
            return RunResult(0, "SMB [+] EXAMPLE\\Administrator from ccache (Pwn3d!)")
        raise AssertionError(argv[:2])


def _context(tmp_path, runner):
    cfg = ValidationConfig(
        domain="example.test",
        dc_ip="198.51.100.10",
        username="operator",
        password="fixture-password",
        allow_destructive=True,
        output_dir=tmp_path,
    )
    return ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)


def _finding(edge, overrides):
    return NormalizedFinding(
        source={},
        finding_id=edge.technique,
        host="198.51.100.20",
        technique=edge.technique,
        technique_class=edge.technique_class,
        entity={},
        _overrides=overrides,
    )


def test_ca_backup_refuses_occupied_fixed_remote_artifacts(tmp_path):
    runner = _Runner(_pfx(), occupied=True)
    edge = CAKeyBackupExecutor()
    ctx = _context(tmp_path, runner)
    receipt = edge.run(
        ctx, _finding(edge, {"ca_host": "198.51.100.20", "ca_config": "CAHOST\\Example-CA"})
    )
    assert not receipt["complete"]
    assert runner.backup_calls == 0
    assert "ca_artifact_baseline_occupied" in receipt["errors"]


def test_ca_backup_cleanup_failure_blocks_capability(tmp_path):
    runner = _Runner(_pfx(), cleanup_ok=False)
    edge = CAKeyBackupExecutor()
    ctx = _context(tmp_path, runner)
    finding = _finding(edge, {"ca_host": "198.51.100.20", "ca_config": "CAHOST\\Example-CA"})
    receipt = edge.run(ctx, finding)
    assert not receipt["complete"]
    assert receipt["mutation"]["dirty"]
    assert not receipt["mutation"]["rollback"]["verified"]
    assert runner.backup_calls == 1
    assert not edge.produced(ctx, finding, {}, ctx._last_artifact)


def test_backup_pfx_hands_to_golden_cert_without_operator_file(tmp_path):
    runner = _Runner(_pfx())
    ctx = _context(tmp_path, runner)
    backup, forge = CAKeyBackupExecutor(), GoldenCertExecutor()
    findings = {
        backup.technique: _finding(
            backup, {"ca_host": "198.51.100.20", "ca_config": "CAHOST\\Example-CA"}
        ),
        forge.technique: _finding(
            forge,
            {
                "forged_user": "Administrator",
                "user_sid": "S-1-5-21-100-200-300-500",
                "reauth_target": "198.51.100.10",
            },
        ),
    }
    report = ChainEngine([backup, forge], goal=states.S_PERSISTENCE, allow_destructive=True).run(
        ctx, lambda edge: findings[edge.technique]
    )
    assert report.reached and report.clean
    assert report.path == ["CA-KEY-BACKUP", "GOLDEN-CERT"]
    assert runner.forge_ca_path and runner.forge_ca_path != ctx.config.ca_pfx_path
    public = json.dumps(report.to_dict())
    assert "fixture-password" not in public
    assert runner.forge_ca_path not in public
    assert "fixture ticket bytes" not in public
    assert not runner.occupied


def test_ca_backup_persists_signing_bundle_in_shared_store(tmp_path):
    runner = _Runner(_pfx())
    ctx = _context(tmp_path, runner)
    store = CredentialStore(tmp_path / "creds.json")
    ctx.config._credential_store = store
    ctx.on_capabilities = store.upsert
    edge = CAKeyBackupExecutor()
    receipt = edge.run(
        ctx, _finding(edge, {"ca_host": "198.51.100.20",
                             "ca_config": "CAHOST\\Example-CA"})
    )
    assert receipt["complete"]
    listed = store.list()
    assert [(item["principal"], item["secret_type"], item["source_technique"])
            for item in listed] == [("Example-CA", "pfx", "CA-KEY-BACKUP")]

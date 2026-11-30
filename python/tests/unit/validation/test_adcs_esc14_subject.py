"""ESC14 subject variants bind mapping, certificate, target ticket and restore."""
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization.pkcs12 import serialize_key_and_certificates
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import CAP_CCACHE, AuthorizedLabProvider, ExecutorContext, RunResult
from purplesploit.validation.findings import NormalizedFinding


SUBJECT = "CN=mapped"
ISSUER = "DC=test,DC=example,CN=Example-CA"
MAPPINGS = {"C": "X509:<I>" + ISSUER + "<S>" + SUBJECT,
            "D": "X509:<S>" + SUBJECT}


def _pfx(*, subject="mapped", issuer="Example-CA", upn=False, sid=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    issuer_name = x509.Name([
        x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "test"),
        x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
        x509.NameAttribute(NameOID.COMMON_NAME, issuer),
    ])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject_name).issuer_name(issuer_name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1))
               .not_valid_after(now + timedelta(days=1))
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False))
    if upn:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.OtherName(ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), b"\x0c\x06victim")
        ]), False)
    if sid:
        builder = builder.add_extension(x509.UnrecognizedExtension(
            ObjectIdentifier("1.3.6.1.4.1.311.25.2"), b"sid"), False)
    cert = builder.sign(key, hashes.SHA256())
    return serialize_key_and_certificates(b"victim", key, cert, None,
                                           serialization.NoEncryption())


class Runner:
    def __init__(self, pfx=None, *, mappings=None, login="target", smb_login=None,
                 foreign=False, interrupt=False):
        self.pfx = pfx or _pfx()
        self.mappings = mappings
        self.dns = "victim.example.test"
        self.login = login
        self.smb_login = smb_login or login
        self.foreign = foreign
        self.interrupt = interrupt
        self.set_calls = 0
        self.req_calls = 0

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        if argv[0] == "bloodyAD":
            if "get" in argv:
                if argv[-1] == "target":
                    return RunResult(0, json.dumps([{
                        "distinguishedName": "CN=target,DC=example,DC=test",
                        "sAMAccountName": "target", "objectClass": ["top", "person", "user"],
                        "altSecurityIdentities": self.mappings,
                    }]))
                return RunResult(0, json.dumps([{
                    "distinguishedName": "CN=victim,CN=Computers,DC=example,DC=test",
                    "sAMAccountName": "victim$", "objectClass": ["top", "computer"],
                    "dNSHostName": self.dns,
                }]))
            if "set" in argv:
                self.set_calls += 1
                self.dns = argv[argv.index("-v") + 1] if "-v" in argv else None
                if self.foreign and self.set_calls == 1:
                    self.dns = "foreign.example.test"
                return RunResult(0, "set")
        if argv[:2] == ["certipy-ad", "req"]:
            self.req_calls += 1
            if self.interrupt:
                raise KeyboardInterrupt()
            (Path(cwd) / "enrolled.pfx").write_bytes(self.pfx)
            return RunResult(0, "Saved certificate and private key to enrolled.pfx")
        if argv[:2] == ["certipy-ad", "auth"]:
            assert input_data == "Y\nY\n"
            (Path(cwd) / "target.ccache").write_bytes(b"private ticket")
            return RunResult(0, f"Using principal: '{self.login}@example.test'\n"
                             "Got TGT\nSaved credential cache to target.ccache")
        if argv[:2] == ["nxc", "smb"]:
            assert Path(env["KRB5CCNAME"]).is_file()
            return RunResult(0, f"SMB [+] EXAMPLE\\{self.smb_login} from ccache")
        raise AssertionError(argv)


def _run(tmp_path, scenario, runner, *, retain=False, username="victim$", mapping_subject=""):
    edge = get_executor("ADCS-ESC14-" + scenario)
    cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                           username=username, password="fixture-password",
                           output_dir=tmp_path, retain_access=retain)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="esc14-subject-test", host="198.51.100.20",
        technique=edge.technique, technique_class=edge.technique_class, entity={},
        _overrides={"ca_host": "198.51.100.20", "ca": "Example-CA",
                    "template": "ComputerNoSID", "target_account": "target",
                    "mapping_subject": mapping_subject, "reauth_target": "198.51.100.10"})
    receipt = edge.run(ctx, finding)
    return edge, ctx, finding, receipt


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_subject_mapping_proves_target_and_restores_computer_dns(tmp_path, scenario):
    runner = Runner(mappings=[MAPPINGS[scenario]])
    edge, ctx, finding, receipt = _run(tmp_path, scenario, runner)
    assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
    assert runner.dns == "victim.example.test" and runner.mappings == [MAPPINGS[scenario]]
    assert runner.set_calls == 2
    creds = edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)
    assert len(creds) == 1 and creds[0].channel == CAP_CCACHE
    assert creds[0].principal == "target@example.test"
    public = json.dumps(receipt)
    assert "private ticket" not in public and "fixture-password" not in public
    assert not list(tmp_path.glob(".esc14-subject-*/*.pfx"))


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_subject_mapping_preflight_rejects_missing_ambiguous_and_user_identity(tmp_path, scenario):
    for mappings in ([], [MAPPINGS[scenario], MAPPINGS[scenario]]):
        runner = Runner(mappings=mappings)
        _, _, _, receipt = _run(tmp_path, scenario, runner)
        assert not receipt["complete"]
        assert runner.set_calls == 0 and runner.req_calls == 0
        assert "subject_mapping_unavailable_or_ambiguous" in receipt["errors"]
    runner = Runner(mappings=[MAPPINGS[scenario]])
    _, _, _, receipt = _run(tmp_path, scenario, runner, username="victim")
    assert "computer_credential_required" in receipt["errors"] and runner.set_calls == 0


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_subject_mapping_rejects_wrong_certificate_or_target(tmp_path, scenario):
    wrong = [_pfx(subject="other"), _pfx(upn=True), _pfx(sid=True)]
    if scenario == "C":
        wrong.append(_pfx(issuer="Wrong-CA"))
    for pfx in wrong:
        runner = Runner(pfx, mappings=[MAPPINGS[scenario]])
        _, _, _, receipt = _run(tmp_path, scenario, runner)
        assert not receipt["complete"] and runner.dns == "victim.example.test"
        assert "esc14_subject_certificate_unavailable" in receipt["errors"]
    for kwargs, error in (({"login": "other"}, "esc14_subject_pkinit_failed"),
                          ({"smb_login": "other"}, "esc14_subject_target_login_failed")):
        runner = Runner(mappings=[MAPPINGS[scenario]], **kwargs)
        _, _, _, receipt = _run(tmp_path, scenario, runner)
        assert not receipt["complete"] and runner.dns == "victim.example.test"
        assert error in receipt["errors"]


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_subject_mapping_concurrent_change_stays_dirty(tmp_path, scenario):
    runner = Runner(mappings=[MAPPINGS[scenario]], foreign=True)
    edge, ctx, finding, receipt = _run(tmp_path, scenario, runner)
    assert not receipt["complete"] and receipt["mutation"]["dirty"]
    assert runner.dns == "foreign.example.test" and runner.req_calls == 0
    assert "esc14_subject_dns_restore_unverified" in receipt["errors"]
    assert not edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_subject_mapping_interrupt_restores_dns(tmp_path, scenario):
    runner = Runner(mappings=[MAPPINGS[scenario]], interrupt=True)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, scenario, runner)
    assert runner.dns == "victim.example.test" and runner.set_calls == 2
    assert not list(tmp_path.glob(".esc14-subject-*/*.pfx"))


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_subject_mapping_retention_persists_bearers_after_restore(tmp_path, scenario):
    runner = Runner(mappings=[MAPPINGS[scenario]])
    _, ctx, _, receipt = _run(tmp_path, scenario, runner, retain=True)
    assert receipt["complete"] and receipt["mutation"]["retained"]
    assert receipt["mutation"]["rollback"]["verified"] and runner.dns == "victim.example.test"
    store = CredentialStore.from_config(ctx.config)
    entries = store.load()
    assert {x["secret_type"] for x in entries} == {"pfx", "ccache"}
    assert all(base64.b64decode(x["value"]) for x in entries)
    assert store.path.stat().st_mode & 0o777 == 0o600

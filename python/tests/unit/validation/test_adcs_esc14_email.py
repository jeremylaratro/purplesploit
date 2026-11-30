"""ESC14-B must bind an existing email mapping, ticket, and exact restore."""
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
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_CCACHE, AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding


EMAIL = "mapped@example.test"
MAPPING = "X509:<RFC822>" + EMAIL


def _pfx(*, email=EMAIL, upn=False, sid=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "victim")])
    now = datetime.now(timezone.utc)
    san = [x509.RFC822Name(email)]
    if upn:
        san.append(x509.OtherName(ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
                                  b"\x0c\x06victim"))
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1))
               .not_valid_after(now + timedelta(days=1))
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
               .add_extension(x509.SubjectAlternativeName(san), False))
    if sid:
        builder = builder.add_extension(x509.UnrecognizedExtension(
            ObjectIdentifier("1.3.6.1.4.1.311.25.2"), b"sid"), False)
    cert = builder.sign(key, hashes.SHA256())
    return serialize_key_and_certificates(b"victim", key, cert, None,
                                           serialization.NoEncryption())


class Runner:
    def __init__(self, pfx=None, *, mappings=None, login="target", smb_login=None, foreign=False,
                 interrupt=False):
        self.pfx = pfx or _pfx()
        self.mappings = [MAPPING] if mappings is None else mappings
        self.mail = None
        self.login = login
        self.smb_login = smb_login or login
        self.foreign = foreign
        self.interrupt = interrupt
        self.set_calls = 0
        self.req_calls = 0

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        if argv[0] == "bloodyAD":
            if "get" in argv:
                account = argv[-1]
                if account == "target":
                    return RunResult(0, json.dumps([{
                        "distinguishedName": "CN=target,DC=example,DC=test",
                        "sAMAccountName": "target", "objectClass": ["top", "person", "user"],
                        "altSecurityIdentities": self.mappings,
                    }]))
                row = {"distinguishedName": "CN=victim,DC=example,DC=test",
                       "sAMAccountName": "victim"}
                if self.mail is not None:
                    row["mail"] = self.mail
                return RunResult(0, json.dumps([row]))
            if "set" in argv:
                self.set_calls += 1
                self.mail = argv[argv.index("-v") + 1] if "-v" in argv else None
                if self.foreign and self.set_calls == 1:
                    self.mail = "other@example.test"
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


def _run(tmp_path, runner, *, retain=False, mapping_email=""):
    edge = get_executor("ADCS-ESC14-B")
    cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                           username="victim", password="fixture-password",
                           output_dir=tmp_path, retain_access=retain)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="esc14b-test", host="198.51.100.20",
        technique=edge.technique, technique_class=edge.technique_class, entity={},
        _overrides={"ca_host": "198.51.100.20", "ca": "Example-CA",
                    "template": "EmailNoSID", "target_account": "target",
                    "mapping_email": mapping_email, "reauth_target": "198.51.100.10"})
    receipt = edge.run(ctx, finding)
    return edge, ctx, finding, receipt


def test_esc14b_proves_exact_target_restores_mail_and_produces_ticket(tmp_path):
    runner = Runner()
    edge, ctx, finding, receipt = _run(tmp_path, runner)
    assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
    assert runner.mail is None and runner.mappings == [MAPPING]
    assert runner.set_calls == 2
    creds = edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)
    assert len(creds) == 1 and creds[0].channel == CAP_CCACHE
    assert creds[0].principal == "target@example.test"
    public = json.dumps(receipt)
    assert EMAIL not in public and "private ticket" not in public
    assert "fixture-password" not in public
    assert not list(tmp_path.glob(".esc14b-*/*.pfx"))


def test_esc14b_rejects_missing_or_ambiguous_mapping_before_write(tmp_path):
    for mappings in ([], [MAPPING, "X509:<RFC822>second@example.test"]):
        runner = Runner(mappings=mappings)
        _, _, _, receipt = _run(tmp_path, runner)
        assert not receipt["complete"]
        assert runner.set_calls == 0 and runner.req_calls == 0
        assert "rfc822_mapping_unavailable_or_ambiguous" in receipt["errors"]


def test_esc14b_explicit_mapping_selection(tmp_path):
    runner = Runner(mappings=[MAPPING, "X509:<RFC822>second@example.test"])
    _, _, _, receipt = _run(tmp_path, runner, mapping_email=EMAIL)
    assert receipt["complete"] and runner.mail is None


def test_esc14b_rejects_wrong_certificate_and_wrong_target(tmp_path):
    for pfx in (_pfx(email="other@example.test"), _pfx(upn=True), _pfx(sid=True)):
        runner = Runner(pfx)
        _, _, _, receipt = _run(tmp_path, runner)
        assert not receipt["complete"] and runner.mail is None
        assert "esc14b_certificate_unavailable" in receipt["errors"]
    runner = Runner(login="target2")
    _, _, _, receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and runner.mail is None
    assert "esc14b_pkinit_failed" in receipt["errors"]
    runner = Runner(smb_login="target2")
    _, _, _, receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and runner.mail is None
    assert "esc14b_target_login_failed" in receipt["errors"]


def test_esc14b_concurrent_mail_change_stays_dirty(tmp_path):
    runner = Runner(foreign=True)
    edge, ctx, finding, receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and receipt["mutation"]["dirty"]
    assert runner.mail == "other@example.test" and runner.req_calls == 0
    assert "esc14b_mail_restore_unverified" in receipt["errors"]
    assert not edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)


def test_esc14b_interrupt_restores_mail(tmp_path):
    runner = Runner(interrupt=True)
    try:
        _run(tmp_path, runner)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("interrupt not propagated")
    assert runner.mail is None and runner.set_calls == 2
    assert not list(tmp_path.glob(".esc14b-*/*.pfx"))


def test_esc14b_retention_keeps_bearers_after_mail_restore(tmp_path):
    runner = Runner()
    _, ctx, _, receipt = _run(tmp_path, runner, retain=True)
    assert receipt["complete"] and receipt["mutation"]["retained"]
    assert receipt["mutation"]["rollback"]["verified"] and runner.mail is None
    store = CredentialStore.from_config(ctx.config)
    entries = store.load()
    assert {x["secret_type"] for x in entries} == {"pfx", "ccache"}
    assert all(base64.b64decode(x["value"]) for x in entries)
    assert store.path.stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob(".esc14b-*/*.pfx"))

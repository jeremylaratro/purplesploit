"""Golden Certificate proof must require a new cert, PKINIT, and admin ticket use."""
import json
from pathlib import Path

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_PFX, AuthorizedLabProvider, Credential, ExecutorContext, RunResult,
)
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation import states
from purplesploit.validation.findings import NormalizedFinding


SID = "S-1-5-21-1-2-3-500"


class Fake:
    def __init__(self, *, make_pfx=True, admin=True, sid_response=None):
        self.make_pfx, self.admin = make_pfx, admin
        self.sid_response = sid_response
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append((argv, env, cwd))
        if argv[:2] == ["nxc", "ldap"]:
            return RunResult(0, self.sid_response if self.sid_response is not None else
                             "LDAP 192.168.56.12 389 DC [+] Response for object: CN=Administrator\n"
                             "LDAP 192.168.56.12 389 DC sAMAccountName Administrator\n"
                             f"LDAP 192.168.56.12 389 DC objectSid {SID}")
        if argv[1] == "forge":
            if self.make_pfx:
                (Path(cwd) / "forged.pfx").write_bytes(b"private key")
            return RunResult(0, "Saved forged certificate and private key")
        if argv[1] == "auth":
            assert Path(argv[argv.index("-pfx") + 1]).is_file()
            (Path(cwd) / "Administrator.ccache").write_bytes(b"ticket")
            return RunResult(0, "Using principal: Administrator@essos.local\nGot TGT\n"
                                "Saved credential cache to 'Administrator.ccache'")
        if argv[0] == "nxc":
            assert Path(env["KRB5CCNAME"]).is_file()
            line = ("[+] ESSOS\\Administrator from ccache (Pwn3d!)" if self.admin
                    else "[+] ESSOS\\Administrator from ccache")
            return RunResult(0, line)
        raise AssertionError(argv)


def run(tmp_path, fake, *, key=True, sid=SID):
    pfx = tmp_path / "operator-ca.pfx"
    if key:
        pfx.write_bytes(b"ca key sentinel")
    cfg = ValidationConfig(domain="essos.local", dc_ip="192.168.56.12",
                           ca_pfx_path=str(pfx), output_dir=tmp_path)
    ctx = ExecutorContext(cfg, runner=fake, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    finding = NormalizedFinding(source={}, finding_id="manual", host="192.168.56.12")
    receipt = get_executor("GOLDEN-CERT").run(ctx, finding,
              {"forged_user": "Administrator", "user_sid": sid,
               "reauth_target": "192.168.56.12"})
    return receipt, pfx


def test_live_predicates_and_secret_cleanup(tmp_path):
    receipt, pfx = run(tmp_path, Fake())
    assert receipt["complete"]
    assert pfx.is_file()  # operator-owned input is never touched
    assert sorted(p.name for p in tmp_path.iterdir()) == ["operator-ca.pfx"]
    assert str(pfx) not in json.dumps(receipt)
    assert "ca key sentinel" not in json.dumps(receipt)


def test_no_op_forge_and_non_admin_ticket_cannot_prove(tmp_path):
    receipt, pfx = run(tmp_path, Fake(make_pfx=False))
    assert not receipt["complete"] and pfx.is_file()
    pfx.unlink()
    receipt, pfx = run(tmp_path, Fake(admin=False))
    assert not receipt["complete"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["operator-ca.pfx"]


def test_missing_key_fails_without_tools(tmp_path):
    fake = Fake()
    receipt, _ = run(tmp_path, fake, key=False)
    assert not receipt["complete"] and not fake.calls


def test_omitted_sid_is_resolved_for_exact_account(tmp_path):
    fake = Fake()
    receipt, _ = run(tmp_path, fake, sid="")
    assert receipt["complete"]
    assert [step["name"] for step in receipt["steps"]] == [
        "resolve_user_sid", "forge", "pkinit", "ticket_admin_access"]
    assert fake.calls[0][0][-2:] == ["(sAMAccountName=Administrator)",
                                     "sAMAccountName objectSid"]
    assert fake.calls[1][0][fake.calls[1][0].index("-sid") + 1] == SID
    assert SID not in json.dumps(receipt)


def test_sid_lookup_rejects_wrong_or_ambiguous_account(tmp_path):
    for response in (
        "LDAP [+] Response for object: CN=Administrator2\n"
        "LDAP sAMAccountName Administrator2\n"
        f"LDAP objectSid {SID}",
        "LDAP [+] Response for object: CN=Administrator\n"
        f"LDAP sAMAccountName Administrator\nLDAP objectSid {SID}\n"
        "LDAP [+] Response for object: CN=Other",
    ):
        fake = Fake(sid_response=response)
        receipt, _ = run(tmp_path, fake, sid="")
        assert not receipt["complete"]
        assert "user_sid_unresolved" in receipt["errors"]
        assert len(fake.calls) == 1


def test_explicit_sid_skips_lookup(tmp_path):
    fake = Fake(sid_response="")
    receipt, _ = run(tmp_path, fake)
    assert receipt["complete"]
    assert not any(call[0][:2] == ["nxc", "ldap"] for call in fake.calls)


def test_canonical_ca_pfx_selector_materializes_privately(tmp_path):
    source = tmp_path / "source-ca.pfx"
    source.write_bytes(b"canonical ca key sentinel")
    store = CredentialStore(tmp_path / "creds.json")
    store.upsert([Credential(
        state=states.S_CA_SIGNING_KEY, channel=CAP_PFX, value=str(source),
        principal="ESSOS-CA", domain="essos.local", secret_type="pfx",
        source_technique="CA-KEY-BACKUP",
    )])
    fake = Fake()
    cfg = ValidationConfig(domain="essos.local", dc_ip="192.168.56.12",
                           output_dir=tmp_path)
    cfg._credential_store = store
    ctx = ExecutorContext(cfg, runner=fake, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    finding = NormalizedFinding(source={}, finding_id="manual", host="192.168.56.12")
    ca_selector = next(spec for spec in get_executor("GOLDEN-CERT").param_specs(ctx, finding)
                       if spec.name == "ca_credential")
    assert ca_selector.credential_types == ("pfx",)
    receipt = get_executor("GOLDEN-CERT").run(ctx, finding, {
        "forged_user": "Administrator", "user_sid": SID,
        "ca_credential": "0", "reauth_target": "192.168.56.12",
    })
    assert receipt["complete"]
    forge = next(call for call in fake.calls if call[0][:2] == ["certipy-ad", "forge"])
    selected = Path(forge[0][forge[0].index("-ca-pfx") + 1])
    assert selected != source and not selected.exists()
    assert source.is_file()
    assert "canonical ca key sentinel" not in json.dumps(receipt)

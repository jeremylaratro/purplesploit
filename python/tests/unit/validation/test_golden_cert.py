"""Golden Certificate proof must require a new cert, PKINIT, and admin ticket use."""
import json
from pathlib import Path

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import ExecutorContext, RunResult, AuthorizedLabProvider
from purplesploit.validation.findings import NormalizedFinding


SID = "S-1-5-21-1-2-3-500"


class Fake:
    def __init__(self, *, make_pfx=True, admin=True):
        self.make_pfx, self.admin = make_pfx, admin
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append((argv, env, cwd))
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


def run(tmp_path, fake, *, key=True):
    pfx = tmp_path / "operator-ca.pfx"
    if key:
        pfx.write_bytes(b"ca key sentinel")
    cfg = ValidationConfig(domain="essos.local", dc_ip="192.168.56.12",
                           ca_pfx_path=str(pfx), output_dir=tmp_path)
    ctx = ExecutorContext(cfg, runner=fake, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    finding = NormalizedFinding(source={}, finding_id="manual", host="192.168.56.12")
    receipt = get_executor("GOLDEN-CERT").run(ctx, finding,
              {"forged_user": "Administrator", "user_sid": SID,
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

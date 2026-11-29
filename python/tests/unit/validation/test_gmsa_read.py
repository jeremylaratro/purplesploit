"""gMSA read is an authenticated, read-only, chainable credential edge."""
import json

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_NT_HASH, AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import GMSAReadProbe, PROBE_REGISTRY


HOST = "dc.lab.example"
HASH = "9a" * 16
AUTH_HASH = "ba" * 16
OUTPUT = ("LDAP  dc.lab.example  389  [*] Getting GMSA Passwords\n"
          "LDAP  dc.lab.example  389  Account: gmsaDragon$  NTLM: " + HASH + "\n")


class Runner:
    def __init__(self, result=None):
        self.result = result or RunResult(0, stdout=OUTPUT)
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        return self.result


def context(tmp_path, runner=None, **config):
    opts = dict(domain="lab.example", dc_ip=HOST, username="reader", nt_hash=AUTH_HASH,
                output_dir=tmp_path)
    opts.update(config)
    cfg = ValidationConfig(**opts)
    return ExecutorContext(cfg, runner or Runner(), AuthorizedLabProvider(True), tmp_path)


def finding(account=""):
    return NormalizedFinding(source={}, finding_id="gmsa", host=HOST,
                             technique="GMSA-READ", technique_class="credential_access",
                             entity={"gmsa_account": account} if account else {})


def test_recovered_hash_is_private_and_chainable(tmp_path):
    runner = Runner()
    edge = get_executor("GMSA-READ")
    ctx = context(tmp_path, runner)
    result = edge.run_composable(ctx, finding("gmsaDragon"))
    assert result.complete and result.receipt["terminal_fact"]["ok"]
    assert len(result.capabilities) == 1
    cap = result.capabilities[0]
    assert cap.state == states.cred_for("gmsaDragon$@lab.example")
    assert cap.channel == CAP_NT_HASH and cap.value == HASH
    assert cap.is_machine and cap.auth_usable
    public = json.dumps(result.receipt)
    assert HASH not in public and AUTH_HASH not in public
    assert AUTH_HASH not in json.dumps(ctx._last_artifact["steps"])
    assert runner.calls[0][0][-1] == "--gmsa"
    assert result.receipt["mutation"]["applied"] is False


def test_unreadable_or_unselected_gmsa_does_not_prove_recovery(tmp_path):
    withheld = OUTPUT.replace(HASH, "<no read permissions>")
    edge = get_executor("GMSA-READ")
    for output, account in ((withheld, "gmsaDragon"), (OUTPUT, "otherGmsa")):
        result = edge.run_composable(context(tmp_path, Runner(RunResult(0, stdout=output))),
                                     finding(account))
        assert not result.complete and not result.receipt["terminal_fact"]["ok"]
        assert result.capabilities == []


def test_probe_requires_readable_hash_for_auto_eligibility(tmp_path):
    assert PROBE_REGISTRY["GMSA-READ"] is GMSAReadProbe
    readable = GMSAReadProbe().check(context(tmp_path, Runner()), finding())
    assert readable.viable and not readable.unknown
    assert HASH not in json.dumps(readable.evidence)
    withheld = OUTPUT.replace(HASH, "<no read permissions>")
    denied = GMSAReadProbe().check(context(tmp_path, Runner(RunResult(0, stdout=withheld))),
                                   finding())
    assert not denied.viable and not denied.unknown
    failed = GMSAReadProbe().check(context(tmp_path, Runner(RunResult(1, stdout=""))),
                                   finding())
    assert failed.unknown


def test_missing_auth_does_not_launch_tool(tmp_path):
    runner = Runner()
    receipt = get_executor("GMSA-READ").run(
        context(tmp_path, runner, username=None, nt_hash=None), finding())
    assert not receipt["complete"] and "missing_auth" in receipt["errors"]
    assert runner.calls == []

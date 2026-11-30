"""gMSA read is an authenticated, read-only, chainable credential edge."""
import json

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.engine.chain_engine import ChainEngine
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
    def __init__(self, result=None, auth=None):
        self.result = result or RunResult(0, stdout=OUTPUT)
        self.auth = auth or RunResult(0, stdout=(
            f"LDAP {HOST} 389 DC [+] lab.example\\gmsaDragon$:{HASH}"))
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        return self.result if "--gmsa" in argv else self.auth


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
    assert result.receipt["terminal_fact"]["verified_count"] == 1
    cap = next(cap for cap in result.capabilities
               if cap.state == states.cred_for("gmsaDragon$@lab.example"))
    assert cap.state == states.cred_for("gmsaDragon$@lab.example")
    assert cap.channel == CAP_NT_HASH and cap.value == HASH
    assert cap.is_machine and cap.auth_usable
    public = json.dumps(result.receipt)
    assert HASH not in public and AUTH_HASH not in public
    assert AUTH_HASH not in json.dumps(ctx._last_artifact["steps"])
    assert runner.calls[0][0][-1] == "--gmsa"
    assert runner.calls[1][0][-2:] == ["-H", HASH]
    assert len({call[1]["env"]["NXC_PATH"] for call in runner.calls}) == 1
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


def test_unverified_gmsa_hash_cannot_be_used_for_a_following_hop(tmp_path):
    runner = Runner(auth=RunResult(0, stdout=f"LDAP {HOST} 389 DC [-] bad credentials"))
    result = get_executor("GMSA-READ").run_composable(context(tmp_path, runner), finding())
    assert not result.complete
    assert "gmsa_hash_not_authenticated" in result.receipt["errors"]
    assert result.receipt["terminal_fact"]["verified_count"] == 0
    assert not any(cap.state == states.S_GMSA_CREDS for cap in result.capabilities)
    assert all(not cap.auth_usable for cap in result.capabilities
               if hasattr(cap, "auth_usable"))


def test_lsa_machine_hash_threads_into_gmsa_read(tmp_path):
    from .test_lsa_dump import HOST as MEMBER, HASH as MACHINE_HASH, OUTPUT as LSA_OUTPUT

    class ChainRunner(Runner):
        def run(self, argv, **kwargs):
            self.calls.append((list(argv), kwargs))
            if "--lsa" in argv:
                return RunResult(0, stdout=LSA_OUTPUT)
            if "--gmsa" in argv:
                assert argv[argv.index("-H") + 1] == MACHINE_HASH
                assert argv[argv.index("-u") + 1] == "MEMBER$"
                return RunResult(0, stdout=OUTPUT)
            if argv[1] == "ldap":
                return self.auth
            if "MEMBER$" in argv:
                return RunResult(0, stdout=f"SMB {MEMBER} 445 MEMBER [+] LAB\\MEMBER$:{MACHINE_HASH}")
            return RunResult(0, stdout=f"SMB {MEMBER} 445 MEMBER [+] lab.example\\sql_svc:service-secret")

    runner = ChainRunner()
    ctx = context(tmp_path, runner)
    edges = [get_executor("LSA-DUMP"), get_executor("GMSA-READ")]
    engine = ChainEngine(edges, goal=states.S_GMSA_CREDS)
    report = engine.run(
        ctx, lambda edge: NormalizedFinding(
            source={}, finding_id=edge.technique,
            host=MEMBER if edge.technique == "LSA-DUMP" else HOST,
            technique=edge.technique, technique_class=edge.technique_class,
            entity={}), candidate_paths=[edges])
    assert report.reached and report.clean
    assert report.path == ["LSA-DUMP", "GMSA-READ"]
    assert all(value not in json.dumps(report.to_dict())
               for value in (MACHINE_HASH, HASH, "service-secret"))

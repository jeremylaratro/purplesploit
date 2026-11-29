"""Operator-facing automatic handoff from ESC14 to a second real executor."""

import json
import os

from purplesploit.validation import autopwn
from purplesploit.validation.executors.base import RunResult

from .test_adcs_esc14 import _Runner, _pfx
from .test_autopwn import DC, HOST, EXEC_SECRET, Verdict, exec_cfg


def test_esc14_ticket_rescans_as_target_and_reaches_da(tmp_path):
    esc14 = _Runner(_pfx(), login="pivot")
    scanned = []

    class Runner:
        def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
            if argv[0] == "impacket-secretsdump":
                assert "-k" in argv and "-no-pass" in argv
                assert argv[-1].endswith("/pivot@" + DC)
                assert (env or os.environ).get("KRB5CCNAME")
                return RunResult(
                    0,
                    stdout=(
                        "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                        "0123456789abcdef0123456789abcdef:::"
                    ),
                )
            if argv[0] in {"bloodyAD", "certipy-ad", "nxc"}:
                return esc14.run(argv, env=env, timeout=timeout, cwd=cwd, input_data=input_data)
            return RunResult(0)

    def discover(ctx, hosts):
        scanned.append(ctx.config.username)
        assert set(hosts) == {DC, HOST}
        if ctx.config.username == "operator":
            return [Verdict("ADCS-ESC14", HOST)]
        if ctx.config.username == "pivot":
            assert os.environ.get("KRB5CCNAME")
            return [Verdict("DCSYNC", DC)]
        raise AssertionError(ctx.config.username)

    cfg = exec_cfg(tmp_path)
    report = autopwn.execute(
        cfg,
        scope=[f"{DC},{HOST}"],
        runner=Runner(),
        discover=discover,
        dangerous=True,
        warn_fn=lambda message: None,
        max_hops=2,
        params={
            "ADCS-ESC14": {
                "ca": "Example-CA",
                "template": "Machine",
                "target_account": "pivot",
                "reauth_target": DC,
            }
        },
    )
    assert report["status"] == "goal_reached", report["executed_path"]
    assert scanned == ["operator", "pivot"]
    assert [hop["technique"] for hop in report["executed_path"]] == [
        "ADCS-ESC14",
        "DCSYNC",
    ]
    assert report["executed_path"][0]["rollback"] == "verified"
    public = json.dumps(report) + "".join(p.read_text() for p in tmp_path.glob("autopwn-*.jsonl"))
    assert EXEC_SECRET not in public and "target ticket fixture" not in public

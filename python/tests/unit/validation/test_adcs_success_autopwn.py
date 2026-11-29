"""A failed ADCS identity proof cannot authorize an automatic rescan."""

from purplesploit.validation import autopwn

from .test_autopwn import DC, HOST, Verdict, exec_cfg
from .test_t2a2_adcs import _ESC4Runner


def test_failed_esc4_auth_stops_before_next_identity(tmp_path):
    runner = _ESC4Runner(fail="auth")
    scanned = []

    def discover(ctx, hosts):
        runner.ctx = ctx
        scanned.append(ctx.config.username)
        assert set(hosts) == {DC, HOST}
        if ctx.config.username == "operator":
            return [Verdict("ADCS-ESC4", HOST)]
        raise AssertionError("an incomplete ESC4 edge started another scan")

    cfg = exec_cfg(tmp_path, domain="example.test")
    report = autopwn.execute(
        cfg,
        scope=[f"{DC},{HOST}"],
        runner=runner,
        discover=discover,
        dangerous=True,
        warn_fn=lambda message: None,
        max_hops=2,
        params={
            "ADCS-ESC4": {
                "ca_host": HOST,
                "ca": "Example-CA",
                "template": "WritableTemplate",
                "impersonate": "victim",
                "target_host": DC,
            }
        },
    )
    assert report["status"] == "empty_frontier"
    assert scanned == ["operator"]
    assert [hop["technique"] for hop in report["executed_path"]] == ["ADCS-ESC4"]
    assert report["executed_path"][0]["complete"] is False
    assert report["executed_path"][0]["rollback"] == "verified"

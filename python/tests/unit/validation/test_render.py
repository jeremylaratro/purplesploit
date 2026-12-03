"""Operator-facing rendering (01DEC2026): human summaries on a TTY, unchanged JSON
when piped (so scripts/tests never break), clear error messages, and a progress
wrapper that is a no-op without a TTY. Nothing rendered leaks a secret."""
from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from types import SimpleNamespace

from purplesploit.validation import render


def _args(fmt="auto"):
    return SimpleNamespace(output_format=fmt)


# ---- format selection -----------------------------------------------------------
def test_want_human_explicit_overrides():
    assert render.want_human(_args("human")) is True
    assert render.want_human(_args("json")) is False


def test_want_human_auto_follows_stdout_tty(monkeypatch):
    monkeypatch.setattr(render.sys.stdout, "isatty", lambda: True, raising=False)
    assert render.want_human(_args("auto")) is True
    monkeypatch.setattr(render.sys.stdout, "isatty", lambda: False, raising=False)
    assert render.want_human(_args("auto")) is False


def test_want_human_defaults_to_auto_when_attr_missing(monkeypatch):
    monkeypatch.setattr(render.sys.stdout, "isatty", lambda: False, raising=False)
    assert render.want_human(SimpleNamespace()) is False      # no output_format attr -> auto -> piped


# ---- piped output is BYTE-FOR-BYTE the old JSON ---------------------------------
def test_emit_piped_is_unchanged_json():
    report = {"schema": "proof.v1", "complete": True, "steps": [], "terminal_fact": None}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(report, _args("json"), command="run")
    assert json.loads(buf.getvalue()) == report
    assert buf.getvalue().endswith("\n")


def test_emit_error_piped_is_unchanged_json():
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit_error({"errors": ["credential_store_error"], "reason": "no_terminal"}, _args("json"))
    assert json.loads(buf.getvalue()) == {"errors": ["credential_store_error"], "reason": "no_terminal"}


# ---- human renders (readable, secret-free) --------------------------------------
def test_human_run_receipt_shows_verdict_and_steps():
    receipt = {"schema": "proof.v1", "technique": "KERBEROAST", "complete": True,
               "terminal_fact": {"ok": True, "predicate": "ticket captured"},
               "steps": [{"name": "roast", "ok": True, "note": "got $krb5tgs$"}],
               "errors": []}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(receipt, _args("human"), command="run")
    out = buf.getvalue()
    assert "KERBEROAST" in out and "PASS" in out and "roast" in out
    assert "{" not in out                                     # not raw JSON


def test_human_discover_renders_real_verdict_shape():
    # matches orchestrator.discover(): discovery[], summary{}, proposals, exploited
    report = {"mode": "discover", "config": {"redacted": True},
              "summary": {"viable": 2, "eligible_for_autoexploit": 1, "unknown": 1},
              "discovery": [
                  {"technique": "KERBEROAST", "viable": True, "unknown": False, "reason": "SPN present"},
                  {"technique": "DCSYNC", "viable": False, "unknown": False, "reason": "no repl rights"},
                  {"technique": "LAPS", "viable": False, "unknown": True, "reason": "unreadable"}],
              "proposals": [{"id": "p1"}], "exploited": []}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(report, _args("human"), command="discover")
    out = buf.getvalue()
    assert "Discovery" in out and "KERBEROAST" in out and "DCSYNC" in out
    assert "viable 2" in out and "proposal" in out
    assert "{" not in out                                     # rendered, not raw JSON
    # viable technique sorts above the non-viable one
    assert out.index("KERBEROAST") < out.index("DCSYNC")


def test_human_autopwn_renders_real_path_shape():
    report = {"status": "goal_projected", "goal_status": "projected", "goal_reached": False,
              "projected_path": [
                  {"technique": "KERBEROAST", "target": "svc", "would_reach_goal": False},
                  {"technique": "DCSYNC", "target": "dc01", "would_reach_goal": True}],
              "events": []}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(report, _args("human"), command="autopwn")
    out = buf.getvalue()
    assert "autopwn" in out and "KERBEROAST" in out and "DCSYNC" in out
    assert "reaches goal" in out and "{" not in out


def test_human_proposals_print_each_id_host_and_verbatim_copyable_command(monkeypatch):
    # A narrow terminal must not split the shell command or interpret brackets
    # in selectors/paths as Rich markup. Private fields must stay unrendered.
    from rich.console import Console
    buf = io.StringIO()
    monkeypatch.setattr(render, "_console", lambda: Console(file=buf, width=35, color_system=None))
    proposals = [
        {"id": "a1b2c3", "technique": "KERBEROAST", "host": "svc[sql]",
         "command": "purplesploit validate run KERBEROAST --output './run [1] :smile:' --as-cred 'alice@corp.local' --proposal a1b2c3"},
        {"id": "d4e5f6", "technique": "RBCD", "host": "ws01$",
         "command": "purplesploit validate run RBCD --domain corp.local --as-cred alice --proposal d4e5f6"},
    ]
    render.emit({"proposals": proposals, "private_inputs": "never-print-this"},
                _args("human"), command="discover")
    out = buf.getvalue()
    assert "2 proposal(s)" in out and "full receipts" in out and "--json" in out
    for proposal in proposals:
        assert proposal["id"] in out and proposal["technique"] in out and proposal["host"] in out
        assert "    " + proposal["command"] in out.splitlines()
    assert "never-print-this" not in out


def test_human_pipeline_renders_real_shape():
    report = {"findings_total": 3,
              "executed": [{"technique": "SAM-DUMP", "complete": True},
                           {"technique": "KERBEROAST", "complete": False}],
              "skipped": [{"technique": "LAPS"}], "score": {"scored": False}}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(report, _args("human"), command="pipeline")
    out = buf.getvalue()
    assert "pipeline" in out and "1 proven" in out and "SAM-DUMP" in out
    assert "{" not in out


def test_human_inventory_renders_vulnerable_templates():
    report = {"schema": "purplesploit.adcs-inventory.v1", "status": "complete",
              "ca_count": 1, "template_count": 2, "vulnerable_template_count": 1,
              "certificate_authorities": [{"name": "CORP-CA"}],
              "certificate_templates": [{"name": "User", "esc": []},
                                        {"name": "VulnTemplate", "esc": ["ESC1"]}]}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(report, _args("human"), command="adcs-inventory")
    out = buf.getvalue()
    assert "VulnTemplate" in out and "ESC1" in out and "vulnerable 1" in out
    assert "{" not in out


def test_human_chain_renders_real_shape():
    report = {"schema": "adlab.plan003.chain.v1", "goal": "domain_admin",
              "reached": True, "clean": True, "note": "escalated via ACL path",
              "path": ["GENERIC-ALL", "SHADOW-CREDS", "DCSYNC"], "escalation": "user->DA"}
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(report, _args("human"), command="chain")
    out = buf.getvalue()
    assert "chain" in out and "domain_admin" in out and "reached" in out
    assert "GENERIC-ALL" in out and "DCSYNC" in out and "{" not in out


def test_human_error_message_is_plain_with_remediation():
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit_error({"errors": ["no_terminal"]}, _args("human"))
    out = buf.getvalue()
    assert "No interactive terminal" in out and "no_terminal" in out


def test_human_creds_list_empty_is_readable_not_brackets():
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit([], _args("human"), command="creds")
    assert "no stored credentials" in buf.getvalue()


# ---- error humanization ---------------------------------------------------------
def _boom(*a, **k):
    raise RuntimeError("render failure")


def test_emit_falls_back_to_json_if_any_renderer_raises(monkeypatch):
    monkeypatch.setattr(render, "_render_ioc", _boom)
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit({"schema": "ioc25", "selected": 25}, _args("human"), command="ioc")
    assert json.loads(buf.getvalue())["selected"] == 25        # result preserved, not lost


def test_emit_nondict_render_failure_falls_back_to_json(monkeypatch):
    # the non-dict branch is now INSIDE the fallback (the Medium review finding)
    monkeypatch.setattr(render, "_render_generic", _boom)
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit(["a", "b"], _args("human"), command="run")
    assert json.loads(buf.getvalue()) == ["a", "b"]


def test_emit_error_render_failure_falls_back_to_json(monkeypatch):
    monkeypatch.setattr(render, "_console", _boom)
    buf = io.StringIO()
    with redirect_stdout(buf):
        render.emit_error({"errors": ["x"], "reason": "no_terminal"}, _args("human"))
    assert json.loads(buf.getvalue()) == {"errors": ["x"], "reason": "no_terminal"}


def test_humanize_known_unknown_and_missing_dependency():
    assert render._humanize_code("no_terminal")[0].startswith("No interactive terminal")
    assert render._humanize_code("missing_dependency:nxc")[0].endswith("missing: nxc.")
    # unknown code never renders worse than the raw code
    msg, _fix = render._humanize_code("some_brand_new_code")
    assert msg == "Some brand new code."


# ---- progress is a no-op without a TTY ------------------------------------------
def test_with_progress_noop_without_tty(monkeypatch):
    monkeypatch.setattr(render.sys.stderr, "isatty", lambda: False, raising=False)
    calls = []
    assert render.with_progress("x", lambda: calls.append(1) or "result") == "result"
    assert calls == [1]

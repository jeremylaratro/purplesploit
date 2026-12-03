"""Behavioural tests for the portal Validation page (web/static/js/validation.js), run under
node against a stubbed DOM (tests/unit/api/js/validation_harness.js). Skipped when node is
absent. Covers the Stream-Q web bugs M2/M3/M4 and the L16 UX fixes, plus static checks on
validation.html. No browser, server or network is involved."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3] / "purplesploit" / "web" / "static"
JS = ROOT / "js" / "validation.js"
HTML = ROOT / "validation.html"
HARNESS = Path(__file__).parent / "js" / "validation_harness.js"

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def run_js(scenario: str) -> dict:
    out = subprocess.run(["node", str(HARNESS), str(JS), scenario], capture_output=True,
                         text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_validation_js_is_syntactically_valid():
    assert subprocess.run(["node", "--check", str(JS)], capture_output=True).returncode == 0


@needs_node
def test_m3_techniques_load_without_a_token_and_send_no_auth_header():
    r = run_js("boot_no_token")
    assert any(u.endswith("/techniques") for u in r["calls"])
    assert all("Authorization" not in h for h in r["headers"])           # insecure server: no token
    assert r["options"] == ["KERBEROAST", "RBCD"]


@needs_node
def test_m3_prefill_reloads_list_so_discover_to_run_works():
    r = run_js("prefill_loads_list")
    assert r["value"] == "RBCD" and "delegate_to" in r["hint"]


@needs_node
def test_token_is_optional_but_sent_when_entered():
    r = run_js("token_optional_in_api")
    assert "Authorization" not in r["first"]
    assert r["second"]["Authorization"] == "Bearer tok-1234567890123456"


@needs_node
def test_m2_failed_job_shows_the_real_error_message_escaped():
    h = run_js("finish_failed_job")["html"]
    assert "FAILED" in h and "INCONCLUSIVE" not in h
    assert "ValueError: target is required &lt;b&gt;" in h                # real message, HTML-escaped
    assert "running x" in h                                              # the stream log is kept


@needs_node
def test_m2_complete_job_still_renders_pass():
    h = run_js("finish_complete_job")["html"]
    assert "PASS" in h and "s1" in h and "FAILED" not in h


@needs_node
def test_m4_blank_user_with_proposals_is_refused_client_side():
    r = run_js("discover_blank_user_with_proposals")
    assert r["sent"] == 0                                                # nothing sent
    assert "Proposals need a User" in r["out"] and "&quot;@corp.local&quot;" in r["out"]


@needs_node
def test_m4_discover_sends_user_at_domain_selector_and_surfaces_server_warning():
    r = run_js("discover_sends_selector_and_shows_server_warning")
    assert r["sent"]["as_cred"] == "alice@corp.local" and r["sent"]["proposals"] is True
    assert "UNAUTHENTICATED" in r["out"]                                 # server warning rendered
    assert "alice@corp.local" in r["out"] and "stored credential" in r["out"]   # resolved identity shown
    assert "UNAUTHENTICATED" in r["warn"]                                # live warning under Engagement
    assert r["btn"] is False                                             # button released


@needs_node
def test_m4_unresolved_selector_422_is_shown_and_button_released():
    r = run_js("discover_unresolved_selector_shows_server_reason")
    assert "as_cred_not_found" in r["out"] and "credential store" in r["out"]
    assert r["btn"] is False


@needs_node
def test_m4_engagement_warning_tracks_user_and_secret():
    r = run_js("eng_warning_tracks_inputs")
    assert "UNAUTHENTICATED" in r["w1"] and "alice" in r["w1"]
    assert r["w2"] == "" and r["w3"] == ""


@needs_node
def test_l16_discover_shows_progress_and_locks_the_button():
    r = run_js("discover_progress_indicator")
    assert "spin" in r["during"]["html"] and "elapsed" in r["during"]["html"] and r["during"]["disabled"] is True
    assert r["after"]["disabled"] is False and "elapsed" not in r["after"]["html"]


@needs_node
def test_l16_ca_info_never_renders_truncated_invalid_json():
    r = run_js("ca_info_valid_json")
    assert r["valid"] is True and r["items"] == 41                       # 40 kept + the "more" marker
    assert r["note"] is True


@needs_node
def test_l16_jobs_and_credentials_load_when_their_tab_opens():
    urls = run_js("tab_open_loads_jobs_and_creds")["urls"]
    assert any(u.startswith("GET ") and u.endswith("/api/v1/validation/jobs") for u in urls)
    assert any(u.startswith("POST ") and u.endswith("/creds/list") for u in urls)


@needs_node
def test_l16_jobs_panel_has_per_job_cancel_only_for_active_jobs_and_shows_errors():
    r = run_js("jobs_panel_cancel_and_error")
    assert r["cancelButtons"] == 1 and "cancelJob('aaaa1111')" in r["html"]
    assert "ValueError: &lt;img onerror=x&gt; no target" in r["html"]    # real message, escaped
    assert "<img" not in r["html"]


@needs_node
def test_l16_cancel_posts_to_the_existing_endpoint():
    assert run_js("cancel_job_posts")["call"] == "POST /api/v1/validation/jobs/aaaa1111/cancel"


# ---- static checks on the page ------------------------------------------------------------
def test_page_has_stable_layout_css_progress_and_optional_token_field():
    h = HTML.read_text()
    assert "scrollbar-gutter:stable" in h and ".container{width:100%" in h and ".tbl{overflow-x:auto" in h
    assert 'id="eng-warn"' in h and 'id="btn-discover"' in h and "keyframes vspin" in h
    assert "(optional)" in h and "/static/css/style.css" in h           # token optional; portal theme kept


def test_js_no_longer_gates_technique_loading_on_a_token_or_truncates_json():
    js = JS.read_text()
    assert "if (token()) loadTechniques()" not in js
    assert ".slice(0, 1600)" not in js
    assert "enter the API token" not in js

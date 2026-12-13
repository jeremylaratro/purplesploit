"""S4/S5: playbook recommender, schema/store, and per-step broker-gated execution."""
from types import SimpleNamespace

import pytest

from purplesploit.validation.ad_playbook import (
    recommend_playbook, recommend_from_escalations, validate_playbook, run_playbook,
    PlaybookStore, SCHEMA_VERSION)


def _path():
    return {
        "start": "alice", "target": "Domain Admins", "cost": 3.0,
        "fully_automatable": True, "terminal_effect": "member",
        "steps": [
            {"right": "GenericAll", "effect": "control", "technique": "GENERIC-ALL",
             "automation": "automatable", "source_label": "alice", "target_label": "svc"},
            {"right": "MemberOf", "effect": "member", "technique": None,
             "automation": "structural", "source_label": "svc", "target_label": "Help Desk"},
            {"right": "WriteDacl", "effect": "control", "technique": "WRITE-DACL",
             "automation": "automatable", "source_label": "Help Desk", "target_label": "Domain Admins"},
        ],
    }


def test_recommender_builds_runnable_steps_and_skips_structural():
    pb = recommend_playbook(_path())
    assert pb["schema"] == SCHEMA_VERSION and pb["fully_automatable"] is True
    caps = [s["capability_id"] for s in pb["steps"]]
    assert caps == ["validation/GENERIC-ALL", "validation/WRITE-DACL"]   # structural MemberOf skipped
    assert validate_playbook(pb) == []


def test_recommender_lists_manual_steps_separately():
    path = _path()
    path["steps"].append({"right": "ESC8", "effect": "control", "technique": None,
                          "automation": "manual_actionable", "source_label": "x", "target_label": "CA"})
    pb = recommend_playbook(path)
    assert any(m["automation"] == "manual_actionable" for m in pb["manual_steps"])
    assert "ESC8" not in [s.get("edge_condition") for s in pb["steps"]]   # never auto-executable


def test_validate_rejects_non_registry_capability():
    bad = {"schema": SCHEMA_VERSION, "steps": [{"capability_id": "rm -rf /", "params": {}}]}
    assert any("registry id" in e for e in validate_playbook(bad))


def test_store_roundtrip_private_perms(tmp_path):
    store = PlaybookStore(tmp_path)
    pb = recommend_playbook(_path())
    path = store.save("pb1", pb)
    assert path.stat().st_mode & 0o777 == 0o600
    assert store.list_ids() == ["pb1"] and store.load("pb1")["target"] == "Domain Admins"


class _Broker:
    def __init__(self, registry=None, fail=None):
        self.registry = registry if registry is not None else {"validation/GENERIC-ALL", "validation/WRITE-DACL"}
        self.fail = fail or set()
        self.calls = []
    def run(self, cap_id, runtime, *, target_or_finding=None, confirm_destructive=False, **kw):
        self.calls.append((cap_id, confirm_destructive))
        status = "error" if cap_id in self.fail else "complete"
        return SimpleNamespace(public={"capability_id": cap_id, "status": status})


def test_run_playbook_preview_executes_nothing():
    b = _Broker()
    out = run_playbook(recommend_playbook(_path()), b, runtime=object(), execute=False)
    assert out["executed"] is False and out["steps_run"] == 0
    assert b.calls == []                               # preview must run NOTHING (even reads)
    assert all(r.get("planned") for r in out["results"])


def test_run_playbook_executes_only_confirmed_index_not_blanket():
    b = _Broker()
    pb = recommend_playbook(_path())   # idx0 GENERIC-ALL, idx1 WRITE-DACL (advisory -> skipped anyway)
    out = run_playbook(pb, b, runtime=object(), execute=True, confirmed_steps={0})
    # only the explicitly-confirmed index runs, with confirmation; the other is planned
    assert b.calls == [("validation/GENERIC-ALL", True)]
    assert any(r.get("planned") for r in out["results"] if r["index"] == 1)


def test_run_playbook_truthy_non_true_execute_runs_nothing():
    b = _Broker()
    # execute="false" is truthy but not `is True` -> must NOT execute
    out = run_playbook(recommend_playbook(_path()), b, runtime=object(), execute="false",
                       confirmed_steps={0, 1})
    assert out["executed"] is False and b.calls == []


def test_run_playbook_skips_non_automatable_and_unregistered_steps():
    b = _Broker(registry={"validation/GENERIC-ALL"})
    pb = {"schema": "ad-playbook-1", "steps": [
        {"order": 1, "capability_id": "validation/GENERIC-ALL", "automation": "automatable", "params": {}},
        {"order": 2, "capability_id": "validation/WRITE-DACL", "automation": "advisory", "params": {}},
        {"order": 3, "capability_id": "validation/; id", "automation": "automatable", "params": {}},
        {"order": 4, "capability_id": "validation/UNREGISTERED", "automation": "automatable", "params": {}},
    ]}
    out = run_playbook(pb, b, runtime=object(), execute=True, confirmed_steps={0, 1, 2, 3})
    assert [c[0] for c in b.calls] == ["validation/GENERIC-ALL"]   # only the registered automatable step ran
    skips = {r["capability_id"]: r.get("skipped") for r in out["results"] if "skipped" in r}
    assert skips["validation/WRITE-DACL"] == "not_automatable"
    assert skips["validation/; id"] == "unregistered_capability"
    assert skips["validation/UNREGISTERED"] == "unregistered_capability"


def test_validate_rejects_duplicate_order():
    bad = {"schema": SCHEMA_VERSION, "steps": [
        {"order": 1, "capability_id": "validation/A", "params": {}},
        {"order": 1, "capability_id": "validation/B", "params": {}}]}
    assert any("duplicate step 'order'" in e for e in validate_playbook(bad))

"""ad-auto: all-principals auto start-set (S1) and the explanation layer (S2)."""
import json

from purplesploit.interop.bloodhound import import_bloodhound
from purplesploit.validation.ad_search import find_escalations, _auto_start_ids
from purplesploit.validation.ad_classify import classify
from purplesploit.validation.ad_explain import explain_step, explain_path, annotate_paths

DOM = "S-1-5-21-5-5-5"
ALICE = f"{DOM}-1105"
BOB = f"{DOM}-1106"
DC = f"{DOM}-1500"
DA = f"{DOM}-512"


def _graph(tmp_path, alice_props=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    users = {"meta": {"type": "users", "version": 5}, "data": [
        {"ObjectIdentifier": ALICE,
         "Properties": {"name": "ALICE@CORP.LOCAL", "trustedtoauth": True, **(alice_props or {})},
         "AllowedToDelegate": [{"ObjectIdentifier": DC, "ObjectType": "Computer"}]},
        {"ObjectIdentifier": BOB, "Properties": {"name": "BOB@CORP.LOCAL"}},
    ]}
    computers = {"meta": {"type": "computers", "version": 5}, "data": [
        {"ObjectIdentifier": DC, "Properties": {"name": "DC01.CORP.LOCAL", "isdc": True}},
    ]}
    (tmp_path / "u.json").write_text(json.dumps(users))
    (tmp_path / "c.json").write_text(json.dumps(computers))
    return import_bloodhound(tmp_path)


# ---- S1: all-principals auto start-set ----
def test_auto_start_finds_path_without_controlled(tmp_path):
    graph = _graph(tmp_path / "a1")
    # explicit start finds ALICE -> DC
    explicit = find_escalations(graph, controlled=[ALICE])
    assert any(p["target"] == "DC01.CORP.LOCAL" for p in explicit["paths"])
    # auto start (no controlled) surfaces the same path from the all-principals set
    auto = find_escalations(graph, auto_start=True)
    assert any(p["start"] == "ALICE@CORP.LOCAL" and p["target"] == "DC01.CORP.LOCAL"
               for p in auto["paths"])


def test_auto_start_excludes_high_value_principals(tmp_path):
    graph = _graph(tmp_path / "a2")
    hv = set(classify(graph)["high_value"])
    start = _auto_start_ids(graph, hv)
    labels = {graph.nodes[i].label for i in start}
    assert "ALICE@CORP.LOCAL" in labels and "BOB@CORP.LOCAL" in labels
    assert "DC01.CORP.LOCAL" not in labels           # the DC is a target, never an auto start


def test_owned_marks_included_without_narrowing(tmp_path):
    graph = _graph(tmp_path / "a3", alice_props={"owned": True})
    hv = set(classify(graph)["high_value"])
    start = {graph.nodes[i].label for i in _auto_start_ids(graph, hv)}
    # the owned node is a start, but a stray owned marker must NOT drop the other principals
    assert "ALICE@CORP.LOCAL" in start and "BOB@CORP.LOCAL" in start
    assert "DC01.CORP.LOCAL" not in start            # the high-value target is still not a start


def test_owned_high_value_node_is_included_as_start(tmp_path):
    graph = _graph(tmp_path / "a3b")
    for node in graph.nodes.values():
        if node.label == "DC01.CORP.LOCAL":
            node.properties["owned"] = True           # you already control the DC
    hv = set(classify(graph)["high_value"])
    start = {graph.nodes[i].label for i in _auto_start_ids(graph, hv)}
    assert "DC01.CORP.LOCAL" in start                 # an owned high-value node is still a start


def test_explicit_controlled_ignores_auto_start(tmp_path):
    graph = _graph(tmp_path / "a4")
    res = find_escalations(graph, controlled=[BOB], auto_start=True)
    # BOB has no outbound escalation, and auto_start must not widen an explicit start-set
    assert all(p["start"] == "BOB@CORP.LOCAL" for p in res["paths"])


def test_auto_start_skipped_when_controlled_given_but_unmatched(tmp_path):
    graph = _graph(tmp_path / "a5")
    # a controlled selector that resolves to nothing (e.g. a typo) must NOT silently widen to all
    res = find_escalations(graph, controlled=["no-such-principal"], auto_start=True)
    assert res["path_count"] == 0


# ---- S2: explanation layer ----
def _step(**kw):
    base = {"source_label": "SVC01", "target_label": "DC01", "right": "", "technique": None,
            "effect": "compromise", "automation": "automatable", "confidence": "observed",
            "notes": ""}
    base.update(kw)
    return base


def test_explain_step_uses_technique_template():
    s = _step(right="AllowedToDelegate", technique="CONSTRAINED-DELEG-PT")
    text = explain_step(s)
    assert "SVC01" in text and "DC01" in text and "protocol transition" in text.lower()


def test_explain_step_structural_right_without_technique():
    s = _step(right="HasSIDHistory", technique=None, effect="member", automation="structural")
    text = explain_step(s)
    assert "SID history" in text and "structural" in text.lower()


def test_explain_step_unknown_right_falls_back_to_effect():
    s = _step(right="SomeNovelRight", technique=None, effect="credential",
              automation="manual_actionable", notes="n")
    text = explain_step(s)
    assert "DC01" in text and "manual" in text.lower()


def test_explain_step_marks_inferred_confidence():
    s = _step(right="AllowedToDelegate", technique=None, confidence="inferred",
              automation="manual_actionable")
    assert "[inferred]" in explain_step(s)


def test_explain_path_header_and_steps():
    path = {"start": "SVC01", "target": "DC01", "hops": 1, "cost": 2.0,
            "fully_automatable": True, "terminal_effect": "compromise", "terminal_compromised": True,
            "steps": [_step(right="AllowedToDelegate", technique="CONSTRAINED-DELEG-PT")]}
    text = explain_path(path)
    assert "SVC01 -> DC01" in text and "takeover" in text and "1. " in text


def test_annotate_paths_adds_explanations_without_mutating_input():
    esc = {"paths": [{"start": "SVC01", "target": "DC01", "hops": 1, "cost": 2.0,
                      "fully_automatable": True, "terminal_effect": "compromise",
                      "terminal_compromised": True,
                      "steps": [_step(right="AllowedToDelegate", technique="CONSTRAINED-DELEG-PT")]}]}
    out = annotate_paths(esc)
    assert "explanation" in out["paths"][0]
    assert "explanation" in out["paths"][0]["steps"][0]
    assert "explanation" not in esc["paths"][0]            # input not mutated

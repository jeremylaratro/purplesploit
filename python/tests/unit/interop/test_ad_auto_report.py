"""Tests for the self-contained AD auto-analysis report."""
from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.interop.ad_report import render_report


def _report_data():
    graph = AttackGraph()
    hostile = graph.add_node(
        NodeType.USER,
        '<img src=x onerror=alert(1)>',
        identifier="hostile",
        properties={"controlled": True},
    )
    target = graph.add_node(
        NodeType.GROUP,
        "DOMAIN ADMINS@CORP.LOCAL",
        identifier="target",
        properties={"high_value": True},
    )
    graph.add_edge(hostile.id, target.id, EdgeType.ACL_RIGHT)
    escalations = {
        "catalog_version": "test",
        "classification": {},
        "path_count": 1,
        "paths": [{
            "start": hostile.label,
            "target": target.label,
            "target_id": target.id,
            "cost": 1.0,
            "hops": 1,
            "fully_automatable": True,
            "terminal_effect": "compromise",
            "terminal_compromised": True,
            "steps": [{
                "right": "GenericAll",
                "effect": "compromise",
                "technique": "SHADOW-CREDS",
                "automation": "automatable",
                "confidence": "direct",
                "cost": 1.0,
                "notes": "",
                "source_id": hostile.id,
                "target_id": target.id,
                "source_label": hostile.label,
                "target_label": target.label,
            }],
        }],
    }
    return graph, escalations


def test_render_report_is_self_contained_annotated_and_xss_safe():
    graph, escalations = _report_data()
    report = render_report(graph, escalations)

    assert report.startswith("<!DOCTYPE html>")
    assert report.count("<!DOCTYPE html>") == 1
    assert "DOMAIN ADMINS@CORP.LOCAL" in report
    assert "Path: &lt;img src=x onerror=alert(1)&gt; -&gt; DOMAIN ADMINS@CORP.LOCAL" in report
    assert "add a shadow credential" in report
    assert "purplesploit-cli registry run &#x27;validation/SHADOW-CREDS&#x27;" in report
    assert "<img src=x onerror=alert(1)>" not in report
    assert "&lt;img src=x onerror=alert(1)&gt;" in report
    assert "\\u003cimg src=x onerror=alert(1)\\u003e" in report
    assert "<script src" not in report.lower()
    assert "http://" not in report.lower()
    assert "https://" not in report.lower()

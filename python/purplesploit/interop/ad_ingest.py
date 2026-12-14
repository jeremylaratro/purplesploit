"""Unified AD ingestion: merge all sources into one canonical graph (design G5).

One `AttackGraph` + one `IdentityIndex`. AD-identity sources (BloodHound, ldapdomaindump,
bloodyAD) populate principals/computers by SID/FQDN first; the aranum network-enum
overlay then attaches host/service facts to those same canonical computers. The result
is a single redacted, de-duplicated AD graph plus a per-source summary.

Any subset of sources may be supplied. This is the one call the CLI/TUI/web AD surfaces
share so the graph is identical across them.
"""
from __future__ import annotations

from typing import Any, Optional

from purplesploit.core.attack_graph import AttackGraph
from .ad_identity import IdentityIndex
from .ad_redaction import sanitize_graph
from .ldapdomaindump import import_ldapdomaindump
from .bloodyad import import_bloodyad
from .aranum_overlay import overlay_aranum


def ingest_ad(*, bloodhound: Any = None, ldapdomaindump: Any = None,
              bloodyad: Any = None, aranum: Any = None,
              graph: Optional[AttackGraph] = None) -> tuple[AttackGraph, dict]:
    """Merge the supplied AD sources into one canonical graph.

    Returns ``(graph, summary)``. ``summary`` carries per-source node/edge/overlay counts.
    """
    graph = graph if graph is not None else AttackGraph()
    index = IdentityIndex(graph)
    summary: dict = {}

    if bloodhound is not None:
        from .bloodhound import import_bloodhound
        before = len(graph.nodes)
        import_bloodhound(bloodhound, graph)
        summary["bloodhound"] = {"nodes_added": len(graph.nodes) - before}
        # Adopt BloodHound's `bloodhound:<SID>` nodes into the index NOW, before the LDAP
        # importers run, so ldapdomaindump/bloodyAD principals join them by SID instead of
        # creating a duplicate twin (Claude audit C/16).
        summary["adopted_bloodhound"] = index.adopt_existing()

    if ldapdomaindump is not None:
        before = len(graph.nodes)
        import_ldapdomaindump(ldapdomaindump, graph, index)
        summary["ldapdomaindump"] = {"nodes_after": len(graph.nodes), "added": len(graph.nodes) - before}

    if bloodyad is not None:
        before = len(graph.nodes)
        import_bloodyad(bloodyad, graph, index)
        summary["bloodyad"] = {"nodes_after": len(graph.nodes), "added": len(graph.nodes) - before}

    # Re-adopt before the aranum overlay so host/service facts also join computers created
    # by importers that bypass the index (bloodyAD's --bh zip path).
    summary["adopted"] = index.adopt_existing()

    if aranum is not None:
        if hasattr(aranum, "observations"):
            bundle = aranum
        else:
            from .aranum import import_aranum_bundle
            bundle = import_aranum_bundle(aranum)
        summary["aranum"] = overlay_aranum(graph, bundle, index)

    # The single deny-by-default safety boundary: drop raw-record metadata blobs and
    # redact every node/edge property+metadata before the graph leaves ingestion, so no
    # consumer (web/TUI/S2/serialization) can observe a live secret -- including the
    # BloodHound importer's retained Properties (diff review BLOCKER 1).
    sanitize_graph(graph)
    summary["totals"] = {"nodes": len(graph.nodes), "edges": len(graph.edges)}
    return graph, summary

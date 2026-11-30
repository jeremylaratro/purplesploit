"""Deterministic inventory of declared technique handoff signals.

A declared state overlap or a credential producer is a *candidate* handoff,
not proof that the second recipe can run in a particular environment. The
pairwise completion gate reviews these candidates against target binding,
credential type, permissions, and observed proof before claiming compatibility.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .executors import IMPLEMENTED, get_executor
from .executors.base import ValidationExecutor
from .probes import PROBE_REGISTRY


_PAIR_REVIEW = Path(__file__).resolve().parents[1] / "capabilities" / "ioc25_pairs.json"


def ioc25_reviewed_pairs() -> dict:
    """Classify IOC25 handoffs without turning a static candidate into proof.

    A compatible row means a specific ordered handoff has a reviewed live
    operator receipt. It does not mean that pair works for every target or
    credential. Unknown rows remain work for the pairwise completion gate.
    """
    from purplesploit.capabilities.ioc import ioc25_manifest

    names = [row["id"] for row in ioc25_manifest()["techniques"]]
    selected = set(names)
    review = json.loads(_PAIR_REVIEW.read_text(encoding="utf-8"))
    if review.get("schema") != "purplesploit.ioc25.pair-review.v1":
        raise ValueError("unsupported_ioc25_pair_review")
    compatible = {}
    for row in review["compatible"]:
        key = row["source"], row["successor"]
        if (key in compatible or key[0] not in selected or key[1] not in selected
                or not isinstance(row.get("evidence"), str) or not row["evidence"]):
            raise ValueError("invalid_ioc25_compatible_pair")
        compatible[key] = row["evidence"]
    terminal = set(review["terminal_without_product"])
    if len(terminal) != len(review["terminal_without_product"]):
        raise ValueError("duplicate_ioc25_terminal_source")
    for source in terminal:
        if source not in selected:
            raise ValueError("unknown_ioc25_terminal_source")
        edge = get_executor(source)
        if (edge.recovers_credentials or edge.eff or
                type(edge).can_gain_identity is not ValidationExecutor.can_gain_identity):
            raise ValueError("terminal_source_has_declared_product")
    pairs = []
    for source in names:
        for successor in names:
            key = source, successor
            if key in compatible:
                pairs.append({"source": source, "successor": successor,
                              "status": "compatible", "basis": "reviewed_live_handoff",
                              "evidence": compatible[key]})
            elif source in terminal:
                pairs.append({"source": source, "successor": successor,
                              "status": "incompatible", "basis": "terminal_no_typed_product"})
            else:
                pairs.append({"source": source, "successor": successor,
                              "status": "unknown", "basis": "handoff_not_yet_reviewed"})
    counts = {status: sum(row["status"] == status for row in pairs)
              for status in ("compatible", "incompatible", "unknown")}
    return {"schema": "purplesploit.ioc25.pair-matrix.v1", "techniques": names,
            "pairs": pairs, "summary": {"ordered_pairs": len(pairs), **counts}}


def inventory() -> dict:
    """Describe all registered techniques and every ordered pair, including self pairs."""
    techniques = {}
    for name in sorted(IMPLEMENTED):
        edge = get_executor(name)
        techniques[name] = {
            "pre": sorted(edge.pre),
            "eff": sorted(edge.eff),
            "dynamic_pre": type(edge).chain_pre is not ValidationExecutor.chain_pre,
            "dynamic_eff": type(edge).chain_eff is not ValidationExecutor.chain_eff,
            "credential_producer": bool(edge.recovers_credentials),
            "conditional_identity_gain": (
                type(edge).can_gain_identity is not ValidationExecutor.can_gain_identity),
            "mutating": bool(edge.mutating),
            "retention_supported": bool(edge.retention_supported),
            "verified_recipe": bool(edge.verified_recipe),
            "probe_registered": name in PROBE_REGISTRY,
        }

    pairs = []
    for source, front in techniques.items():
        for successor, back in techniques.items():
            signals = []
            overlap = sorted(set(front["eff"]) & set(back["pre"]))
            if overlap:
                signals.append("declared_state_overlap")
            if front["credential_producer"] and back["probe_registered"]:
                signals.append("credential_rescan_candidate")
            if front["conditional_identity_gain"]:
                signals.append("conditional_identity_gain_requires_review")
            if front["dynamic_eff"] or back["dynamic_pre"]:
                signals.append("dynamic_state_requires_finding")
            pairs.append({
                "source": source,
                "successor": successor,
                "status": "candidate" if overlap or (
                    front["credential_producer"] and back["probe_registered"]
                ) else "unestablished",
                "signals": signals,
                "shared_states": overlap,
            })
    return {
        "schema": "purplesploit.handoff-inventory.v1",
        "techniques": techniques,
        "pairs": pairs,
        "summary": {
            "techniques": len(techniques),
            "ordered_pairs": len(pairs),
            "candidates": sum(pair["status"] == "candidate" for pair in pairs),
            "unestablished": sum(pair["status"] == "unestablished" for pair in pairs),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect declared technique handoff signals")
    parser.add_argument("--matrix", action="store_true", help="include every ordered pair")
    parser.add_argument("--ioc25", action="store_true",
                        help="show reviewed IOC25 pair classifications")
    args = parser.parse_args(argv)
    result = ioc25_reviewed_pairs() if args.ioc25 else inventory()
    if not args.matrix:
        result.pop("pairs")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Deterministic inventory of declared technique handoff signals.

A declared state overlap or a credential producer is a *candidate* handoff,
not proof that the second recipe can run in a particular environment. The
pairwise completion gate reviews these candidates against target binding,
credential type, permissions, and observed proof before claiming compatibility.
"""
from __future__ import annotations

import argparse
import json

from .executors import IMPLEMENTED, get_executor
from .executors.base import ValidationExecutor
from .probes import PROBE_REGISTRY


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
    args = parser.parse_args(argv)
    result = inventory()
    if not args.matrix:
        result.pop("pairs")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

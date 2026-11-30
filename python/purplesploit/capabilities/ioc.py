"""Fixed initial operational capability inventory and honest readiness snapshot.

Registration and recipe verification are *inputs* to the IOC gate, not a claim
that live proof, operator review, or compatible technique handoffs have passed.
"""
from __future__ import annotations

import json
from pathlib import Path


_MANIFEST = Path(__file__).with_name("ioc25.json")


def ioc25_manifest() -> dict:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("schema") != "purplesploit.ioc25.v1":
        raise ValueError("unsupported_ioc_manifest")
    rows = manifest.get("techniques")
    if not isinstance(rows, list) or len(rows) != 25:
        raise ValueError("ioc25_requires_25_techniques")
    ids = [row["id"] for row in rows]
    if len(set(ids)) != len(ids):
        raise ValueError("ioc25_duplicate_technique")
    return manifest


def ioc25_status() -> dict:
    """Report only facts observable from the shipped executor registry.

    The separate evidence gate cannot close until every row has independent
    proof and the operator-reviewed chain workflow is exercised. Keeping it
    open here prevents a registered or recipe-known executor being mistaken
    for a proved, interchangeable capability.
    """
    from purplesploit.validation.executors import REGISTRY

    manifest = ioc25_manifest()
    rows = []
    for item in manifest["techniques"]:
        cls = REGISTRY.get(item["id"])
        rows.append({
            "technique": item["id"],
            "family": item["family"],
            "required_variants": item.get("required_variants", []),
            "registered": cls is not None,
            "recipe_verified": bool(cls and cls.verified_recipe),
            "ioc_certified": False,
        })
    return {
        "schema": "purplesploit.ioc25.status.v1",
        "selected": len(rows),
        "registered": sum(row["registered"] for row in rows),
        "recipe_verified": sum(row["recipe_verified"] for row in rows),
        "ioc_certified": 0,
        "gate": "open",
        "gate_reason": "IOC proof matrix and operator-reviewed handoff evidence pending",
        "techniques": rows,
    }

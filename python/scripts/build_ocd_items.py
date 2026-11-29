"""Build the package-local Orange Cyberdefense item index from the pinned taxonomy."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "docs/research/data/ocd-ad-mindmap-2025.03.taxonomy.json"
DESTINATION = ROOT / "python/purplesploit/capabilities/ocd_items.json"


def build() -> dict:
    raw = SOURCE.read_bytes()
    taxonomy = json.loads(raw)
    items = []
    for category, group in taxonomy["categories"].items():
        if category == "authors":
            continue
        for subject_index, subject in enumerate(group["subjects"]):
            for item_index, item in enumerate(subject["items"]):
                items.append({
                    "id": f"{category}/{subject_index}/{item_index}",
                    "category": category,
                    "subject": subject["title"],
                    "depth": item["d"],
                    "command": item["cmd"],
                    "text": item["t"],
                })
    return {
        "schema": "ocd-items/1",
        "source": SOURCE.name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "items": items,
    }


if __name__ == "__main__":
    doc = build()
    lines = [
        "{",
        f'  "schema": {json.dumps(doc["schema"])},',
        f'  "source": {json.dumps(doc["source"])},',
        f'  "source_sha256": {json.dumps(doc["source_sha256"])},',
        '  "items": [',
    ]
    for index, item in enumerate(doc["items"]):
        suffix = "," if index + 1 < len(doc["items"]) else ""
        lines.append("    " + json.dumps(item, ensure_ascii=False) + suffix)
    lines.extend(["  ]", "}"])
    DESTINATION.write_text("\n".join(lines) + "\n", encoding="utf-8")

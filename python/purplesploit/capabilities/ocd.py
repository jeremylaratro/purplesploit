"""OCD Active Directory mind-map capability registry.

Loads the parsed Orange Cyberdefense AD mind map (v2025.03) coverage registry and
reports, for each of the 17 attack-phase categories, which PurpleSploit modules back
it and what is still missing. This is the executable spine that relates the mind-map
methodology to the module system.

Data: ``ocd_registry.json`` (generated from the parsed taxonomy; see
``docs/research/OCD-AD-MINDMAP-CAPABILITY-MAPPING-16NOV2026.md``).

``module_status`` per category — operator-facing: can this run as provisioned?
  HAVE    – one or more backing modules cover the core subjects, and the
            denominator tool is in the provisioning bundle
  PARTIAL – core subjects backed, key operations still need a module
  STUB    – the denominator tool exists but no module wraps the OCD operation yet
  GAP     – not runnable as provisioned: the denominator tool is absent from the
            bundle, even if in-repo module code exists (that code is recorded in
            ``backing_modules`` and the bundling gap in ``missing_modules``)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REGISTRY_PATH = Path(__file__).with_name("ocd_registry.json")
_SUBJECT_PATH = Path(__file__).with_name("ocd_subject_coverage.json")
_ITEM_INDEX_PATH = Path(__file__).with_name("ocd_items.json")
_ITEM_CLAIMS_PATH = Path(__file__).with_name("ocd_item_coverage.json")
_MODULES_ROOT = Path(__file__).resolve().parent.parent / "modules"
_PACKAGE_ROOT = _MODULES_ROOT.parent

STATUSES = ("HAVE", "PARTIAL", "STUB", "GAP")


@dataclass(frozen=True)
class Category:
    key: str
    title: str
    subjects: tuple[str, ...]
    denominator_capabilities: tuple[str, ...]
    backing_modules: tuple[str, ...]
    missing_modules: tuple[str, ...]
    module_status: str
    mapping_verdict: str


@dataclass(frozen=True)
class SubjectCoverage:
    category: str
    subject: str
    module_scope: str
    executors: tuple[str, ...]
    modules: tuple[str, ...]
    recipe_verified: bool


@dataclass(frozen=True)
class ItemCoverage:
    id: str
    category: str
    subject: str
    text: str
    depth: int
    command: bool
    module_scope: str
    executors: tuple[str, ...]
    modules: tuple[str, ...]
    recipe_verified: bool


def load_registry(path: Path | None = None) -> dict[str, Any]:
    """Load and lightly validate the registry document."""
    doc = json.loads((path or _REGISTRY_PATH).read_text(encoding="utf-8"))
    cats = doc.get("categories")
    if not isinstance(cats, list) or len(cats) != 17:
        raise ValueError(f"registry must hold 17 categories, found {len(cats) if isinstance(cats, list) else 'n/a'}")
    seen = set()
    for c in cats:
        key = c.get("key")
        if key in seen:
            raise ValueError(f"duplicate category key: {key}")
        seen.add(key)
        if c.get("module_status") not in STATUSES:
            raise ValueError(f"{key}: bad module_status {c.get('module_status')!r}")
    return doc


def categories(path: Path | None = None) -> list[Category]:
    doc = load_registry(path)
    return [
        Category(
            key=c["key"],
            title=c["title"],
            subjects=tuple(c.get("subjects", ())),
            denominator_capabilities=tuple(c.get("denominator_capabilities", ())),
            backing_modules=tuple(c.get("backing_modules", ())),
            missing_modules=tuple(c.get("missing_modules", ())),
            module_status=c["module_status"],
            mapping_verdict=c.get("mapping_verdict", "?"),
        )
        for c in doc["categories"]
    ]


def _module_file(ref: str) -> Path:
    """Resolve a module ref, including operator validation modules, to a file."""
    path = Path(ref)
    parts = path.parts
    if path.is_absolute() or not parts or any(part in (".", "..") for part in parts):
        return _MODULES_ROOT / "__invalid__.py"
    if parts[0] == "validation":
        return _PACKAGE_ROOT / f"{ref}.py"
    return _MODULES_ROOT / f"{ref}.py"


def validate_backing_modules(path: Path | None = None) -> list[tuple[str, str]]:
    """Return (category_key, module_ref) pairs whose backing module file is absent.

    An empty list means every claimed backing module resolves to a real file —
    the registry does not over-claim coverage.
    """
    stale: list[tuple[str, str]] = []
    for c in categories(path):
        for ref in c.backing_modules:
            if not _module_file(ref).is_file():
                stale.append((c.key, ref))
    return stale


def subject_coverage(path: Path | None = None) -> list[SubjectCoverage]:
    """Audit each mapped mind-map subject against the live executor registry.

    An absent claim is explicitly UNMAPPED. A claim is never inferred from a
    category's broad backing-module list, and a missing executor is an error
    rather than silently counted as implemented.
    """
    from purplesploit.validation.executors import REGISTRY, IMPLEMENTED

    subjects = [(cat.key, title) for cat in categories() for title in cat.subjects]
    known = set(subjects)
    claims = json.loads((path or _SUBJECT_PATH).read_text(encoding="utf-8"))
    if claims.get("schema") != "ocd-subject-coverage/1":
        raise ValueError("unsupported subject coverage schema")
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for claim in claims.get("claims", []):
        key = (claim.get("category"), claim.get("subject"))
        if key not in known or key in by_key:
            raise ValueError(f"unknown or duplicate subject: {key!r}")
        if claim.get("module_scope") not in ("PARTIAL", "COMPLETE"):
            raise ValueError(f"{key!r}: invalid module_scope")
        executors = claim.get("executors", [])
        modules = claim.get("modules", [])
        if (not isinstance(executors, list) or not isinstance(modules, list)
                or not (executors or modules)
                or len(set(executors)) != len(executors)
                or len(set(modules)) != len(modules)):
            raise ValueError(f"{key!r}: expected unique executor or module names")
        stale = [name for name in executors if name not in IMPLEMENTED]
        if stale:
            raise ValueError(f"{key!r}: unimplemented executors {stale!r}")
        stale_modules = [name for name in modules if not _module_file(name).is_file()]
        if stale_modules:
            raise ValueError(f"{key!r}: absent modules {stale_modules!r}")
        by_key[key] = claim
    return [
        SubjectCoverage(
            category=category, subject=subject,
            module_scope=by_key[(category, subject)]["module_scope"]
            if (category, subject) in by_key else "UNMAPPED",
            executors=tuple(by_key[(category, subject)]["executors"])
            if (category, subject) in by_key and "executors" in by_key[(category, subject)] else (),
            modules=tuple(by_key[(category, subject)]["modules"])
            if (category, subject) in by_key and "modules" in by_key[(category, subject)] else (),
            recipe_verified=bool(by_key[(category, subject)].get("executors"))
            and all(REGISTRY[name].verified_recipe
                    for name in by_key[(category, subject)].get("executors", []))
            and not by_key[(category, subject)].get("modules")
            if (category, subject) in by_key else False,
        )
        for category, subject in subjects
    ]


def item_coverage(claims_path: Path | None = None,
                  index_path: Path | None = None) -> list[ItemCoverage]:
    """Join every pinned map item to an explicit, validated module claim.

    A command spelling is a map item, not automatically a distinct technique.
    Claims require a real executor or module and never inherit broad subject
    coverage. Unclaimed items remain visible as UNMAPPED.
    """
    from purplesploit.validation.executors import REGISTRY, IMPLEMENTED

    index = json.loads((index_path or _ITEM_INDEX_PATH).read_text(encoding="utf-8"))
    if index.get("schema") != "ocd-items/1":
        raise ValueError("unsupported item index schema")
    items = index.get("items")
    if not isinstance(items, list):
        raise ValueError("item index must be a list")
    by_id = {item["id"]: item for item in items}
    if len(by_id) != len(items):
        raise ValueError("duplicate item id")
    claims = json.loads((claims_path or _ITEM_CLAIMS_PATH).read_text(encoding="utf-8"))
    if claims.get("schema") != "ocd-item-coverage/1":
        raise ValueError("unsupported item coverage schema")
    by_claim: dict[str, dict[str, Any]] = {}
    for claim in claims.get("claims", []):
        item_id = claim.get("id")
        if item_id not in by_id or item_id in by_claim:
            raise ValueError(f"unknown or duplicate item: {item_id!r}")
        if claim.get("scope") not in ("PARTIAL", "IMPLEMENTED"):
            raise ValueError(f"{item_id}: invalid item scope")
        executors = claim.get("executors", [])
        modules = claim.get("modules", [])
        if (not isinstance(executors, list) or not isinstance(modules, list)
                or not (executors or modules)
                or len(set(executors)) != len(executors)
                or len(set(modules)) != len(modules)):
            raise ValueError(f"{item_id}: expected unique executor or module names")
        stale = [name for name in executors if name not in IMPLEMENTED]
        stale_modules = [name for name in modules if not _module_file(name).is_file()]
        if stale or stale_modules:
            raise ValueError(f"{item_id}: missing refs {stale + stale_modules!r}")
        by_claim[item_id] = claim
    rows = []
    for item in items:
        claim = by_claim.get(item["id"], {})
        executors = tuple(claim.get("executors", ()))
        modules = tuple(claim.get("modules", ()))
        rows.append(ItemCoverage(
            id=item["id"], category=item["category"], subject=item["subject"],
            text=item["text"], depth=item["depth"], command=item["command"],
            module_scope=claim.get("scope", "UNMAPPED"),
            executors=executors, modules=modules,
            recipe_verified=bool(executors) and not modules
            and all(REGISTRY[name].verified_recipe for name in executors),
        ))
    return rows


def item_report() -> str:
    rows = item_coverage()
    counts = {state: sum(row.module_scope == state for row in rows)
              for state in ("IMPLEMENTED", "PARTIAL", "UNMAPPED")}
    lines = [
        f"OCD items: {len(rows)} total; "
        + ", ".join(f"{state.lower()} {count}" for state, count in counts.items()),
        "One command row may be an alternative spelling of a technique; status is an explicit claim.",
    ]
    for row in rows:
        names = ",".join((*row.executors, *row.modules)) or "-"
        verified = ("verified" if row.recipe_verified else "not-verified")
        lines.append(f"{row.id} | {row.subject} | {row.module_scope} | {names} | "
                     f"{verified} | {row.text}")
    return "\n".join(lines)


def subject_report(path: Path | None = None) -> str:
    rows = subject_coverage(path)
    counts = {state: sum(row.module_scope == state for row in rows)
              for state in ("COMPLETE", "PARTIAL", "UNMAPPED")}
    lines = [
        f"OCD subjects: {len(rows)} total; "
        + ", ".join(f"{state.lower()} {count}" for state, count in counts.items()),
        "Recipe verification is per mapped executor, not proof of an entire broad subject.",
    ]
    for row in rows:
        names = ",".join((*row.executors, *row.modules)) or "-"
        verified = ("n/a" if not row.executors else
                    "verified" if row.recipe_verified else "unverified")
        lines.append(f"{row.category} | {row.subject} | {row.module_scope} | {names} | {verified}")
    return "\n".join(lines)


def coverage_report(path: Path | None = None) -> str:
    cats = categories(path)
    counts = {s: sum(1 for c in cats if c.module_status == s) for s in STATUSES}
    lines = [
        "OCD AD mind-map — PurpleSploit capability coverage",
        f"  module_status: " + " · ".join(f"{s} {counts[s]}" for s in STATUSES),
        "",
        f"  {'category':22} {'status':8} {'verdict':8} backing / missing",
    ]
    for c in cats:
        lines.append(
            f"  {c.key:22} {c.module_status:8} {c.mapping_verdict:8} "
            f"{len(c.backing_modules)} / {len(c.missing_modules)}"
        )
    stale = validate_backing_modules(path)
    lines.append("")
    lines.append(
        "  backing modules all resolve to files."
        if not stale
        else f"  STALE backing refs: {stale}"
    )
    if path is None:
        subjects = subject_coverage()
        lines.append(
            f"  Subject audit: {sum(s.module_scope == 'COMPLETE' for s in subjects)} complete, "
            f"{sum(s.module_scope == 'PARTIAL' for s in subjects)} partial, "
            f"{sum(s.module_scope == 'UNMAPPED' for s in subjects)} unmapped; "
            "run with --subjects for the individual ledger."
        )
        items = item_coverage()
        lines.append(
            f"  Item audit: {sum(i.module_scope == 'IMPLEMENTED' for i in items)} implemented, "
            f"{sum(i.module_scope == 'PARTIAL' for i in items)} partial, "
            f"{sum(i.module_scope == 'UNMAPPED' for i in items)} unmapped; "
            "run with --items for the command-level ledger."
        )
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    print(item_report() if "--items" in sys.argv[1:] else
          subject_report() if "--subjects" in sys.argv[1:] else coverage_report())

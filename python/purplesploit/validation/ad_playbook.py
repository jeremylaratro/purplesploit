"""AD playbook schema + recommender + store (design S4/S5).

A playbook is a declarative, ordered DAG of registry-capability steps with edge
conditions -- executed through the existing ExecutionBroker so web/CLI/TUI share one
backend and the broker's destructive/fence/acceptance gates apply per step. The
recommender turns an escalation path (from ``ad_search.find_escalations``) into a
playbook: each ``automatable`` step with a registered technique becomes a runnable step
(``validation/<TECHNIQUE>``); structural membership steps are skipped; manual_actionable
/ advisory steps are listed as ``manual_steps`` and are NEVER auto-executable.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = "ad-playbook-1"
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# exact registry capability id: surface/TECHNIQUE, no shell metacharacters/whitespace
_CAP_RE = re.compile(r"^(validation|aranum|module)/[A-Za-z0-9][A-Za-z0-9/_.-]{0,96}$")


def recommend_playbook(path: dict, *, name: Optional[str] = None) -> dict:
    """Build a playbook from one escalation path dict (ad_search EscalationPath.to_dict)."""
    steps, manual = [], []
    order = 0
    for step in path.get("steps", []):
        automation = step.get("automation")
        technique = step.get("technique")
        if automation == "structural":
            continue  # membership propagation -- no action
        descriptor = {
            "right": step.get("right"),
            "effect": step.get("effect"),
            "from": step.get("source_label"),
            "to": step.get("target_label"),
            "technique": technique,
            "automation": automation,
        }
        if automation == "automatable" and technique:
            order += 1
            steps.append({
                "order": order,
                "capability_id": f"validation/{technique}",
                "technique": technique,
                "params": {"target": step.get("target_label")},
                "edge_condition": step.get("right"),
                "on_fail": "stop",
                **descriptor,
            })
        else:
            manual.append(descriptor)
    return {
        "schema": SCHEMA_VERSION,
        "name": name or f"escalate: {path.get('start')} -> {path.get('target')}",
        "target": path.get("target"),
        "start": path.get("start"),
        "source_path": {"cost": path.get("cost"), "terminal_effect": path.get("terminal_effect")},
        "fully_automatable": path.get("fully_automatable", False) and bool(steps),
        "steps": steps,
        "manual_steps": manual,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def recommend_from_escalations(escalations: dict, *, limit: int = 20) -> list[dict]:
    """Recommend one playbook per escalation path (highest-value first)."""
    return [recommend_playbook(p) for p in escalations.get("paths", [])[:limit]]


def validate_playbook(playbook: dict) -> list[str]:
    """Return a list of validation errors ([] = valid)."""
    errors = []
    if not isinstance(playbook, dict):
        return ["playbook must be an object"]
    if playbook.get("schema") != SCHEMA_VERSION:
        errors.append(f"schema must be {SCHEMA_VERSION}")
    steps = playbook.get("steps")
    if not isinstance(steps, list):
        errors.append("steps must be a list")
    else:
        orders = [s.get("order") for s in steps if isinstance(s, dict) and s.get("order") is not None]
        if len(orders) != len(set(orders)):
            errors.append("duplicate step 'order' values are not allowed")
        for i, s in enumerate(steps):
            if not isinstance(s, dict) or not isinstance(s.get("capability_id"), str):
                errors.append(f"step {i}: missing capability_id")
            elif not _CAP_RE.fullmatch(s["capability_id"]):   # fullmatch: reject trailing newline
                errors.append(f"step {i}: capability_id {s['capability_id']!r} is not a valid registry id")
            if not isinstance(s.get("params", {}), dict):
                errors.append(f"step {i}: params must be an object")
            order = s.get("order") if isinstance(s, dict) else None
            if order is not None and type(order) is not int:
                errors.append(f"step {i}: 'order' must be an integer")
    return errors


def run_playbook(playbook: dict, broker, runtime, *, execute: bool = False,
                 confirmed_steps=None) -> dict:
    """Execute a playbook through the ExecutionBroker, FAIL-CLOSED per step (diff review
    S2-S5 BLOCKER 1). For a step to reach the broker it must:
      * have ``automation == 'automatable'`` -- manual_actionable/advisory steps are
        NEVER executed, only recorded as skipped;
      * carry an EXACT registered capability id (``cap in broker.registry`` and a strict
        id pattern) -- rejects ``validation/; id`` and unregistered ids.
    Nothing runs in preview. A step reaches the broker ONLY when ``execute is True``
    (identity, not truthiness -- ``"false"``/``1`` do not execute) AND its unique 0-based
    ``confirmed_steps`` index is listed (an explicit per-step decision). Unconfirmed steps
    are returned as ``planned`` and never executed, so a non-mutating capability
    (LAPS/GMSA/DCSYNC read) does not run during a preview and one confirmation can never
    authorize a second step. One fresh broker call per executed step; the broker is the
    only execution path."""
    do_execute = execute is True
    # int-strict: True/False/1.0 must NOT count as an index (bool/float `in {0}` traps).
    confirmed = {i for i in (confirmed_steps or ()) if type(i) is int}
    registry = getattr(broker, "registry", None)
    results = []
    # Sort numerically by `order` (ints first, ascending), tolerating missing/non-int
    # without raising and without lexicographic mis-ordering (`[1,10,2]` — fix-review NEW-2).
    def _order_key(s):
        o = s.get("order")
        return (o is None, not isinstance(o, int), o if isinstance(o, int) else 0, str(o))
    steps = sorted(playbook.get("steps", []), key=_order_key)
    for idx, step in enumerate(steps):
        cap = step.get("capability_id")
        base = {"index": idx, "order": step.get("order"), "capability_id": cap}
        if step.get("automation") != "automatable":
            results.append({**base, "skipped": "not_automatable"})
            continue
        # FAIL CLOSED on the capability id: require an exact (fullmatch) registry id AND,
        # when a registry is available, actual membership. A broker WITHOUT a `.registry`
        # is treated as "cannot verify" -> reject every step (Claude audit D).
        if (not isinstance(cap, str) or not _CAP_RE.fullmatch(cap)
                or registry is None or cap not in registry):
            results.append({**base, "skipped": "unregistered_capability"})
            continue
        # Nothing runs in preview. Execute ONLY when execute is True (identity) AND this
        # exact index is confirmed -- never blanket, never a non-mutating read in preview.
        if not (do_execute and idx in confirmed):
            results.append({**base, "planned": True})
            continue
        target = (step.get("params") or {}).get("target")
        res = broker.run(cap, runtime,
                         target_or_finding={"target": target} if target else None,
                         confirm_destructive=True)   # operator confirmed THIS exact step
        # The real broker returns a PublicJobResult (no `.public`); support both shapes.
        if hasattr(res, "public"):
            pub = res.public
        elif hasattr(res, "to_dict"):
            pub = res.to_dict()
        else:
            pub = res
        status = pub.get("status") if isinstance(pub, dict) else getattr(res, "status", None)
        results.append({**base, "confirmed": True, "result": pub})
        if step.get("on_fail") == "stop" and status in ("error", "incomplete", "denied"):
            break
    return {"executed": do_execute, "steps_run": len([r for r in results if "result" in r]),
            "results": results}


class PlaybookStore:
    """JSON-file playbook store under the engagement output dir (0700 dir, 0600 files)."""

    def __init__(self, output_dir):
        self.dir = Path(output_dir) / "ad-playbooks"

    def _path(self, playbook_id: str) -> Path:
        if not _ID_RE.match(playbook_id):
            raise ValueError("invalid playbook id")
        return self.dir / f"{playbook_id}.json"

    def save(self, playbook_id: str, playbook: dict) -> Path:
        errors = validate_playbook(playbook)
        if errors:
            raise ValueError("; ".join(errors))
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self._path(playbook_id)
        import os
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(playbook, fh, indent=2)
        return path

    def load(self, playbook_id: str) -> dict:
        return json.loads(self._path(playbook_id).read_text(encoding="utf-8"))

    def list_ids(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.stem for p in self.dir.glob("*.json"))

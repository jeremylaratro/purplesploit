"""Thin surface drivers proving CLI / TUI / web parity over ONE registry.

Every surface drives the identical describe -> prepare -> (render bound schema)
-> submit lifecycle through :class:`RegistryDriver`; only the final rendering
differs (text lines for CLI, structured rows for a TUI table, JSON-serializable
dicts for web). This is the S1 vertical-slice harness -- the real S2c/S3/S4
surfaces repoint onto this same API. Rendering reads ONLY the public envelope
(``JobResult.to_dict``); no surface can reach a private product.
"""
from __future__ import annotations

from typing import Any, Optional

from .registry import CapabilityRegistry
from .spec import Runtime, JobResult, PreparedCapability


class RegistryDriver:
    """Surface-agnostic operations. All three renderers call these, unchanged."""

    def __init__(self, registry: CapabilityRegistry):
        self.registry = registry

    def list(self, surface_kind: Optional[str] = None) -> list[dict]:
        specs = (self.registry.by_surface(surface_kind) if surface_kind
                 else self.registry.describe_all())
        return [s.to_dict() for s in specs]

    def describe(self, cap_id: str) -> dict:
        return self.registry.describe(cap_id).to_dict()

    def prepare(self, cap_id: str, runtime: Runtime, target_or_finding=None,
                credential_ref=None) -> PreparedCapability:
        return self.registry.prepare(cap_id, runtime, target_or_finding, credential_ref)

    def form(self, cap_id: str, runtime: Runtime, target_or_finding=None,
             credential_ref=None) -> dict:
        """The BOUND schema a surface renders as a param/cred form."""
        prepared = self.prepare(cap_id, runtime, target_or_finding, credential_ref)
        return {
            "id": prepared.id,
            "cred_requirements": list(prepared.cred_requirements),
            "params": prepared.schema_dicts(),
            "defaults": prepared.defaults(),
            "required": prepared.required_names(),
        }

    def run(self, cap_id: str, runtime: Runtime, inputs: Optional[dict] = None,
            target_or_finding=None, credential_ref=None) -> JobResult:
        prepared = self.prepare(cap_id, runtime, target_or_finding, credential_ref)
        # MEDIUM (round 3): pass inputs straight through -- `inputs or {}` used to
        # coerce falsy non-None inputs ([] / "" / 0) to {} and run anyway. submit()
        # substitutes {} only for None and rejects a non-mapping.
        return prepared.submit(inputs)


# ------------------------------------------------------------------ renderers
def render_cli_list(driver: RegistryDriver, surface_kind: Optional[str] = None) -> str:
    """CLI projection: plain text lines."""
    lines = []
    for spec in driver.list(surface_kind):
        lines.append(f"{spec['id']:<48} [{spec['surface_kind']}/{spec['category']}] "
                     f"{spec['execution_mode']}")
    return "\n".join(lines)


def render_cli_result(result: JobResult) -> str:
    public = result.to_dict()
    return f"[{public['status']}] {public['capability_id']} -> {public['result']}"


def render_tui_rows(driver: RegistryDriver, surface_kind: Optional[str] = None) -> list[dict]:
    """TUI projection: structured rows for a selectable table."""
    rows = []
    for spec in driver.list(surface_kind):
        rows.append({
            "id": spec["id"],
            "name": spec["name"],
            "surface": spec["surface_kind"],
            "category": spec["category"],
            "mode": spec["execution_mode"],
            "read_only": spec["metadata"].get("read_only"),
        })
    return rows


def render_tui_result(result: JobResult) -> dict:
    return result.to_dict()


def render_web_catalog(driver: RegistryDriver, surface_kind: Optional[str] = None) -> dict:
    """Web projection: JSON-serializable catalog."""
    return {"capabilities": driver.list(surface_kind),
            "surfaces": driver.registry.surfaces()}


def render_web_result(result: JobResult) -> dict:
    return result.to_dict()

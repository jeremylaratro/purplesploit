"""The capability registry: the one source of truth for discoverable work.

A :class:`CapabilityRegistry` collects :class:`CapabilityProvider` factories and
offers uniform discovery (``ids``/``describe``/``by_surface``/``by_category``)
and binding (``prepare``). Every surface (CLI / TUI / web) drives the SAME
registry, so a capability registered once appears identically everywhere.

The registry holds providers only -- no live runtime. ``prepare`` is given the
runtime per call, so one registry serves many concurrent invocations without
shared mutable state.
"""
from __future__ import annotations

from typing import Iterator, Optional

from .spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                   Runtime, CapabilityNotFound, DuplicateCapability)


class CapabilityRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, CapabilityProvider] = {}

    # -- registration --------------------------------------------------------
    def register(self, provider: CapabilityProvider) -> CapabilityProvider:
        """Register a provider. Re-registering the identical object is a no-op;
        a different provider at the same id is rejected (fail loud, not silent
        clobber -- mirrors ``Framework.register_module``)."""
        cap_id = provider.id
        existing = self._providers.get(cap_id)
        if existing is not None:
            if existing is provider:
                return provider
            raise DuplicateCapability(f"capability id already registered: {cap_id}")
        self._providers[cap_id] = provider
        return provider

    def __contains__(self, cap_id: str) -> bool:
        return cap_id in self._providers

    def __len__(self) -> int:
        return len(self._providers)

    def __iter__(self) -> Iterator[str]:
        return iter(self._providers)

    # -- lookup --------------------------------------------------------------
    def provider(self, cap_id: str) -> CapabilityProvider:
        try:
            return self._providers[cap_id]
        except KeyError:
            raise CapabilityNotFound(f"no capability registered: {cap_id}") from None

    def ids(self) -> list[str]:
        return sorted(self._providers)

    # -- discovery -----------------------------------------------------------
    def describe(self, cap_id: str) -> CapabilitySpec:
        return self.provider(cap_id).describe()

    def describe_all(self) -> list[CapabilitySpec]:
        specs = [self._providers[cap_id].describe() for cap_id in self.ids()]
        return specs

    def by_surface(self, surface_kind: str) -> list[CapabilitySpec]:
        return [s for s in self.describe_all() if s.surface_kind == surface_kind]

    def by_category(self, category: str) -> list[CapabilitySpec]:
        return [s for s in self.describe_all() if s.category == category]

    def surfaces(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for spec in self.describe_all():
            counts[spec.surface_kind] = counts.get(spec.surface_kind, 0) + 1
        return counts

    # -- binding -------------------------------------------------------------
    def prepare(self, cap_id: str, runtime: Runtime,
                target_or_finding=None, credential_ref=None) -> PreparedCapability:
        return self.provider(cap_id).prepare(runtime, target_or_finding, credential_ref)


# A process-wide default registry is convenient for surfaces, but is NOT created
# at import time with any runtime bound -- call build_default_registry(framework)
# explicitly so there is no import-time global wiring (plan: avoid import cycles
# via an explicit composition-root factory).
_DEFAULT: Optional[CapabilityRegistry] = None


def get_default_registry() -> CapabilityRegistry:
    """Return the process-wide registry, creating an EMPTY one on first use."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = CapabilityRegistry()
    return _DEFAULT

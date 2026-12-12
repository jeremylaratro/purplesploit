"""Wire both capability worlds (and the aranum spike) into a registry.

This is the composition root for S1: it ADAPTS existing validation executors
and module-framework modules into the registry through the adapters, with no
changes to the existing surface files. Call it explicitly with a live
``Framework`` -- there is no import-time global wiring.
"""
from __future__ import annotations

from typing import Optional

from .registry import CapabilityRegistry
from .adapters.executor_adapter import ExecutorCapabilityAdapter
from .adapters.module_adapter import ModuleCapabilityAdapter
from .adapters.aranum_spike import AranumEnumCapabilityAdapter
from .adapters.aranum import (AranumNetworkEnumProvider,
                              AranumPrivescEnumProvider,
                              _generated_dispatcher_providers)
from .adapters.secrets_scan import SecretsScanProvider
from .adapters.fleet_privesc import FleetPrivescProvider


# These modules intentionally expose only operation selectors; their base
# ``run()`` methods return "select an operation" envelopes and are therefore not
# executable commands.  Keep this exact, reviewed set narrow: operation IDs are
# still registered below and every other module retains its base capability.
OPERATION_ONLY_MODULES = frozenset({
    "deploy/c2",
    "deploy/script",
    "deploy/ligolo",
    "c2/ligolo_pivot",
    "ai/ai_automation",
    "utility/module_creator",
})


def register_validation_executors(registry: CapabilityRegistry) -> int:
    """Register every implemented validation technique as a 'technique' capability."""
    from purplesploit.validation.executors import REGISTRY as EXECUTORS
    count = 0
    for technique, executor_cls in EXECUTORS.items():
        if not technique:
            continue
        registry.register(ExecutorCapabilityAdapter(technique, executor_cls))
        count += 1
    return count


def register_framework_modules(registry: CapabilityRegistry, framework) -> int:
    """Register module defaults and every normalized module operation.

    The legacy TUI exposed ``get_operations()`` entries that the registry-backed
    CLI and web console could not address.  Operation adapters already support a
    stable ``module/path#operation-id`` identity; register those identities here
    so the canonical registry actually contains the complete module surface.
    """
    count = 0
    for path, meta in framework.modules.items():
        try:
            operations = meta.instance(framework).get_operation_manifest()
        except Exception:
            operations = []
        if path not in OPERATION_ONLY_MODULES:
            registry.register(ModuleCapabilityAdapter(
                module_path=path, module_class=meta.instance,
                name=meta.name, category=meta.category, description=meta.description))
            count += 1
        for operation in operations:
            operation_id = operation.get("id")
            if not isinstance(operation_id, str) or not operation_id:
                continue
            operation_name = str(operation.get("name") or operation_id)
            registry.register(ModuleCapabilityAdapter(
                module_path=path,
                module_class=meta.instance,
                name=meta.name,
                category=meta.category,
                description=meta.description,
                operation=operation_id,
                operation_name=f"{meta.name}: {operation_name}",
                operation_description=str(operation.get("description") or meta.description),
                operation_background=bool(operation.get("background")),
            ))
            count += 1
    return count


def register_aranum_spike(registry: CapabilityRegistry) -> int:
    registry.register(AranumEnumCapabilityAdapter())
    return 1


def register_aranum(registry: CapabilityRegistry) -> int:
    """Register the REAL, secret-safe vendored-aranum capabilities (S5).

    The orchestrated network-enum (findings-by-reference) + single-host read-only
    privesc enumeration, PLUS one generated capability per aranum dispatcher
    (``aranum/enum/<service>``) synthesized from the vendored dispatchers.json +
    service-metadata.json manifest, so enum parity tracks aranum automatically
    (ADR 11DEC2026). This supersedes the throwaway ``register_aranum_spike``.
    """
    registry.register(AranumNetworkEnumProvider())
    registry.register(AranumPrivescEnumProvider())
    count = 2
    for provider in _generated_dispatcher_providers():
        registry.register(provider)
        count += 1
    return count


def register_secrets_scan(registry: CapabilityRegistry) -> int:
    """Register the SECRETS-SCAN capability (one loot_rules pass shared by the
    local-path/winrm/ssh transports). Public-only envelope; see
    ``adapters/secrets_scan.py`` for the PUBLIC/PRIVATE boundary."""
    registry.register(SecretsScanProvider())
def register_fleet(registry: CapabilityRegistry) -> int:
    """Register the S7 fleet privesc-audit capability (``aranum/fleet-privesc``).

    Fans the secret-safe ``aranum/privesc-enum`` (S5) out across a host scope
    (CIDR / VLAN / host-list, 100+) under a bounded pool + budgets and emits a
    de-noised, ranked cross-host signal. Opt-in like the other aranum surfaces.
    """
    registry.register(FleetPrivescProvider())
    return 1


def build_registry(framework=None, *, include_validation: bool = True,
                   include_modules: bool = True, include_aranum: bool = False,
                   include_secrets_scan: bool = False,
                   include_fleet: bool = False,
                   discover: bool = True) -> CapabilityRegistry:
    """Build a registry enumerating both first-class worlds.

    ``framework`` (a live core ``Framework``) is required to register modules;
    when ``discover`` is set and no modules are loaded yet, they are discovered.

    aranum (S5): the REAL, secret-safe vendored-aranum capabilities
    (``aranum/network-enum`` + ``aranum/privesc-enum``) are registered only when
    ``include_aranum=True`` -- the default build still ships NO ``aranum`` surface
    (BLOCKER-2), so a surface opts in explicitly. The throwaway spike remains
    reachable via ``register_aranum_spike`` for the S1 contract-slice test only.

    SECRETS-SCAN is likewise opt-in (``include_secrets_scan=True``, default
    ``False``) -- same posture as aranum: a surface must explicitly choose to
    expose it rather than it appearing in every default build.
    """
    registry = CapabilityRegistry()
    if include_validation:
        register_validation_executors(registry)
    if include_modules and framework is not None:
        if discover and not getattr(framework, "modules", None):
            framework.discover_modules()
        register_framework_modules(registry, framework)
    if include_aranum:
        register_aranum(registry)
    if include_secrets_scan:
        register_secrets_scan(registry)
    if include_fleet:
        register_fleet(registry)
    return registry


def build_full_registry(framework=None, *, discover: bool = True) -> CapabilityRegistry:
    """The canonical registry every operator surface shares.

    This is the single source of truth for "what purplesploit can do": validation
    engine + framework modules + aranum enum + SECRETS-SCAN + fleet-privesc, all
    on. Every entry point (web portal, CLI, TUI) MUST build its registry through
    this factory so a capability is reachable identically from all three -- no
    surface may hand-pick ``include_*`` flags and silently drop a capability the
    others expose. Keep the flags here in lockstep with the registry's full set.
    """
    return build_registry(
        framework,
        include_validation=True,
        include_modules=True,
        include_aranum=True,
        include_secrets_scan=True,
        include_fleet=True,
        discover=discover,
    )

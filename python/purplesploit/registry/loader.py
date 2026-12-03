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
    """Register every discovered module-framework module as a 'module' capability."""
    count = 0
    for path, meta in framework.modules.items():
        registry.register(ModuleCapabilityAdapter(
            module_path=path, module_class=meta.instance,
            name=meta.name, category=meta.category, description=meta.description))
        count += 1
    return count


def register_aranum_spike(registry: CapabilityRegistry) -> int:
    registry.register(AranumEnumCapabilityAdapter())
    return 1


def build_registry(framework=None, *, include_validation: bool = True,
                   include_modules: bool = True, include_aranum: bool = False,
                   discover: bool = True) -> CapabilityRegistry:
    """Build a registry enumerating both first-class worlds.

    ``framework`` (a live core ``Framework``) is required to register modules;
    when ``discover`` is set and no modules are loaded yet, they are discovered.

    BLOCKER-2 (round 3): the aranum provider is a THROWAWAY spike whose contract
    fit is already validated + documented. It is NOT registered by default, so the
    S1 foundation ships no leaky provider. S5 builds the real, secret-safe aranum
    provider. Pass ``include_aranum=True`` only to exercise the spike explicitly.
    """
    registry = CapabilityRegistry()
    if include_validation:
        register_validation_executors(registry)
    if include_modules and framework is not None:
        if discover and not getattr(framework, "modules", None):
            framework.discover_modules()
        register_framework_modules(registry, framework)
    if include_aranum:
        register_aranum_spike(registry)
    return registry

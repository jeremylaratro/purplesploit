"""Unified capability registry + routing engine (S1).

The one source of truth for discoverable work across purplesploit's two worlds
(the module framework and the validation engine) plus vendored aranum
capabilities. Every surface (CLI / TUI / web) drives the SAME registry through a
describe -> prepare -> submit lifecycle, so a capability registered once appears
and behaves identically everywhere.

Public API::

    from purplesploit.registry import build_registry, Runtime
    reg = build_registry(framework)                 # enumerate both worlds
    spec = reg.describe("validation/LAPS")           # static/coarse schema
    prepared = reg.prepare("validation/LAPS", rt, finding, cred)  # bound schema
    result = prepared.submit({"target_host": "dc01"})            # typed public envelope
"""
from .schema import (CanonicalParamSpec, CANONICAL_KINDS, from_module_option,
                     from_validation_paramspec, is_secret_name,
                     SOURCE_MODULE, SOURCE_VALIDATION, SOURCE_ARANUM)
from .spec import (CapabilitySpec, PreparedCapability, JobResult, make_job_result,
                   Runtime, CapabilityProvider, RegistryError, CapabilityNotFound,
                   DuplicateCapability, InputValidationError, ReplayError,
                   ProviderError, provider_guard, record_diagnostic, get_diagnostic)
from .registry import CapabilityRegistry
from .loader import (build_registry, register_validation_executors,
                     register_framework_modules, register_aranum_spike,
                     register_aranum, register_secrets_scan)
from .adapters import (ExecutorCapabilityAdapter, ModuleCapabilityAdapter,
                       AranumEnumCapabilityAdapter, AranumNetworkEnumProvider,
                       AranumPrivescEnumProvider, SecretsScanProvider)
                     register_aranum, register_fleet)
from .adapters import (ExecutorCapabilityAdapter, ModuleCapabilityAdapter,
                       AranumEnumCapabilityAdapter, AranumNetworkEnumProvider,
                       AranumPrivescEnumProvider, FleetPrivescProvider)
from . import fleet

__all__ = [
    # schema
    "CanonicalParamSpec", "CANONICAL_KINDS", "from_module_option",
    "from_validation_paramspec", "is_secret_name",
    "SOURCE_MODULE", "SOURCE_VALIDATION", "SOURCE_ARANUM",
    # lifecycle
    "CapabilitySpec", "PreparedCapability", "JobResult", "make_job_result",
    "Runtime", "CapabilityProvider",
    # registry
    "CapabilityRegistry",
    # errors + provider boundary
    "RegistryError", "CapabilityNotFound", "DuplicateCapability",
    "InputValidationError", "ReplayError", "ProviderError",
    "provider_guard", "record_diagnostic", "get_diagnostic",
    # loader
    "build_registry", "register_validation_executors",
    "register_framework_modules", "register_aranum_spike", "register_aranum",
    "register_secrets_scan",
    # adapters
    "ExecutorCapabilityAdapter", "ModuleCapabilityAdapter",
    "AranumEnumCapabilityAdapter", "AranumNetworkEnumProvider",
    "AranumPrivescEnumProvider", "SecretsScanProvider",
    "register_fleet",
    # adapters
    "ExecutorCapabilityAdapter", "ModuleCapabilityAdapter",
    "AranumEnumCapabilityAdapter", "AranumNetworkEnumProvider",
    "AranumPrivescEnumProvider", "FleetPrivescProvider",
    # fleet engine module
    "fleet",
]

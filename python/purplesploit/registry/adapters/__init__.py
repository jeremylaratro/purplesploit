"""Registry adapters: adapt existing capabilities, never rewrite them."""
from .executor_adapter import ExecutorCapabilityAdapter
from .module_adapter import ModuleCapabilityAdapter
from .aranum_spike import AranumEnumCapabilityAdapter
from .aranum import AranumNetworkEnumProvider, AranumPrivescEnumProvider
from .secrets_scan import SecretsScanProvider
from .fleet_privesc import FleetPrivescProvider

__all__ = [
    "ExecutorCapabilityAdapter",
    "ModuleCapabilityAdapter",
    "AranumEnumCapabilityAdapter",
    "AranumNetworkEnumProvider",
    "AranumPrivescEnumProvider",
    "SecretsScanProvider",
    "FleetPrivescProvider",
]

"""Capability lifecycle types for the unified registry (S1).

The registry stores *providers* (factories), not import-time run-fns. Each
provider exposes the three-stage lifecycle fixed by the plan's REVIEW ROUND 1/2:

* :meth:`CapabilityProvider.describe` -> :class:`CapabilitySpec` -- static,
  coarse canonical schema + metadata. No runtime, no construction.
* :meth:`CapabilityProvider.prepare` -> :class:`PreparedCapability` -- binds the
  live runtime (a module Framework view, or an ``ExecutorContext`` + finding) and
  returns the BOUND schema + defaults. Params are only knowable now.
* :meth:`PreparedCapability.submit` -> :class:`JobResult` -- validates inputs
  against the bound schema, executes, and returns a typed PUBLIC envelope.

The PUBLIC/PRIVATE split is enforced by :class:`JobResult`: ``to_dict`` (the only
serialization path a surface uses) emits ONLY ``public``. Secret products --
executor reveals/capabilities/teardown, raw module stdout/stderr -- live on
``_private`` and are never serialized.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional


# ------------------------------------------------------------------ errors
class RegistryError(Exception):
    """Base class for capability-registry errors."""


class CapabilityNotFound(RegistryError):
    """No capability registered under the requested id."""


class DuplicateCapability(RegistryError):
    """A capability id was registered twice with different providers."""


class InputValidationError(RegistryError):
    """Submitted inputs failed validation against the bound schema."""


# ------------------------------------------------------------------ runtime
@dataclass
class Runtime:
    """Live runtime handles a ``prepare`` call may draw on, uniform across worlds.

    A provider reads only the handles its world needs; the others stay ``None``.
    ``command_runner`` / ``aranum_runner`` are injection seams: a scripted fake
    makes a capability drivable offline and deterministically in tests, exactly
    as the validation executors were designed for.
    """
    framework: Any = None                  # module world: live core Framework
    validation_config: Any = None          # validation world: base ValidationConfig
    command_runner: Any = None             # injected CommandRunner (default: SubprocessRunner)
    authorizer: Any = None                 # injected AuthorizationProvider
    output_dir: Any = None                 # pathlib.Path for receipts/ccache
    aranum_runner: Optional[Callable] = None  # injected aranum run(argv)->result (spike/tests)


# ------------------------------------------------------------------ descriptor
@dataclass(frozen=True)
class CapabilitySpec:
    """Static, coarse description of a capability (what ``describe`` returns).

    The param schema here is COARSE and may be empty -- the bound schema is only
    knowable at ``prepare`` time (validation needs ctx+finding; modules
    materialize options after construction). ``metadata`` carries the non-param
    facts a surface uses to warn/badge: ``mutating``/``destructive``/
    ``read_only`` posture, ``terminal_kind``, ``technique_class``, author, path.
    """
    id: str
    name: str
    category: str
    surface_kind: str                      # 'module' | 'technique' | 'aranum'
    execution_mode: str                    # 'sync' | 'background' | 'interactive_tty'
    description: str = ""
    cred_requirements: tuple = ()
    coarse_params: tuple = ()              # tuple[CanonicalParamSpec]; may be empty
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "surface_kind": self.surface_kind,
            "execution_mode": self.execution_mode,
            "description": self.description,
            "cred_requirements": list(self.cred_requirements),
            "coarse_params": [p.to_dict() for p in self.coarse_params],
            "metadata": dict(self.metadata),
        }


# ------------------------------------------------------------------ result envelope
@dataclass
class JobResult:
    """Typed PUBLIC job/result envelope returned by ``submit``.

    ``public`` is the ONLY serializable payload: a validation ``proof.v1``
    receipt, or a module/aranum public projection. ``_private`` holds the
    secret-bearing products by reference (a :class:`ComposableResult` with
    reveals/capabilities/teardown, a raw module result dict, ...). ``to_dict``
    NEVER serializes ``_private`` -- that is the proof/gate boundary in code.
    """
    capability_id: str
    surface_kind: str
    status: str                            # 'complete'|'incomplete'|'success'|'failed'|'error'|'running'
    public: dict = field(default_factory=dict)
    _private: Any = field(default=None, repr=False)

    @property
    def private(self) -> Any:
        """By-reference access to the private products (never serialized)."""
        return self._private

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "surface_kind": self.surface_kind,
            "status": self.status,
            "result": self.public,
        }


# ------------------------------------------------------------------ prepared capability
class PreparedCapability:
    """A capability bound to one runtime + target/credential, ready to run once.

    Exposes the BOUND schema (``schema``) and its ``defaults`` for a surface to
    render, then validates + executes in :meth:`submit`. Generic validation
    (unknown keys, required-without-default, choices, light type coercion) is
    enforced here uniformly; each world additionally applies its own native
    validation inside ``execute_fn`` (``resolve_params`` / ``validate_options``).
    """

    def __init__(self, spec: CapabilitySpec, bound_params: list,
                 execute_fn: Callable[[dict], JobResult],
                 cred_requirements: tuple = ()):
        self.spec = spec
        self._bound_params = list(bound_params)
        self._execute_fn = execute_fn
        self.cred_requirements = tuple(cred_requirements)

    # -- schema introspection ------------------------------------------------
    @property
    def id(self) -> str:
        return self.spec.id

    def schema(self) -> list:
        """The bound canonical param specs (with defaults)."""
        return list(self._bound_params)

    def schema_dicts(self) -> list[dict]:
        return [p.to_dict() for p in self._bound_params]

    def defaults(self) -> dict[str, Any]:
        return {p.name: p.default for p in self._bound_params}

    def required_names(self) -> list[str]:
        return [p.name for p in self._bound_params if p.required]

    # -- submit --------------------------------------------------------------
    def submit(self, inputs: Optional[dict] = None) -> JobResult:
        """Validate ``inputs`` against the bound schema, then execute once."""
        provided = self._validate(inputs or {})
        return self._execute_fn(provided)

    def _validate(self, inputs: dict) -> dict:
        if not isinstance(inputs, dict):
            raise InputValidationError("inputs must be a mapping")
        by_name = {p.name: p for p in self._bound_params}
        unknown = set(inputs) - set(by_name)
        if unknown:
            raise InputValidationError(
                f"unknown input(s) for {self.spec.id}: {sorted(unknown)}")
        provided: dict[str, Any] = {}
        for spec in self._bound_params:
            supplied = spec.name in inputs and inputs[spec.name] is not None
            value = inputs[spec.name] if supplied else spec.default
            if spec.required and (value is None or value == ""):
                raise InputValidationError(f"{spec.name}: a value is required")
            if value is not None and value != "":
                value = self._coerce(spec, value)
                if spec.choices is not None and value not in spec.choices:
                    raise InputValidationError(
                        f"{spec.name}: must be one of {list(spec.choices)!r}")
            if supplied:
                provided[spec.name] = value
        return provided

    @staticmethod
    def _coerce(spec, value: Any) -> Any:
        """Light, surface-friendly coercion for the scalar kinds only."""
        try:
            if spec.kind == "int":
                return int(value)
            if spec.kind == "port":
                port = int(value)
                if not 1 <= port <= 65535:
                    raise InputValidationError(f"{spec.name}: port out of range")
                return port
            if spec.kind == "bool":
                if isinstance(value, bool):
                    return value
                return str(value).strip().lower() in {"1", "true", "yes", "on", "enabled"}
        except (TypeError, ValueError) as exc:
            raise InputValidationError(f"{spec.name}: {exc}") from exc
        return value


# ------------------------------------------------------------------ provider ABC
class CapabilityProvider:
    """A factory for one capability across the describe/prepare lifecycle.

    Concrete adapters (:mod:`purplesploit.registry.adapters`) wrap a
    ``ValidationExecutor``, a ``BaseModule``, or an aranum capability. A provider
    MUST NOT hold per-invocation state: ``prepare`` constructs everything fresh so
    concurrent prepares never share mutable runtime.
    """

    @property
    def id(self) -> str:                   # pragma: no cover - interface
        raise NotImplementedError

    def describe(self) -> CapabilitySpec:  # pragma: no cover - interface
        raise NotImplementedError

    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:  # pragma: no cover
        raise NotImplementedError

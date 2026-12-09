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
from threading import Lock
from typing import Any, Callable, Optional
from uuid import uuid4


# ------------------------------------------------------------------ errors
class RegistryError(Exception):
    """Base class for capability-registry errors."""


class CapabilityNotFound(RegistryError):
    """No capability registered under the requested id."""


class DuplicateCapability(RegistryError):
    """A capability id was registered twice with different providers."""


class InputValidationError(RegistryError):
    """Submitted inputs failed validation against the bound schema."""


class ReplayError(RegistryError):
    """A PreparedCapability was submitted more than once (one-shot lifecycle)."""


class ProviderError(RegistryError):
    """A provider call failed. The message is a FIXED code only; the exception
    detail is written to the private diagnostic sink, never to any public field."""

    def __init__(self, code: str, diagnostic_id: str = ""):
        self.code = code
        self.diagnostic_id = diagnostic_id
        super().__init__(code)


# ------------------------------------------------------------------ provider boundary
# HIGH-2 (round 3): a SINGLE mechanism every provider/runtime call goes through.
# Any non-control-flow exception is converted to a fixed ProviderError code with
# ``raise ... from None`` (so no chained traceback text escapes); the detail goes
# only to this private sink, keyed by id. ``RegistryError`` subclasses (our own
# controlled errors -- InputValidationError/ReplayError/ProviderError) pass
# through unchanged because they already carry no secret.
from contextlib import contextmanager


class _DiagnosticSink:
    def __init__(self) -> None:
        self._data: dict[str, str] = {}
        self._lock = Lock()

    def record(self, detail: Any) -> str:
        diag_id = uuid4().hex
        with self._lock:
            self._data[diag_id] = detail if isinstance(detail, str) else repr(detail)
        return diag_id

    def get(self, diag_id: str) -> Optional[str]:
        with self._lock:
            return self._data.get(diag_id)


_DIAGNOSTIC_SINK = _DiagnosticSink()


def record_diagnostic(detail: Any) -> str:
    """Store private exception detail; return an opaque id for later diagnosis."""
    return _DIAGNOSTIC_SINK.record(detail)


def get_diagnostic(diag_id: str) -> Optional[str]:
    return _DIAGNOSTIC_SINK.get(diag_id)


@contextmanager
def provider_guard(code: str):
    """Convert any provider/runtime exception into a coded :class:`ProviderError`.

    Detail is recorded privately; only ``code`` is ever surfaced. Control-flow
    exceptions (KeyboardInterrupt/SystemExit) and already-controlled
    ``RegistryError``s propagate unchanged.
    """
    try:
        yield
    except RegistryError:
        raise
    except Exception as exc:  # noqa: BLE001 - deliberately broad; detail kept private
        diag_id = _DIAGNOSTIC_SINK.record(repr(exc))
        raise ProviderError(code, diag_id) from None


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
    # Per-invocation broker provenance.  The broker installs this only on a
    # dataclasses.replace() copy, so a Runtime may be reused concurrently.
    execution_request: Any = None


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


# ------------------------------------------------------------------ private store
class _PrivateStore:
    """Out-of-band store for the secret-bearing products of a job, keyed by job id.

    HIGH-4: private products are NOT kept as a field on the object handed to
    surfaces, so ``dataclasses.asdict`` / ``vars`` / a web encoder traversing the
    returned DTO can never reach them. A caller that legitimately needs the
    private products fetches them by job id via :meth:`JobResult.private`.
    """

    def __init__(self) -> None:
        self._data: dict[str, Any] = {}
        self._lock = Lock()

    def put(self, job_id: str, value: Any) -> None:
        with self._lock:
            self._data[job_id] = value

    def get(self, job_id: str) -> Any:
        with self._lock:
            return self._data.get(job_id)

    def release(self, job_id: str) -> None:
        with self._lock:
            self._data.pop(job_id, None)


_PRIVATE_STORE = _PrivateStore()


# ------------------------------------------------------------------ result envelope
@dataclass
class JobResult:
    """PUBLIC-ONLY job/result envelope returned by ``submit`` (HIGH-4).

    Carries ONLY public fields -- no private member exists on the object, so any
    generic serialization (``to_dict``, ``dataclasses.asdict``, ``vars``, a web
    encoder) is safe by construction. ``public`` is a sanitized projection: a
    scrubbed ``proof.v1`` receipt view, or a module/aranum public projection. The
    secret-bearing products (``ComposableResult`` with reveals/capabilities/
    teardown, the raw module result dict, aranum argv) live out-of-band in
    :data:`_PRIVATE_STORE`, reachable only via :meth:`private` by job id.
    """
    capability_id: str
    surface_kind: str
    status: str                            # 'complete'|'incomplete'|'success'|'failed'|'error'|'running'
    public: dict = field(default_factory=dict)
    job_id: str = ""

    @property
    def private(self) -> Any:
        """Fetch the out-of-band private products (never a field on this object)."""
        return _PRIVATE_STORE.get(self.job_id)

    def release_private(self) -> None:
        _PRIVATE_STORE.release(self.job_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "surface_kind": self.surface_kind,
            "status": self.status,
            "job_id": self.job_id,
            "result": self.public,
        }


def make_job_result(capability_id: str, surface_kind: str, status: str,
                    public: dict, private: Any = None) -> JobResult:
    """Construct a JobResult, stashing any private products out-of-band."""
    job_id = uuid4().hex
    if private is not None:
        _PRIVATE_STORE.put(job_id, private)
    return JobResult(capability_id=capability_id, surface_kind=surface_kind,
                     status=status, public=public, job_id=job_id)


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
                 cred_requirements: tuple = (),
                 prebound: Optional[dict] = None):
        self.spec = spec
        self._bound_params = list(bound_params)
        self._execute_fn = execute_fn
        self.cred_requirements = tuple(cred_requirements)
        # Private binding map: values pre-bound from the invocation's
        # target/credential context (BLOCKER-1/HIGH-1). Never rendered, never
        # serialized; it only satisfies required-field validation and feeds the
        # adapter's own execute closure where a world needs it (aranum).
        self._prebound = dict(prebound or {})
        # One-shot lifecycle (HIGH-3): a prepared capability may be submitted
        # exactly once. The claim is atomic under this lock.
        self._claim_lock = Lock()
        self._consumed = False

    # -- schema introspection ------------------------------------------------
    @property
    def id(self) -> str:
        return self.spec.id

    def schema(self) -> list:
        """The bound canonical param specs (PUBLIC; secret defaults suppressed)."""
        return list(self._bound_params)

    def schema_dicts(self) -> list[dict]:
        return [p.to_dict() for p in self._bound_params]

    def defaults(self) -> dict[str, Any]:
        """PUBLIC defaults only -- a secret param reports ``None`` (never its value)."""
        return {p.name: (None if p.secret else p.default) for p in self._bound_params}

    def required_names(self) -> list[str]:
        return [p.name for p in self._bound_params if p.required]

    # -- submit --------------------------------------------------------------
    def submit(self, inputs: Optional[dict] = None) -> JobResult:
        """Validate ``inputs`` against the bound schema, then execute exactly once.

        MEDIUM-1: only ``None`` is substituted with an empty mapping; falsy
        non-None inputs (``[]``/``""``/``0``) are rejected by ``_validate``.
        HIGH-3: after successful validation the capability is atomically claimed;
        any later submit (sequential OR concurrent) raises :class:`ReplayError`.
        """
        if inputs is None:
            inputs = {}
        provided = self._validate(inputs)
        with self._claim_lock:
            if self._consumed:
                raise ReplayError(
                    f"{self.spec.id}: PreparedCapability already submitted (one-shot)")
            self._consumed = True
        # Backstop: any uncaught execute exception becomes a coded envelope with
        # detail private (HIGH-2), so no surface ever sees provider exception text.
        try:
            return self._execute_fn(provided)
        except RegistryError:
            raise
        except Exception as exc:  # noqa: BLE001 - detail kept private
            diag_id = record_diagnostic(repr(exc))
            return make_job_result(
                self.spec.id, self.spec.surface_kind, "error",
                public={"capability_id": self.spec.id, "status": "error",
                        "error_code": "execute_failed"},
                private={"diagnostic_id": diag_id})

    def _satisfied(self, spec) -> bool:
        """A required param is satisfied by a public default or a pre-bound value."""
        if spec.default is not None and spec.default != "":
            return True
        pre = self._prebound.get(spec.name)
        return pre is not None and pre != ""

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
            if supplied:
                value = self._coerce(spec, inputs[spec.name])
                if spec.choices is not None and value not in spec.choices:
                    raise InputValidationError(
                        f"{spec.name}: must be one of {list(spec.choices)!r}")
                provided[spec.name] = value
            elif spec.required and not self._satisfied(spec):
                raise InputValidationError(f"{spec.name}: a value is required")
        return provided

    # explicit boolean vocabulary (MEDIUM-1): never coerce an unknown string.
    _BOOL_TRUE = frozenset({"1", "true", "yes", "on", "enabled"})
    _BOOL_FALSE = frozenset({"0", "false", "no", "off", "disabled"})

    @classmethod
    def _coerce(cls, spec, value: Any) -> Any:
        """Light coercion for the scalar kinds. Error messages are CONTROLLED
        codes that NEVER echo the submitted value (HIGH-2) -- Python's own
        int()/ValueError text includes the value, so it must not propagate."""
        if spec.kind in ("int", "port"):
            try:
                number = int(value)
            except (TypeError, ValueError):
                raise InputValidationError(f"{spec.name}: invalid_integer") from None
            if spec.kind == "port" and not 1 <= number <= 65535:
                raise InputValidationError(f"{spec.name}: invalid_port") from None
            return number
        if spec.kind == "bool":
            if isinstance(value, bool):
                return value
            token = str(value).strip().lower()
            if token in cls._BOOL_TRUE:
                return True
            if token in cls._BOOL_FALSE:
                return False
            raise InputValidationError(f"{spec.name}: invalid_boolean") from None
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

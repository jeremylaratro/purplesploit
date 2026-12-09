"""The ValidationExecutor interface, command runner, and authorization gate.

Each executor encodes one PROVEN per-technique recipe (claude-mem #66146) as a
*parameterized* chain of steps, captures a non-secret terminal predicate, runs a
*verified rollback* if it mutated AD, and returns a loose artifact that
:mod:`purplesploit.validation.proof` turns into a ``proof.v1`` receipt.

Design points:

* **Command execution is injected** (:class:`CommandRunner`) so an executor is
  unit-testable with a scripted fake and never has to touch a live lab.
  ``SubprocessRunner`` is the real adapter; secrets are kept out of the stored
  ``argv_display`` via :func:`redact_argv`.
* **exit 0 is never proof.** An executor decides each step's ``ok`` from a
  predicate over the tool's output, not from its return code.
* **Mutating ops are gated** (:class:`AuthorizationProvider`, per #66119/#66120):
  on a ``denied`` verdict the executor stops and emits an incomplete receipt
  (the scorer reads that as ``inconclusive``/``gate_denied``) -- it never works
  around a denial.
"""
from __future__ import annotations

import errno
import os
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Protocol

from ..config import ValidationConfig
from ..recommend import ParamSpec, ParamValue, resolve_params, params_preview
from ..predicates import strip_ansi
from .. import proof
from .process_manager import (ProcessManager, SubprocessProcessManager, ProcHandle,
                              poll_for_capture)


# ------------------------------------------------------------------ command runner
@dataclass
class RunResult:
    """What a single tool invocation returned (runtime only -- not serialized)."""
    returncode: Optional[int]
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: Optional[str] = None
    # Bare executable name (no path) when the tool binary was absent (ENOENT), so a
    # caller can surface a non-secret ``missing_dependency:<tool>`` instead of a
    # generic failure. The full path/message stays only in ``error`` (private).
    missing_tool: Optional[str] = None


class BackgroundProcessHandle(Protocol):
    """Popen-compatible runtime handle returned by ``CommandRunner.start``.

    Core module lifecycle tracking needs only this small surface.  Scripted
    runners can provide a deterministic in-memory handle, while the production
    runner returns ``subprocess.Popen`` directly.
    """

    pid: int

    def poll(self) -> Optional[int]: ...

    def wait(self, timeout: Optional[float] = None) -> int: ...

    def terminate(self) -> None: ...


# ------------------------------------------------------------------ capability output
@dataclass(frozen=True)
class SecretReveal:
    """Recovered material for live display only; NEVER part of a receipt/report."""
    technique: str
    kind: str
    principal: str
    value: str
    # Producers declare host-local credentials explicitly. A backslash alone
    # cannot distinguish HOST\\user from OTHERDOMAIN\\user.
    auth_scope: str = "domain"
    auth_host: str = ""
    auth_service: str = ""


# Channels the chaining engine (C) knows how to route into a downstream edge.
CAP_CCACHE = "ccache"       # a Kerberos credential-cache PATH -> KRB5CCNAME + ccache param
CAP_NT_HASH = "nt_hash"     # an NT hash (SECRET) -> -hashes, in-memory only
CAP_AES_KEY = "aes_key"     # an AES key (SECRET) -> -aesKey -k, in-memory only
CAP_PRINCIPAL = "principal" # the principal a cred acts as (e.g. "<dc-account>$") -> target principal
CAP_CONTROL = "control"   # a typed, object/right-bound grant, never an auth credential
CAP_PASSWORD = "password"   # a recovered cleartext password (SECRET) -> looted credential
CAP_PFX = "pfx"             # a recovered certificate/private-key bundle (SECRET)
CAP_DPAPI_KEY = "dpapi_backup_key"  # domain backup key material (SECRET)
CAP_NONE = "none"           # a state established with no machine-consumable artifact
CAP_CHANNELS = frozenset({CAP_CCACHE, CAP_NT_HASH, CAP_AES_KEY, CAP_PRINCIPAL, CAP_CONTROL,
                          CAP_PASSWORD, CAP_PFX, CAP_DPAPI_KEY, CAP_NONE})

# Channels whose VALUE is a secret and must never be serialized into a receipt /
# ChainReport. A ccache PATH is project-marked secret too (it names bearer key
# material on disk), so the engine keeps it in-memory and out of any report (H6).
_SECRET_CHANNELS = frozenset({
    CAP_NT_HASH, CAP_AES_KEY, CAP_CCACHE, CAP_PASSWORD, CAP_PFX, CAP_DPAPI_KEY,
})


@dataclass(frozen=True)
class ControlGrant:
    actor: str
    object: str
    right: str
    lifetime: str = "until teardown"


@dataclass(frozen=True)
class Capability:
    """A typed, machine-consumable artifact a front produced for a state it
    established, so the engine can THREAD it into a downstream edge by channel
    (review B2). Runtime only -- NEVER serialized; the engine routes it in-memory
    and the proof receipt carries only public identifiers.

    ``state``      -- the capability-state (``states.*``) this satisfies.
    ``channel``    -- how the engine feeds it downstream (one of ``CAP_*``).
    ``value``      -- the concrete artifact (a ccache PATH, an NT hash, ...). May
                      be a SECRET (see :data:`_SECRET_CHANNELS`).
    ``principal``  -- the principal this credential acts as (e.g. ``<dc-account>$``), so a
                      downstream DCSync authenticates as the right identity (B1).
    """
    state: str
    channel: str = CAP_NONE
    value: Any = None
    principal: Optional[str] = None
    provenance: tuple[str, ...] = ()  # assigned once by the engine; aliases retain it
    domain: str = ""
    is_machine: bool = False
    secret_type: str = ""
    source_technique: str = ""
    reach_hint: tuple[str, ...] = ()

    @property
    def secret(self) -> bool:
        return self.channel in _SECRET_CHANNELS

    def __post_init__(self):
        if self.channel not in CAP_CHANNELS:
            raise ValueError(f"unknown capability channel: {self.channel!r}")


@dataclass(frozen=True)
class Credential(Capability):
    """A recovered credential; its value is runtime-only, like Capability.value.

    File credentials hold a private snapshot path whose lifetime follows the
    value, so the original executor's cleanup cannot invalidate the credential.
    """
    auth_usable: bool = True
    auth_scope: str = "domain"
    auth_host: str = ""
    auth_service: str = ""


@dataclass(frozen=True)
class ServiceCapability(Capability):
    """A service-ticket state, bound to one SPN rather than a domain identity.

    The corresponding recovered Credential remains a distinct cred_for state so
    callers collect a bearer ticket once while composition can consume its effect.
    """
    auth_host: str = ""
    auth_service: str = ""


# Flags whose following token is a secret and must be masked in any stored argv.
# ``-H`` (NetExec/bloodyAD hash) and ``--aesKey`` (NetExec AES key, double-dash
# camelCase form) are included for the D2 nxc/bloodyAD fallbacks below.
_SECRET_FLAGS = frozenset({
    "-p", "--password", "-hashes", "--hashes", "-H", "--hash", "-aesKey", "--aesKey",
    "--aes-key", "-computer-pass", "-pfx", "-password", "-pass",
    "-nthash", "--nthash", "-ca-pfx",
})


def redact_argv(argv: list[str]) -> list[str]:
    """Mask secret-bearing tokens so an argv can be shown/stored safely.

    Masks the token after a known secret flag, and any ``domain/user:password``
    authentication target (the ``:password`` part only).
    """
    out: list[str] = []
    mask_next = False
    for token in argv:
        if mask_next:
            out.append("***")
            mask_next = False
            continue
        if token in _SECRET_FLAGS:
            out.append(token)
            mask_next = True
            continue
        # impacket auth target: domain/user:password[@host]
        if "/" in token and ":" in token.split("/", 1)[1]:
            head, tail = token.split("/", 1)
            user, _, rest = tail.partition(":")
            host = ""
            if "@" in rest:
                _, host = rest.split("@", 1)
                host = "@" + host
            out.append(f"{head}/{user}:***{host}")
            continue
        # smbclient/winexe auth value: [DOMAIN\]user%password -> mask the
        # password after '%'. Excludes flags and anything with a '/' (UNC paths
        # like //host/share and impacket targets are handled above / left alone).
        if "%" in token and "/" not in token and not token.startswith("-"):
            user_part, _, password = token.partition("%")
            if user_part and password:
                out.append(f"{user_part}%***")
                continue
        out.append(token)
    return out


class CommandRunner(ABC):
    """Runs foreground or background tool argv. Injected for testing."""

    @abstractmethod
    def run(self, argv: list[str], *, env: Optional[dict[str, str]] = None,
            timeout: Optional[int] = None, cwd: Optional[str] = None,
            input_data: Optional[str] = None, stdin: Any = None) -> RunResult:
        ...

    def start(self, argv: list[str], *, env: Optional[dict[str, str]] = None,
              cwd: Optional[str] = None, stdin: Any = None,
              stdout: Any = None, stderr: Any = None) -> BackgroundProcessHandle:
        """Start ``argv`` without waiting and return a lifecycle handle.

        The method is concrete so existing foreground-only scripted runners do
        not become uninstantiable.  A runner selected for a background module
        must implement it; silently bypassing an injected runner is forbidden.
        """
        raise NotImplementedError("runner does not support background commands")


class SubprocessRunner(CommandRunner):
    """Real adapter: runs the Kali tooling on PATH via ``subprocess``.

    Assumes it runs where the toolchain (impacket-*, certipy-ad, bloodyad, nxc,
    hashcat) is on PATH -- the Kali container or a box provisioned by
    ``scripts/install-ad-toolchain.sh`` (which also provides a ``certipy-ad`` name
    for the ``certipy`` console script the AD-Certipy wheel installs). Captures
    stdout/stderr; a timeout or OSError becomes a non-crashing :class:`RunResult`.
    """

    def __init__(self, default_timeout: int = 300, base_env: Optional[dict] = None):
        self.default_timeout = default_timeout
        self.base_env = base_env

    def _environment(self, env: Optional[dict[str, str]]) -> dict[str, str]:
        merged = dict(os.environ if self.base_env is None else self.base_env)
        if env:
            merged.update({k: v for k, v in env.items() if v is not None})
            for k, v in env.items():
                if v is None:
                    merged.pop(k, None)  # honor explicit unset (e.g. KRB5CCNAME)
        return merged

    @staticmethod
    def _unresolvable(cmd: str, merged: dict, cwd) -> bool:
        """True iff the tool binary is NOT resolvable the way ``subprocess`` would
        resolve it from the child. Matches subprocess semantics: a command that
        contains a path separator is resolved as a path (relative ones against the
        child ``cwd``); otherwise it is searched on the exec PATH, with any relative
        PATH entries anchored to the child ``cwd`` (``shutil.which`` would otherwise
        anchor them to the parent)."""
        if os.sep in cmd or (os.altsep and os.altsep in cmd):
            target = cmd if os.path.isabs(cmd) else os.path.join(cwd or ".", cmd)
            return shutil.which(target) is None
        entries = os.get_exec_path(merged)
        if cwd is not None:
            entries = [e if os.path.isabs(e) else os.path.join(cwd, e) for e in entries]
        return shutil.which(cmd, path=os.pathsep.join(entries)) is None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None,
            stdin=None) -> RunResult:
        merged = self._environment(env)
        argv = list(argv)
        try:
            proc = subprocess.run(
                argv, shell=False, capture_output=True, text=True, cwd=cwd, env=merged,
                input=input_data, stdin=stdin,
                timeout=timeout or self.default_timeout, check=False,
            )
            # Strip ANSI at the boundary so every executor's predicate matches
            # clean output regardless of the tool's colour/terminal formatting.
            return RunResult(returncode=proc.returncode,
                             stdout=strip_ansi(proc.stdout), stderr=strip_ansi(proc.stderr))
        except subprocess.TimeoutExpired as exc:
            return RunResult(returncode=None, stdout=strip_ansi(exc.stdout),
                             stderr=strip_ansi(exc.stderr), timed_out=True,
                             error="timeout")
        except OSError as exc:
            # OP-1b: surface a missing TOOL BINARY (non-secret basename) so callers
            # can say missing_dependency:<tool>. Attribute ENOENT to the tool ONLY
            # when the binary is genuinely not resolvable -- a missing cwd (or other
            # ENOENT source) also raises FileNotFoundError but is not a missing
            # dependency. Guards:
            #  - if the exception names the cwd, a failed chdir happened BEFORE exec
            #    was attempted -> not a missing tool;
            #  - resolve the binary with os.get_exec_path(merged) (the exact search
            #    path/semantics subprocess uses: handles unset PATH -> os.defpath).
            missing = None
            if argv and getattr(exc, "errno", None) == errno.ENOENT:
                fn = getattr(exc, "filename", None)
                chdir_failed = cwd is not None and fn is not None and os.fspath(fn) == os.fspath(cwd)
                if not chdir_failed and self._unresolvable(argv[0], merged, cwd):
                    missing = os.path.basename(argv[0])
            return RunResult(returncode=None, error=f"{type(exc).__name__}: {exc}",
                             missing_tool=missing)

    def start(self, argv, *, env=None, cwd=None, stdin=None,
              stdout=None, stderr=None) -> BackgroundProcessHandle:
        """Production non-blocking adapter behind the shared runner seam."""
        return subprocess.Popen(
            list(argv), shell=False, stdin=stdin, stdout=stdout, stderr=stderr,
            start_new_session=True, cwd=cwd, env=self._environment(env),
        )


# ------------------------------------------------------------------ D2 tool fallback
@dataclass
class ToolAttempt:
    """One tool candidate in an ordered D2 fallback chain (ADR-002 D2, light).

    ``success`` is a POSITIVE predicate over the :class:`RunResult` -- did this
    tool actually achieve the step? It is the real success marker (e.g. a hash
    blob or a write-confirmation), never a bare exit code, so a fallback can
    never mask a confident negative as success.
    """
    tool: str                                       # short label for the step note
    argv: list[str]
    success: Callable[[RunResult], bool]            # positive "did it work?" predicate
    env: Optional[dict] = None
    cwd: Optional[str] = None


# Substrings in ``RunResult.error`` that mean the tool binary was not found.
_ABSENT_MARKERS = ("filenotfounderror", "no such file", "not found")


def _tool_absent(res: RunResult) -> bool:
    """True iff ``res`` indicates the tool binary was missing (PATH absence)."""
    err = (res.error or "").lower()
    return any(marker in err for marker in _ABSENT_MARKERS)


# Python libraries whose absence we are willing to NAME to the operator. A module
# name is non-secret; naming it turns a disguised "unreachable"/"executor_exception"
# into an actionable "install <X>". Anything not on this allowlist is reported as a
# bare ``missing_dependency`` with no name, so an unexpected import can never leak a
# path or private module name through this channel.
_NAMEABLE_PY_DEPS = frozenset({
    "impacket", "pyNfsClient", "certipy", "ldap3", "dns", "dnspython",
    "pyasn1", "yaml", "click",
})


def classify_missing_dependency(exc: BaseException) -> Optional[str]:
    """If ``exc`` is a missing-import, return a non-secret ``missing_dependency:<name>``
    (name only when allowlisted, else bare ``missing_dependency``); otherwise None.

    Uses ``ImportError.name`` -- never ``str(exc)`` or ``exc.path`` -- so a
    filesystem path in the exception text can never reach the operator channel.
    """
    if isinstance(exc, ImportError):
        top = ((getattr(exc, "name", None) or "").split(".") or [""])[0]
        if top in _NAMEABLE_PY_DEPS:
            return f"missing_dependency:{top}"
        return "missing_dependency"
    return None


def missing_dependency_from_result(res: RunResult) -> Optional[str]:
    """Non-secret ``missing_dependency:<tool>`` when a subprocess TOOL BINARY was
    absent, else None. Uses ONLY the structured ``missing_tool`` (set by
    SubprocessRunner when a binary is genuinely not on the exec PATH). It does not
    fall back to matching the raw error text, because a missing cwd (or other
    ENOENT source) produces the same "No such file" text without being a missing
    dependency -- the structured field is the authoritative, unambiguous signal."""
    tool = getattr(res, "missing_tool", None)
    return f"missing_dependency:{tool}" if tool else None


def first_successful(runner: CommandRunner, attempts: list[ToolAttempt],
                     timeout: Optional[int] = None) -> tuple[ToolAttempt, RunResult, bool]:
    """Light D2 tool fallback. Try each ToolAttempt in order. An attempt whose tool
    is ABSENT (RunResult.error containing FileNotFoundError / 'No such file' / 'not found')
    or HUNG (res.timed_out) is skipped to the next in the chain. The first attempt whose
    success(res) is True wins -> return (att, res, True). If none succeed, return the FIRST
    attempt that actually RAN (for honest failure reporting) with ok=False; if every tool
    was absent, return (attempts[0], RunResult(returncode=None, error='no fallback tool available'), False).
    A clean primary that simply produced no positive result (ran, success False, not absent)
    is a trusted negative -- but still try the remaining attempts before giving up, since a
    different tool may succeed where the primary's output format/version differed.

    "Actually RAN" means the attempt was not a tool-absence -- a clean negative OR a
    hang both count, so the no-fallback sentinel fires *exactly* when every tool was
    absent (never when a present tool merely hung or returned nothing).
    """
    first_ran: Optional[tuple[ToolAttempt, RunResult]] = None
    absent_tools: list[str] = []
    for att in attempts:
        res = runner.run(att.argv, env=att.env, timeout=timeout, cwd=att.cwd)
        if _tool_absent(res):
            dep = missing_dependency_from_result(res)   # OP-1b: remember WHICH binary was absent
            if dep:
                absent_tools.append(dep)
            continue                                 # binary missing -> next in chain
        if first_ran is None:
            first_ran = (att, res)                   # honest-failure candidate (ran or hung)
        if res.timed_out:
            continue                                 # hung -> next in chain, don't test success
        if att.success(res):
            return att, res, True                    # first positive result wins (short-circuit)
    if first_ran is None:                            # every tool was absent
        # OP-1b: name the missing tool(s) rather than a generic sentinel, so the
        # operator learns what to install. Prefer a structured missing_tool.
        named = next((d for d in absent_tools if ":" in d), None)
        sentinel = RunResult(returncode=None, error="no fallback tool available",
                             missing_tool=(named.split(":", 1)[1] if named else None))
        return (attempts[0], sentinel, False)
    att, res = first_ran                             # a trusted negative / hang, honestly reported
    return att, res, False


# ------------------------------------------------------------------ authorization gate
class AuthorizationProvider(ABC):
    """Decides whether a gated op may proceed (per the #66119/#66120 protocol)."""

    @abstractmethod
    def authorize(self, op: str, detail: dict[str, Any]) -> str:
        """Return one of ``approved`` / ``denied`` / ``not_required``."""


class AuthorizedLabProvider(AuthorizationProvider):
    """Treats every op as ``not_required`` when the engagement is authorized.

    Default for an authorized lab (``config.authorized``); when not authorized it
    denies, so an executor fails closed rather than acting without authorization.
    """

    def __init__(self, authorized: bool = True):
        self.authorized = authorized

    def authorize(self, op, detail) -> str:
        return "not_required" if self.authorized else "denied"


# ------------------------------------------------------------------ destructive gate
class DestructiveConfirmationProvider(ABC):
    """Decides whether a destructive (irreversible / code-exec) op may proceed.

    A *per-call runtime* gate, layered ON TOP OF the chaining engine's static
    ``destructive``/``crack_dependent`` eligibility filters (``chain_engine.py``'s
    ``_edge_allowed``) -- the two answer different questions and both apply
    (T3 plan §4.3): the static filter decides whether an executor CLASS may even
    be considered by a composed search; this gate decides whether THIS specific,
    already-resolved invocation (e.g. GENERIC-ALL's ``reset_password`` pivot,
    FORCE-CHANGE-PASSWORD, GPO-ABUSE's SYSVOL write) may actually fire.
    """

    @abstractmethod
    def confirm(self, op: str, detail: dict[str, Any]) -> bool: ...


class InteractiveDestructiveConfirmer(DestructiveConfirmationProvider):
    """Prints a loud warning; blocks on an EXACT 'yes' typed by the operator.

    Fail-closed on EOF (no input available) -- never silently proceeds."""

    def __init__(self, prompt_fn: Callable[[str], str] = input,
                 warn_fn: Optional[Callable[[str], None]] = None):
        self.prompt_fn = prompt_fn
        self.warn_fn = warn_fn or (lambda s: print(s, file=sys.stderr))

    def confirm(self, op: str, detail: dict[str, Any]) -> bool:
        self.warn_fn(f"\n*** DESTRUCTIVE OPERATION ***\nop: {op}\ndetail: {detail}\n"
                      "This is IRREVERSIBLE and/or executes code on a live host.\n")
        try:
            answer = self.prompt_fn("Type 'yes' to proceed, anything else to abort: ")
        except EOFError:
            self.warn_fn(f"[DESTRUCTIVE] {op}: no input available (EOF) -- refusing (fail closed)")
            return False
        return answer.strip() == "yes"


class NonInteractiveDestructiveConfirmer(DestructiveConfirmationProvider):
    """For headless/automated runs ONLY. Fail-closed: proceeds iff explicitly
    pre-authorized via ``config.allow_destructive`` -- never prompts, never
    silently defaults to True. Always prints the warning (visible in logs/output
    either way)."""

    def __init__(self, allowed: bool, warn_fn: Optional[Callable[[str], None]] = None):
        self.allowed = allowed
        self.warn_fn = warn_fn or (lambda s: print(s, file=sys.stderr))

    def confirm(self, op: str, detail: dict[str, Any]) -> bool:
        self.warn_fn(
            f"[DESTRUCTIVE] {op}: {detail} -- non-interactive run; "
            + ("allow_destructive is set, proceeding" if self.allowed
               else "allow_destructive NOT set, refusing"))
        return self.allowed is True


# ------------------------------------------------------------------ executor context
@dataclass
class ExecutorContext:
    """Everything an executor needs at run time, assembled by the orchestrator.

    ``proc_manager`` is the ADR-001 chassis extension: an injected background
    :class:`ProcessManager` for listener-based executors (COERCION, NTLM-RELAY,
    UNCONSTRAINED-DELEG). It is additive and optional -- it defaults to a real
    :class:`SubprocessProcessManager`, so the eight synchronous executors and
    every existing call site are untouched; tests inject a scripted fake.

    ``destructive_confirmer`` is the T3 per-call runtime gate (see
    :class:`DestructiveConfirmationProvider`). ``__post_init__`` defaults it,
    fail-closed, to a :class:`NonInteractiveDestructiveConfirmer` keyed on
    ``config.allow_destructive`` -- so a bare ``ExecutorContext`` built with
    nothing injected (e.g. a unit test) NEVER prompts and NEVER silently allows.
    """
    config: ValidationConfig
    runner: CommandRunner
    authorizer: AuthorizationProvider
    output_dir: Any                      # pathlib.Path for this run's receipts/ccache
    proc_manager: ProcessManager = field(default_factory=SubprocessProcessManager)
    destructive_confirmer: Optional["DestructiveConfirmationProvider"] = None
    # -- composition slots (review B1/B3): empty/False for every standalone run,
    #    so the 15 executors and every existing call site are untouched. The
    #    chaining engine (C) populates them per edge when composing a chain.
    input_caps: dict[str, Any] = field(default_factory=dict)  # threaded creds: password/ccache/nt_hash/aes_key/principal
    env: dict[str, str] = field(default_factory=dict)         # extra env (e.g. KRB5CCNAME=<ccache>) forwarded to runner
    composed: bool = False                                    # True => mutating fronts DEFER rollback to chain teardown

    _private_errors: list[str] = field(default_factory=list, repr=False)
    # Register BEFORE a mutating call. Targets and paths are engine-only secrets.
    _pending_teardown: Optional[dict] = field(default=None, repr=False)
    # Includes interrupted runs, whose caller receives an exception, not a receipt.
    _last_artifact: Optional[dict] = field(default=None, repr=False)
    # Installed ONLY by the CLI display path. Raw artifacts never enter reports.
    on_artifact: Optional[Callable[["ValidationExecutor", dict], None]] = field(
        default=None, repr=False)
    # CLI-only operator store callback; capabilities never enter public reports.
    on_capabilities: Optional[Callable[[list[Capability]], None]] = field(
        default=None, repr=False)
    # Preserve recovery if a later proof raises. Cleared after each execution;
    # only its private reveal key is carried into an exception artifact.
    _pending_reveal_artifact: Optional[dict] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.destructive_confirmer is None:
            self.destructive_confirmer = NonInteractiveDestructiveConfirmer(
                allowed=getattr(self.config, "allow_destructive", False))


# ------------------------------------------------------------------ step / plan records
@dataclass
class StepRecord:
    """One executed (or previewed) chain step."""
    name: str
    ok: bool = False
    argv_display: list[str] = field(default_factory=list)   # redacted, safe to store
    returncode: Optional[int] = None
    note: str = ""

    def as_step(self) -> dict:
        return {"name": self.name, "ok": self.ok}


@dataclass
class ValidationPlan:
    """An operator-facing preview of what an executor would do (no execution)."""
    technique: str
    technique_class: str
    target: dict[str, Any]
    mutating: bool
    terminal_kind: str
    params: dict[str, ParamValue]
    steps_preview: list[str]
    verified_recipe: bool
    recipe_ref: str
    finding_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "class": self.technique_class,
            "target": self.target,
            "mutating": self.mutating,
            "terminal_kind": self.terminal_kind,
            "verified_recipe": self.verified_recipe,
            "recipe_ref": self.recipe_ref,
            "finding": self.finding_summary,
            "params": params_preview(self.params),
            "steps": self.steps_preview,
        }


@dataclass
class ComposableResult:
    """What the chaining engine (C) gets back from one composed edge run.

    Splits the PUBLIC, serializable receipt from the SECRET, engine-only products:
    ``capabilities`` (typed creds threaded downstream in-memory) and
    ``teardown_obligation`` (secret key-material paths for the deferred rollback).
    Neither of the latter two is ever written into a ChainReport (H6)."""
    receipt: dict
    complete: bool
    capabilities: list = field(default_factory=list)   # list[Capability], in-memory only
    teardown_obligation: Optional[dict] = None          # secret paths, engine-only
    executor: Optional["ValidationExecutor"] = None     # for the engine to invoke .teardown()


class StubNotImplemented(NotImplementedError):
    """Raised by a stub executor's ``execute`` -- the recipe is documented, not wired."""


# ------------------------------------------------------------------ executor ABC
class ValidationExecutor(ABC):
    """Base class: parameterize a recipe, execute it, emit a proof.v1 receipt.

    Subclass attributes:
      ``technique`` / ``technique_class`` -- keys into the proof-truth facet.
      ``terminal_kind``   -- one of :data:`proof.TERMINAL_KINDS`.
      ``mutating``        -- True if the chain changes AD (requires rollback).
      ``verified_recipe`` -- True if the recipe was PROVEN end-to-end (#66146).
      ``recipe_ref``      -- the #66146 recipe string this executor encodes.
    """
    technique: str = ""
    technique_class: str = ""
    terminal_kind: str = ""
    mutating: bool = False
    # T3: irreversible / code-exec op -- a STATIC, engine-level eligibility flag
    # (chain_engine.py's _edge_allowed reads this via getattr; declaring it here
    # promotes that defensive read to a real, documented attribute every
    # executor can see and override, same footing as `mutating`). Per-call, the
    # separate RUNTIME gate is ctx.destructive_confirmer (see base.py above).
    destructive: bool = False
    verified_recipe: bool = False
    recipe_ref: str = ""
    # Capability-state metadata for the chaining engine (C). Default empty so an
    # un-annotated executor simply never participates in a composed path; the N1
    # fronts + the C tranche set these over ``states`` constants.
    pre: frozenset = frozenset()
    eff: frozenset = frozenset()
    # Opt in only for fronts with recovery-time _reveal capture. The display
    # hook remains opt-in at the CLI and is never called by production.
    recovers_credentials: bool = False
    retention_supported: bool = False
    # A host-local credential is rejected centrally unless an executor opts in
    # and performs its own host match before constructing an authentication argv.
    accepts_local_auth: bool = False
    # A service ticket may only enter an executor that checks its class and host.
    accepts_service_auth: bool = False

    def verified_recipe_for(self, params: dict[str, ParamValue]) -> bool:
        """Whether this resolved recipe variant has independent proof."""
        return self.verified_recipe

    def mutating_for(self, params: dict[str, ParamValue]) -> bool:
        """Whether this resolved recipe writes state (variant-specific when needed)."""
        return self.mutating

    def can_gain_identity(self, ctx: ExecutorContext) -> bool:
        """Whether this execution can leave a reusable authentication identity."""
        return self.recovers_credentials

    def can_refresh_identity(self, ctx: ExecutorContext) -> bool:
        """Whether a retained write may improve the current identity's rights."""
        return False

    def rescan_after_retained(self, ctx: ExecutorContext, receipt: dict) -> bool:
        """Whether a proved retained write changed this identity's usable rights.

        The default is deliberately conservative: retaining a mutation alone
        does not imply a new authentication context or justify another scan.
        """
        return False

    # -- interface subclasses implement --------------------------------------
    @abstractmethod
    def param_specs(self, ctx: ExecutorContext, finding) -> list[ParamSpec]:
        """Overridable params for this finding, each with a recommended default."""

    @abstractmethod
    def execute(self, ctx: ExecutorContext, finding, params: dict[str, ParamValue]) -> dict:
        """Run the recipe; return a loose artifact
        (``{steps, gate, mutation, terminal_fact, complete, errors}``)."""

    def target_identity(self, ctx: ExecutorContext, finding,
                        params: dict[str, ParamValue]) -> dict[str, Any]:
        """Identity dict for proof-truth matching. Default: the finding host.

        Override where the chain acts on a param-supplied host (e.g. RBCD's
        ``delegate_to``) rather than the finding's own host.
        """
        host = finding.host or ""
        return ctx.config.resolve_target_identity(host) if host else dict(finding.entity)

    def steps_preview(self, ctx: ExecutorContext, finding,
                      params: dict[str, ParamValue]) -> list[str]:
        """Human-readable step preview for the confirmation screen. Optional."""
        return [self.recipe_ref] if self.recipe_ref else []

    # -- composition hooks (review B2/B3) -- default no-ops -------------------
    def revealed_secrets(self, artifact: dict) -> list[SecretReveal]:
        """Live display hook: read ONLY engine-only, underscore-prefixed keys.

        Independent of produced(): recovery can precede a failed proof or cleanup
        and is also available on standalone runs. Called only by the CLI display
        callback, never by receipt construction, persistence, or the chain store.
        """
        return []

    def produced(self, ctx: ExecutorContext, finding,
                 params: dict[str, ParamValue], artifact: dict) -> list[Capability]:
        """Recovered credentials, independent of proof success or composition.

        Existing state producers append these to their original capabilities.
        Pure write/detection primitives retain the default empty result.
        """
        if not self.recovers_credentials or not artifact.get("_reveal"):
            return []
        from ._credential_common import credentials_from_reveals
        return credentials_from_reveals(ctx, artifact, finding=finding, params=params)

    def teardown(self, ctx: ExecutorContext, obligation: dict) -> dict:
        """Run the DEFERRED rollback for a composed mutating edge (B3), using the
        (secret) paths the engine captured in ``obligation`` at mutation time.
        Default: nothing to tear down. Returns
        ``{performed, verified, method, note}``; a mutating front overrides it.
        The engine requires ``verified`` before it reports a chain "clean" (H4)."""
        return {"performed": False, "verified": obligation is None, "method": None,
                "note": ("rollback unavailable" if obligation is not None else
                         "no teardown obligation (non-mutating edge)")}

    def chain_pre(self, ctx, finding) -> frozenset:
        return self.pre

    def chain_eff(self, ctx, finding) -> frozenset:
        return self.eff

    def accepts_control(self, ctx, finding, cap) -> bool:
        """Does this edge accept a threaded control_for(X) capability? Default
        False -- only an edge that genuinely consumes an ACL-control grant
        overrides this (e.g. GENERIC-ALL). Safe default: reject unless claimed."""
        return False

    def accepts_key(self, ctx, finding, cap) -> bool:
        """Does this edge accept a threaded signing-key (krbtgt) capability?
        Default False -- only a forging edge that consumes a krbtgt key overrides
        this and validates the key's channel/format/binding. Safe default: reject."""
        return False

    def accepts_service_credential(self, ctx, finding, credential: Capability) -> bool:
        """Accept an exact service-ticket host and class for this edge.

        A generic Kerberos cache is not evidence of domain-wide authentication.
        Consumers must opt in and check their actual transport and target set.
        """
        return False

    def _params(self, ctx, finding, overrides=None):
        bound = dict(getattr(finding, "_overrides", {}))
        bound.update(overrides or {})
        return resolve_params(self.param_specs(ctx, finding), bound)

    # -- shared orchestration -------------------------------------------------
    def plan(self, ctx: ExecutorContext, finding,
             overrides: Optional[dict[str, Any]] = None) -> ValidationPlan:
        """Resolve params (with any overrides) and build a non-executing preview."""
        params = self._params(ctx, finding, overrides)
        return ValidationPlan(
            technique=self.technique, technique_class=self.technique_class,
            target=self.target_identity(ctx, finding, params),
            mutating=self.mutating_for(params), terminal_kind=self.terminal_kind,
            params=params, steps_preview=self.steps_preview(ctx, finding, params),
            verified_recipe=self.verified_recipe_for(params), recipe_ref=self.recipe_ref,
            finding_summary=finding.summary(),
        )

    def _execute_to_artifact(self, ctx: ExecutorContext, finding,
                             params: dict[str, ParamValue]) -> dict:
        """Execute with a pre-registered cleanup obligation on every write.

        Catch process-control exceptions long enough to attempt cleanup and keep
        a runtime artifact, then propagate them so the caller still stops.
        """
        ctx._pending_teardown = None
        ctx._pending_reveal_artifact = None
        ctx._last_artifact = None
        if ctx.config.local_auth_host and not self.accepts_local_auth:
            artifact = {"steps": [], "gate": {"classifier": "not_required", "op": None},
                        "mutation": {"applied": False}, "terminal_fact": None,
                        "complete": False, "errors": ["local_credential_unsupported"]}
            ctx._last_artifact = artifact
            return artifact
        service_host = ctx.config.service_auth_host
        if service_host and (not self.accepts_service_auth or
                             (finding.host or "").casefold().rstrip(".") !=
                             service_host.casefold().rstrip(".")):
            artifact = {"steps": [], "gate": {"classifier": "not_required", "op": None},
                        "mutation": {"applied": False}, "terminal_fact": None,
                        "complete": False, "errors": ["service_ticket_target_unsupported"]}
            ctx._last_artifact = artifact
            return artifact
        if (ctx.config.retain_access and self.mutating_for(params)
                and not self.retention_supported):
            artifact = {"steps": [], "gate": {"classifier": "not_required", "op": None},
                        "mutation": {"applied": False}, "terminal_fact": None,
                        "complete": False, "errors": ["retention_unsupported"]}
            ctx._last_artifact = artifact
            return artifact
        interruption = None
        try:
            try:
                artifact = self.execute(ctx, finding, params)
            except BaseException as exc:
                ctx._private_errors.append(str(exc))
                dep = classify_missing_dependency(exc)
                if dep is not None:               # missing Python lib -> name it, don't disguise
                    error = dep
                elif isinstance(exc, StubNotImplemented):
                    error = "stub_not_implemented"
                else:
                    error = "executor_exception"
                artifact = {"steps": [], "complete": False, "errors": [error]}
                if ctx._pending_reveal_artifact is not None:
                    artifact["_reveal"] = ctx._pending_reveal_artifact.get("_reveal", [])
                    if "_credential_cache" in ctx._pending_reveal_artifact:
                        artifact["_credential_cache"] = ctx._pending_reveal_artifact["_credential_cache"]
                if not isinstance(exc, Exception):
                    interruption = exc
                if ctx._pending_teardown is not None:
                    cleanup_stop = self._recover_mutation(ctx, artifact, ctx._pending_teardown)
                    interruption = interruption or cleanup_stop
            else:
                obligation = ctx._pending_teardown
                mutation = artifact.get("mutation") or {}
                rollback = mutation.get("rollback") or {}
                deferred = artifact.get("teardown_obligation") is not None
                # A failed write predicate is not evidence that nothing changed.
                # Recover early returns that did not reach an inline rollback.
                retained = (mutation.get("retained") is True
                            and artifact.get("complete") is True)
                if (obligation is not None and not deferred and not retained
                        and not rollback.get("performed")
                        and "gate_denied:rollback" not in artifact.get("errors", [])):
                    interruption = self._recover_mutation(ctx, artifact, obligation)
                elif mutation.get("applied"):
                    if deferred:
                        # An outstanding B3 rollback has not been verified yet.
                        rollback["verified"] = False
                    mutation["dirty"] = (not deferred and not retained
                                         and rollback.get("verified") is not True)
                    if rollback.get("verified") is True or retained:
                        ctx._pending_teardown = None
                    elif mutation["dirty"] and obligation is not None:
                        artifact["teardown_obligation"] = obligation
            ctx._last_artifact = artifact
            if interruption is not None:
                raise interruption
            return artifact
        finally:
            ctx._pending_reveal_artifact = None

    def _recover_mutation(self, ctx: ExecutorContext, artifact: dict,
                          obligation: dict) -> Optional[BaseException]:
        """Best-effort teardown; absence of positive verification stays DIRTY.

        Never expose the obligation or an exception's text in a receipt. Keep
        unresolved targets in the engine-only artifact for later recovery.
        """
        rollback = {"performed": False, "method": None, "verified": False}
        mutation = {"applied": True, "dirty": True, "rollback": rollback}
        artifact["mutation"] = mutation
        artifact["teardown_obligation"] = obligation
        # Publish the conservative state BEFORE cleanup, which can itself stop.
        ctx._last_artifact = artifact
        interruption = None
        try:
            result = self.teardown(ctx, obligation)
            rollback.update(proof.normalize_mutation({"rollback": result})["rollback"])
            # A no-op cannot discharge a pre-write mutation obligation.
            rollback["verified"] = rollback["verified"] and rollback["performed"]
        except BaseException as exc:
            ctx._private_errors.append(str(exc))
            artifact.setdefault("errors", []).append("teardown_exception")
            if not isinstance(exc, Exception):
                interruption = exc
        mutation["dirty"] = rollback["verified"] is not True
        if rollback["verified"] is True:
            ctx._pending_teardown = None
            artifact.pop("teardown_obligation", None)
        else:
            artifact.setdefault("errors", []).append("rollback_unverified")
        return interruption

    def _receipt_from(self, ctx: ExecutorContext, finding,
                      params: dict[str, ParamValue], artifact: dict) -> dict:
        """Build the ``proof.v1`` receipt from a loose artifact. Shared by ``run``
        and ``run_composable`` so the receipt (and its secret-scrubbing) is
        identical on both paths. ``artifact`` keys outside the receipt schema
        (e.g. ``teardown_obligation``) are ignored here, so engine-only secret
        paths never reach the receipt (H6)."""
        executor_meta = {"name": type(self).__name__, "technique": self.technique,
                         "verified_recipe": self.verified_recipe_for(params)}
        candidate = {"finding_id": finding.finding_id, "logical_id": finding.logical_id,
                     "host": finding.host, **{k: v for k, v in finding.entity.items()
                                              if not isinstance(v, (dict, list))}}
        return proof.build_receipt(
            technique=self.technique, cls=self.technique_class,
            target=self.target_identity(ctx, finding, params),
            steps=artifact.get("steps"), gate=artifact.get("gate"),
            mutation=artifact.get("mutation"), terminal_fact=artifact.get("terminal_fact"),
            complete=artifact.get("complete", False),
            candidate=candidate, executor=executor_meta,
            errors=artifact.get("errors"),
        )

    def run(self, ctx: ExecutorContext, finding,
            overrides: Optional[dict[str, Any]] = None) -> dict:
        """Full path: resolve params, execute, and return a proof.v1 receipt.

        Any exception inside ``execute`` yields an incomplete receipt carrying
        the error (never a fabricated proof).
        """
        params = self._params(ctx, finding, overrides)
        artifact = self._execute_to_artifact(ctx, finding, params)
        if ctx.config.collect_creds and ctx.on_capabilities is not None:
            ctx.on_capabilities(self.produced(ctx, finding, params, artifact))
        if ctx.config.show_flag and ctx.on_artifact is not None:
            ctx.on_artifact(self, artifact)
        return self._receipt_from(ctx, finding, params, artifact)

    def run_composable(self, ctx: ExecutorContext, finding,
                       overrides: Optional[dict[str, Any]] = None) -> "ComposableResult":
        """The engine-facing path (C): execute this edge as part of a chain and
        return the receipt PLUS the machine-consumable products -- the typed
        capabilities to thread downstream, and the deferred-teardown obligation
        (secret paths, engine-only, never in the receipt). ``ctx.composed`` tells
        a mutating front to DEFER its rollback so the key material survives for a
        downstream terminal (B3)."""
        params = self._params(ctx, finding, overrides)
        artifact = self._execute_to_artifact(ctx, finding, params)
        if ctx.config.show_flag and ctx.on_artifact is not None:
            ctx.on_artifact(self, artifact)
        receipt = self._receipt_from(ctx, finding, params, artifact)
        caps = self.produced(ctx, finding, params, artifact)
        if ctx.config.collect_creds and ctx.on_capabilities is not None:
            ctx.on_capabilities(caps)
        if not artifact.get("complete"):
            # Failed proof still retains recovered credentials. Preserve the
            # previous complete-only gate for all existing state capabilities.
            caps = [cap for cap in caps if isinstance(cap, Credential)]
        return ComposableResult(
            receipt=receipt,
            complete=bool(artifact.get("complete")),
            capabilities=list(caps),
            teardown_obligation=artifact.get("teardown_obligation"),
            executor=self,
        )

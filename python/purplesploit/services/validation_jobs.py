"""Async job engine for the validation web service (S2).

A technique run can take a long time (roast+crack, relay, coercion) and may pause at
a destructive-operation gate. This runs each one in a background thread, streams
coarse progress events (one per subprocess invocation, via a wrapped runner), pauses
at the destructive gate until the operator approves/denies in the browser, and exposes
the final proof.v1 receipt.

Security: events and the gate detail carry no secrets (tool basenames + the public op
detail the CLI already shows the operator); the final receipt is secret-free by design.
Recovered secret values live only in the credential store and are reachable solely via
the explicit, authenticated reveal endpoint.

A failed job's PUBLIC error (the snapshot, ``/jobs``, the stream) is allowlist-gated, not
scrubbed: the message of an exception is published only when its TYPE is one whose text
is fixed and secret-free by construction (``PublicError`` and the engine's input /
proposal / credential-scope errors, which raise constant codes). Every other exception
is reduced to ``internal_error: <ClassName>``. Its full text goes ONLY to the private,
best-effort-redacted server log (logger ``purplesploit.validation.jobs``). Redacting
arbitrary exception text can never be complete (short secrets, nested or request-param
values, secrets that first appear inside the exception), so no public output depends on it.
"""
from __future__ import annotations

import logging
import os
import threading
import time
import traceback
import uuid
from typing import Any, Callable, Optional

from purplesploit.validation.executors.base import DestructiveConfirmationProvider

TERMINAL = {"complete", "failed", "cancelled"}
_GATE_TIMEOUT_S = 900          # a gate left unanswered this long is auto-denied (fail-closed)
_ERROR_MAX = 400               # cap on the failure message surfaced to the browser
_PRIVATE_MAX = 8000            # cap on the private (server-log) failure detail
_LOG = logging.getLogger("purplesploit.validation.jobs")


class PublicError(ValueError):
    """A web-layer error whose message is fixed by this service and is secret-free by
    construction (a code, never request content). Surfaced to the client as a 422."""


class PublicNotFound(KeyError):
    """A web-layer 'no such thing' (e.g. an unknown technique) with a fixed message (404)."""


_PUBLIC_TYPES: Optional[tuple] = None


def _public_types() -> tuple:
    """The ALLOWLIST of exception types whose message may be shown to a client. The
    engine's own errors are documented 'public, payload-free' and only ever raise
    constant codes (names of parameters, never values); ``ParamValidationError`` and
    everything else is deliberately absent. Matching is by EXACT type, not subclass."""
    global _PUBLIC_TYPES
    if _PUBLIC_TYPES is None:
        from purplesploit.validation.identity import CredentialScopeError
        from purplesploit.validation.inputs import InputError
        from purplesploit.validation.proposals import ProposalError
        _PUBLIC_TYPES = (PublicError, PublicNotFound, InputError, ProposalError,
                         CredentialScopeError)
    return _PUBLIC_TYPES


def public_error_text(exc: BaseException) -> Optional[str]:
    """The one-line message of an allowlisted exception, or ``None`` for any other type."""
    if type(exc) not in _public_types():
        return None
    raw = exc.args[0] if exc.args else ""
    return " ".join(str(raw).split())


def _scrub(text: str, redact=(), min_len: int = 1) -> str:
    for secret in sorted({str(r) for r in redact if r}, key=len, reverse=True):
        if len(secret) >= min_len:
            text = text.replace(secret, "***")
    return text


def _safe_error(exc: BaseException, redact=()) -> str:
    """The PUBLIC failure text for a job (see the module docstring). Allowlisted types
    surface their (fixed-code) message, additionally scrubbed of the request's known
    secrets and capped; every other exception is reduced to its class name."""
    msg = public_error_text(exc)
    if msg is None:
        return f"internal_error: {type(exc).__name__} (details are in the server log)"
    msg = _scrub(msg, redact, min_len=3)
    if len(msg) > _ERROR_MAX:
        msg = msg[:_ERROR_MAX] + "..."
    return msg or type(exc).__name__


def log_private_failure(what: str, exc: BaseException, redact=()) -> str:
    """Record a failure's full detail, best-effort redacted, in the private server log
    (never in a response) and return the redacted text."""
    try:
        detail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        detail = _scrub(detail, redact)[-_PRIVATE_MAX:]
        _LOG.warning("%s failed:\n%s", what, detail)
        return detail
    except Exception:                          # logging must never break the caller
        _LOG.warning("%s failed: %s (detail unavailable)", what, type(exc).__name__)
        return ""


class _ProgressRunner:
    """Wraps a CommandRunner, emitting one event per subprocess invocation."""

    def __init__(self, inner, emit: Callable[[str, str], None]):
        self._inner = inner
        self._emit = emit

    def run(self, argv, **kw):
        tool = os.path.basename(str(argv[0])) if argv else "?"
        self._emit("step", f"running {tool}")
        return self._inner.run(argv, **kw)

    def start(self, argv, **kw):
        tool = os.path.basename(str(argv[0])) if argv else "?"
        self._emit("step", f"starting {tool}")
        return self._inner.start(argv, **kw)


class _WebDestructiveConfirmer(DestructiveConfirmationProvider):
    """Pauses the job at a destructive op until the operator approves/denies."""

    def __init__(self, job: "Job"):
        self._job = job

    def confirm(self, op: str, detail: dict[str, Any]) -> bool:
        return self._job.await_gate(op, detail)


class Job:
    def __init__(self, technique: str):
        self.id = uuid.uuid4().hex[:16]
        self.technique = technique
        self.status = "queued"
        self.created_at = time.time()
        self.result: Optional[dict] = None
        self.error: Optional[str] = None
        self.pending_gate: Optional[dict] = None
        self._events: list[dict] = []
        self._rev = 0
        self._lock = threading.Lock()
        self._gate_event = threading.Event()
        self._decision: Optional[bool] = None
        self._cancelled = False
        self._redact: tuple[str, ...] = ()     # secret literals scrubbed from the private log
        self._private_error: Optional[str] = None   # redacted failure detail; NEVER in snapshot()

    # -- events ---------------------------------------------------------------
    def add_event(self, kind: str, message: str) -> None:
        with self._lock:
            self._rev += 1
            self._events.append({"revision": self._rev, "kind": kind,
                                 "message": message, "ts": round(time.time(), 3)})

    def set_status(self, status: str) -> None:
        with self._lock:
            self.status = status
        self.add_event("status", status)

    def events_after(self, after: int) -> list[dict]:
        with self._lock:
            return [e for e in self._events if e["revision"] > after]

    def snapshot(self) -> dict:
        with self._lock:
            return {"id": self.id, "technique": self.technique, "status": self.status,
                    "created_at": self.created_at, "error": self.error,
                    "pending_gate": self.pending_gate,
                    "events": list(self._events),
                    "result": self.result if self.status in TERMINAL else None}

    # -- destructive gate -----------------------------------------------------
    def await_gate(self, op: str, detail: dict) -> bool:
        if self._cancelled:
            return False
        with self._lock:
            # `detail` is the same public, non-secret detail the CLI prints at the gate.
            self.pending_gate = {"op": op, "detail": detail}
            self.status = "awaiting_approval"
        self.add_event("gate", f"destructive op needs approval: {op}")
        approved = self._gate_event.wait(timeout=_GATE_TIMEOUT_S)
        with self._lock:
            # Fail closed: a timeout OR a cancel is a DENY, regardless of _decision.
            decision = bool(self._decision) if (approved and not self._cancelled) else False
            self.pending_gate = None
            self.status = "running"
            self._gate_event.clear()
            self._decision = None
        self.add_event("gate", "approved" if decision else "denied")
        return decision

    def decide_gate(self, approve: bool) -> bool:
        with self._lock:
            if self.status != "awaiting_approval" or self._cancelled:
                return False                   # a cancelled job can never be approved
            self._decision = bool(approve)
        self._gate_event.set()
        return True

    def cancel(self) -> None:
        with self._lock:                       # serialized with decide_gate
            self._cancelled = True
            if self.status == "awaiting_approval":
                self._decision = False         # a pending gate becomes a denial
        self._gate_event.set()


class ValidationJobs:
    """In-process registry of background validation jobs (single-operator localhost)."""

    def __init__(self):
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def submit(self, technique: str, work: Callable[["Job"], dict],
               redact=()) -> Job:
        """Run ``work(job)`` in a background thread. The ``work`` closure builds the
        orchestrator and should wrap its context with :class:`_ProgressRunner` and
        :class:`_WebDestructiveConfirmer` (via ``progress_runner`` /
        ``web_confirmer`` below), then return the public receipt."""
        job = Job(technique)
        job._redact = tuple(str(r) for r in redact if r)
        with self._lock:
            self._jobs[job.id] = job
        t = threading.Thread(target=self._run, args=(job, work), daemon=True)
        t.start()
        return job

    def _run(self, job: Job, work: Callable[["Job"], dict]) -> None:
        job.set_status("running")
        try:
            receipt = work(job)
            job.result = receipt
            job.set_status("cancelled" if job._cancelled else "complete")
        except Exception as exc:
            # Public: allowlisted message or a generic code. Private: full detail, server log.
            job.error = _safe_error(exc, job._redact)
            job._private_error = log_private_failure(
                f"validation job {job.id} ({job.technique})", exc, job._redact)
            job.set_status("failed")
        job.add_event("done", "finished")

    # Expose the wrappers so the work closure in validation_api can install them.
    @staticmethod
    def progress_runner(inner, job: Job) -> _ProgressRunner:
        return _ProgressRunner(inner, job.add_event)

    @staticmethod
    def web_confirmer(job: Job) -> _WebDestructiveConfirmer:
        return _WebDestructiveConfirmer(job)

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list_ids(self) -> list[str]:
        with self._lock:
            return list(self._jobs)

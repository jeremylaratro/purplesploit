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
"""
from __future__ import annotations

import os
import threading
import time
import uuid
from typing import Any, Callable, Optional

from purplesploit.validation.executors.base import DestructiveConfirmationProvider

TERMINAL = {"complete", "failed", "cancelled"}
_GATE_TIMEOUT_S = 900          # a gate left unanswered this long is auto-denied (fail-closed)
_ERROR_MAX = 400               # cap on the failure message surfaced to the browser


def _safe_error(exc: BaseException, redact=()) -> str:
    """``ClassName: message`` for a failed job, so the operator sees WHY it failed (not
    just the exception class). Secret values the operator submitted are scrubbed, the
    text is collapsed to one line and capped."""
    msg = " ".join(str(exc).split())
    for secret in redact:
        if secret and len(secret) >= 3:
            msg = msg.replace(secret, "***")
    if len(msg) > _ERROR_MAX:
        msg = msg[:_ERROR_MAX] + "..."
    name = type(exc).__name__
    return f"{name}: {msg}" if msg else name


class _ProgressRunner:
    """Wraps a CommandRunner, emitting one event per subprocess invocation."""

    def __init__(self, inner, emit: Callable[[str, str], None]):
        self._inner = inner
        self._emit = emit

    def run(self, argv, **kw):
        tool = os.path.basename(str(argv[0])) if argv else "?"
        self._emit("step", f"running {tool}")
        return self._inner.run(argv, **kw)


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
        self._redact: tuple[str, ...] = ()     # secret literals scrubbed from `error`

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
            # Surface the real (redacted, bounded) message, not just the class name.
            job.error = _safe_error(exc, job._redact)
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

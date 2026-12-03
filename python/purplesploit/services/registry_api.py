"""Registry-driven HTTP surface (S2a) -- the unified capability catalog + run.

A thin, PUBLIC-only HTTP surface over the S1 capability registry, driven through
the S2a :class:`~purplesploit.services.broker.ExecutionBroker`. It is the
web-facing seam S3 repoints its UI onto: discover capabilities from BOTH worlds
and run one, with the broker's engagement / authorizer / destructive gates applied
and only ``JobResult.to_dict()`` (public, secret-free) ever returned.

This surface deliberately mounts UNDER the composition root's
:class:`ApplicationSecurity` (``services.server.build_application``) -- it adds no
auth of its own. Errors are fixed, secret-free codes (``PublicError`` /
``PublicNotFound``); any other exception is reduced to a generic code, its detail
going only to the private server log, exactly as the validation surface does.
"""
from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Optional
from uuid import uuid4

from fastapi import APIRouter, Body, Header, HTTPException, Query, Response
from fastapi.responses import FileResponse, StreamingResponse

from purplesploit.registry.spec import Runtime
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.credentials import (CredentialResolver,
                                               CredentialResolutionError)
from purplesploit.services.validation_jobs import (PublicError, PublicNotFound,
                                                   ValidationJobs, TERMINAL,
                                                   log_private_failure,
                                                   public_error_text)
from purplesploit.validation.config import ValidationConfig


def _safe_label(cap_id: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in cap_id).strip("-")[:64] or "cap"


class RegistrySurface:
    """Programmatic facade the registry HTTP routes delegate to.

    Owns the per-request construction of a :class:`Runtime` (a module Framework for
    ``module/*`` ids; a :class:`ValidationConfig` for ``validation/*`` ids) and the
    credential resolution (store pinned under the shared data dir), then hands off
    to the broker. Returns bound public forms, public envelopes and safe job events.
    """

    def __init__(self, broker: ExecutionBroker, framework, data_dir: str | Path):
        self.broker = broker
        self.framework = framework
        self.data_dir = Path(data_dir)
        self.jobs = ValidationJobs()
        # The browser opts into the shipped orchestration providers. Register on
        # the SAME registry used by the broker; do not build a parallel catalog.
        from purplesploit.registry.adapters.aranum import (
            AranumNetworkEnumProvider, AranumPrivescEnumProvider)
        from purplesploit.registry.adapters.fleet_privesc import FleetPrivescProvider
        for provider in (AranumNetworkEnumProvider(), AranumPrivescEnumProvider(),
                         FleetPrivescProvider()):
            if provider.id not in broker.registry:
                broker.registry.register(provider)

    # -- discovery (read-only) ----------------------------------------------
    def catalog(self, surface: Optional[str] = None) -> dict:
        return {"capabilities": self.broker.catalog(surface),
                "surfaces": self.broker.registry.surfaces()}

    def describe(self, cap_id: str) -> dict:
        from purplesploit.registry.spec import CapabilityNotFound, ProviderError
        try:
            return self.broker.describe(cap_id)
        except CapabilityNotFound:
            raise PublicNotFound("capability_not_found") from None
        except ProviderError as exc:
            raise PublicError(exc.code) from None

    def form(self, body: dict) -> dict:
        """Bind context/credentials without submitting; publish ONLY broker.form."""
        from purplesploit.registry.spec import CapabilityNotFound, ProviderError
        cap_id, runtime, credential_ref = self._invocation(body)
        try:
            return self.broker.form(cap_id, runtime, body.get("target"), credential_ref)
        except CapabilityNotFound:
            raise PublicNotFound("capability_not_found") from None
        except ProviderError as exc:
            raise PublicError(exc.code) from None

    # -- run one capability through the broker ------------------------------
    def _invocation(self, body: dict):
        if not isinstance(body, dict):
            raise PublicError("request body must be a JSON object")
        cap_id = body.get("id")
        if not isinstance(cap_id, str) or not cap_id:
            raise PublicError("id is required")
        inputs = body.get("inputs")
        if inputs is not None and not isinstance(inputs, dict):
            raise PublicError("inputs must be an object")
        config = body.get("config")
        if config is not None and not isinstance(config, dict):
            raise PublicError("config must be an object")
        for name in ("engagement_id", "approval_id"):
            if body.get(name) is not None and not isinstance(body[name], str):
                raise PublicError(f"{name} must be a string")
        if "background" in body and type(body["background"]) is not bool:
            raise PublicError("background must be a boolean")
        runtime, resolver = self._runtime_for(cap_id, config or {})
        try:
            resolved = resolver.resolve(body.get("credential"))
        except CredentialResolutionError as exc:
            raise PublicError(str(exc)) from None
        return cap_id, runtime, resolved.credential_ref if resolved else None

    def run(self, body: dict) -> dict:
        cap_id, runtime, credential_ref = self._invocation(body)
        inputs = body.get("inputs")
        engagement_id = body.get("engagement_id")
        confirm = body.get("confirm_destructive") is True
        approval_id = body.get("approval_id")
        target = body.get("target")

        # Unknown ids retain the broker's public capability_not_found envelope.
        spec = self.describe(cap_id) if cap_id in self.broker.registry else {}
        if body.get("background") is True or spec.get("execution_mode") == "background":
            def work(job):
                # Runtime has no per-operation confirmer injection slot. This is
                # an explicit PER-RUN approval, before broker.run; the broker and
                # engine still enforce their own destructive gates unchanged.
                metadata = spec.get("metadata", {})
                mutating = (metadata.get("destructive") is True
                            or metadata.get("mutating") is True
                            or metadata.get("technique") == "NTLM-RELAY")
                approved = confirm
                if confirm and mutating:
                    approved = job.await_gate("capability execution", {"capability_id": cap_id})
                if job._cancelled:
                    approved = False
                    # A queued/cancelled read-only run must not start either.
                    return {"capability_id": cap_id, "surface_kind": spec.get("surface_kind", ""),
                            "job_id": job.id, "status": "incomplete",
                            "result": {"allowed": False, "reason": "job_cancelled"}}
                from purplesploit.validation.executors.base import SubprocessRunner
                inner = runtime.command_runner or SubprocessRunner()
                runtime.command_runner = _PublicProgressRunner(inner, job)
                return self.broker.run(
                    cap_id, runtime, target_or_finding=target,
                    credential_ref=credential_ref, inputs=inputs,
                    engagement_id=engagement_id, confirm_destructive=approved,
                    approval_id=approval_id).to_dict()

            return self.jobs.submit(cap_id, work).snapshot()

        result = self.broker.run(cap_id, runtime, target_or_finding=target,
                                 credential_ref=credential_ref, inputs=inputs,
                                 engagement_id=engagement_id,
                                 confirm_destructive=confirm,
                                 approval_id=approval_id)
        return result.to_dict()        # PUBLIC only, by construction

    def _runtime_for(self, cap_id: str, config: dict):
        output_dir = self.data_dir / "registry-runs" / _safe_label(cap_id) / uuid4().hex
        if cap_id.startswith("module/"):
            if self.framework is None:
                raise PublicError("module_capabilities_unavailable")
            # supplied-credential resolution; store refs also work if pinned.
            resolver = CredentialResolver.from_config(self._pin_config())
            return Runtime(framework=self.framework, output_dir=output_dir), resolver
        # The runtime container supports any registered non-validation provider,
        # including fleet / aranum and future secrets-scan providers. Discovery
        # is never filtered to a hardcoded list of capability IDs.
        if not cap_id.startswith("validation/") and cap_id in self.broker.registry:
            return Runtime(framework=self.framework, output_dir=output_dir), \
                CredentialResolver.from_config(self._pin_config())
        if cap_id.startswith("validation/"):
            if not isinstance(config, dict):
                raise PublicError("config must be an object")
            domain, dc_ip = config.get("domain"), config.get("dc_ip")
            if not isinstance(domain, str) or not isinstance(dc_ip, str) or not domain or not dc_ip:
                raise PublicError("validation capabilities require config.domain and config.dc_ip")
            cfg = ValidationConfig(
                domain=str(domain), dc_ip=str(dc_ip),
                output_dir=output_dir,
                cred_store_dir=str(self.data_dir / "cred-store"))
            # These are operator context, not engine policy / authorization knobs.
            for name in ("dns_server", "kdc_host", "netbios_domain",
                         "local_auth_host", "local_auth_realm", "service_auth_host", "service_auth_class"):
                if config.get(name) is not None:
                    if not isinstance(config[name], str):
                        raise PublicError(f"{name} must be a string")
                    setattr(cfg, name, config[name])
            # HIGH-1: the composition root injects the EXPLICIT production authorizer
            # (the broker refuses a technique run with no authorizer). AuthorizedLab
            # keyed on config.authorized (an authorized lab -> not_required).
            from purplesploit.validation.executors.base import AuthorizedLabProvider
            runtime = Runtime(validation_config=cfg, output_dir=cfg.output_dir,
                              authorizer=AuthorizedLabProvider(bool(cfg.authorized)))
            return runtime, CredentialResolver.from_config(cfg)
        raise PublicNotFound("unsupported_capability_surface")

    def _pin_config(self) -> ValidationConfig:
        # A placeholder config only to locate the SHARED credential store for the
        # module world's store-ref resolution (domain/dc_ip are not used here).
        return ValidationConfig(domain="placeholder.local", dc_ip="0.0.0.0",
                                output_dir=self.data_dir / "registry-runs",
                                cred_store_dir=str(self.data_dir / "cred-store"))


class _PublicProgressRunner:
    """Coarse progress only: never publish argv, tool output, or provider text."""

    def __init__(self, inner, job):
        self.inner, self.job = inner, job

    def run(self, argv, **kwargs):
        self.job.add_event("step", "command started")
        result = self.inner.run(argv, **kwargs)
        self.job.add_event("step", "command finished")
        return result


def _errors(function):
    """Map allowlisted (secret-free) exceptions to their code; reduce everything
    else to a generic code with the detail going only to the private server log."""
    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except HTTPException:
            raise
        except Exception as exc:
            status = 404 if isinstance(exc, (KeyError, FileNotFoundError)) else 422
            text = public_error_text(exc)
            if text is None:
                log_private_failure(f"registry request {function.__name__}", exc)
                text = "not_found" if status == 404 else "request_invalid (details are in the server log)"
            raise HTTPException(status, text) from None
    return call


def create_registry_router(surface: RegistrySurface) -> APIRouter:
    router = APIRouter(tags=["registry"])

    @router.get("/api/v1/registry/capabilities")
    @_errors
    def capabilities(surface_kind: Optional[str] = Query(default=None)):
        return surface.catalog(surface_kind)

    @router.get("/api/v1/registry/capability")
    @_errors
    def capability(id: str = Query(...)):
        return surface.describe(id)

    @router.post("/api/v1/registry/prepare")
    @_errors
    def prepare(body: dict = Body(...)):
        return surface.form(body)

    @router.post("/api/v1/registry/run")
    @_errors
    def run(response: Response, body: dict = Body(...)):
        result = surface.run(body)
        if "id" in result:
            response.status_code = 202
        return result

    def get_job(job_id):
        job = surface.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "no such job")
        return job

    @router.get("/api/v1/registry/jobs")
    def jobs():
        return {"jobs": [get_job(jid).snapshot() for jid in surface.jobs.list_ids()]}

    @router.get("/api/v1/registry/jobs/{job_id}")
    def job_get(job_id: str):
        return get_job(job_id).snapshot()

    @router.get("/api/v1/registry/jobs/{job_id}/stream")
    def job_stream(job_id: str, last_event_id: Optional[str] = Header(default=None)):
        import asyncio
        import json
        import time
        job = get_job(job_id)
        try:
            last = max(0, int(last_event_id or 0))
        except ValueError:
            raise HTTPException(422, "invalid_event_id") from None

        async def gen():
            revision = last
            deadline = time.monotonic() + 3600
            while True:
                snapshot = job.snapshot()
                for ev in snapshot["events"]:
                    if ev["revision"] > revision:
                        revision = ev["revision"]
                        yield f"id: {revision}\nevent: {ev['kind']}\ndata: {json.dumps(ev)}\n\n"
                if snapshot["status"] in TERMINAL or time.monotonic() > deadline:
                    yield f"event: end\ndata: {json.dumps({'status': snapshot['status']})}\n\n"
                    return
                yield ": keepalive\n\n"
                await asyncio.sleep(0.4)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @router.post("/api/v1/registry/jobs/{job_id}/approve")
    def job_approve(job_id: str, body: dict = Body(default={})):
        approve = body.get("approve") is True
        if not get_job(job_id).decide_gate(approve):
            raise HTTPException(409, "job is not awaiting approval")
        return {"ok": True, "approved": approve}

    @router.post("/api/v1/registry/jobs/{job_id}/cancel")
    def job_cancel(job_id: str):
        get_job(job_id).cancel()
        return {"ok": True}

    # The supported composition root mounts this router but did not serve the
    # portal assets. Keep them on the same origin as the broker API. Resolve and
    # constrain paths before FileResponse (no operator/server files can be read).
    static_root = (Path(__file__).resolve().parents[1] / "web" / "static").resolve()

    @router.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(static_root / "index.html")

    @router.get("/static/{asset_path:path}", include_in_schema=False)
    def asset(asset_path: str):
        path = (static_root / asset_path).resolve()
        if not path.is_relative_to(static_root) or not path.is_file():
            raise HTTPException(404, "not_found")
        return FileResponse(path)

    return router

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

import json
from functools import wraps
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Body, Header, HTTPException, Query, Response
from fastapi.responses import FileResponse, StreamingResponse

from purplesploit.core.secrets import SecretRedactor, is_secret_key
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.credentials import CredentialResolutionError, activate_credential
from purplesploit.services.privesc_presentation import present_registry_result
from purplesploit.services.registry_runtime import (
    RegistryRuntimeFactory, SECRET_CONFIG_FIELDS,
)
from purplesploit.services.validation_jobs import (PublicError, PublicNotFound,
                                                   ValidationJobs, TERMINAL,
                                                   log_private_failure,
                                                   public_error_text)


class RegistrySurface:
    """Programmatic facade the registry HTTP routes delegate to.

    Owns the per-request construction of a :class:`Runtime` (a module Framework for
    ``module/*`` ids; a :class:`ValidationConfig` for ``validation/*`` ids) and the
    credential resolution (store pinned under the shared data dir), then hands off
    to the broker. Returns bound public forms, public envelopes and safe job events.
    """

    def __init__(self, broker: ExecutionBroker, framework, data_dir: str | Path,
                 services=None):
        self.broker = broker
        self.framework = framework
        self.services = services
        self.data_dir = Path(data_dir)
        self.runtime_factory = RegistryRuntimeFactory(framework, self.data_dir)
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

    # -- persistent, public-only operator workspace -------------------------
    @staticmethod
    def _workspace_key(cap_id: str) -> str:
        return f"registry.workspace:{cap_id}"

    def context(self) -> dict:
        value = self.framework.database.get_operator_state(
            "registry.context", {"target": "", "credential": ""},
        )
        return value if isinstance(value, dict) else {"target": "", "credential": ""}

    def save_context(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise PublicError("request body must be a JSON object")
        value = {}
        for name in ("target", "credential"):
            item = body.get(name, "")
            if not isinstance(item, str) or len(item) > 512 or any(c in item for c in "\r\n\0"):
                raise PublicError(f"{name}_selector_invalid")
            value[name] = item.strip()
        if value["credential"]:
            try:
                self.runtime_factory.credential_resolver().resolve(value["credential"])
            except CredentialResolutionError as exc:
                raise PublicError(str(exc)) from None
        self.framework.database.set_operator_state("registry.context", value)
        return value

    def workspace(self, cap_id: str | None = None) -> dict:
        selected = self.framework.database.get_operator_state("registry.selected", "")
        if cap_id is None:
            cap_id = selected if isinstance(selected, str) else ""
        if not cap_id:
            return {"selected": "", "draft": {}, "last_result": None}
        if cap_id not in self.broker.registry:
            raise PublicNotFound("capability_not_found")
        value = self.framework.database.get_operator_state(
            self._workspace_key(cap_id), {},
        )
        value = value if isinstance(value, dict) else {}
        draft = value.get("draft") if isinstance(value.get("draft"), dict) else {}
        safe_draft = self._safe_workspace_draft(cap_id, draft)
        last_result = value.get("last_result") \
            if isinstance(value.get("last_result"), dict) else None
        if last_result is not None:
            last_result = SecretRedactor(replacement="[redacted]").redact(last_result)
        safe_value = {"draft": safe_draft, "last_result": last_result}
        # Purge secret-bearing drafts written by older versions.  A read must
        # not merely mask legacy material while leaving it at rest.
        if safe_value != value:
            self.framework.database.set_operator_state(
                self._workspace_key(cap_id), safe_value,
            )
        return {
            "selected": cap_id,
            **safe_value,
        }

    def _safe_workspace_draft(self, cap_id: str, draft: dict,
                              specs: dict | None = None) -> dict:
        """Return the persistent workspace subset with every secret omitted."""
        if not draft:
            return {}
        config = draft.get("config") if isinstance(draft.get("config"), dict) else {}
        safe_config = {
            name: value for name, value in config.items()
            if name not in SECRET_CONFIG_FIELDS and not is_secret_key(name)
        }
        inputs = draft.get("inputs") if isinstance(draft.get("inputs"), dict) else {}
        if specs is None:
            try:
                form = self.form({"id": cap_id, "config": safe_config})
                specs = {item.get("name"): item for item in form.get("params", [])}
            except (PublicError, PublicNotFound):
                # If a provider can no longer describe its schema, fail closed:
                # an old explicitly-secret parameter may have a non-secret name.
                specs = {}
        safe_inputs = {
            name: value for name, value in inputs.items()
            if name in specs and not specs[name].get("secret") and not is_secret_key(name)
        }
        target = draft.get("target", "")
        credential = draft.get("credential", "")
        return {
            "target": target if isinstance(target, str) else "",
            "credential": credential if isinstance(credential, str) else "",
            "config": safe_config,
            "inputs": safe_inputs,
            "background": draft.get("background") if type(draft.get("background")) is bool else False,
        }

    def save_workspace(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise PublicError("request body must be a JSON object")
        cap_id = body.get("id")
        if not isinstance(cap_id, str) or cap_id not in self.broker.registry:
            raise PublicNotFound("capability_not_found")
        draft = body.get("draft") or {}
        if not isinstance(draft, dict):
            raise PublicError("draft must be an object")
        allowed = {"target", "credential", "config", "inputs", "background"}
        if set(draft) - allowed:
            raise PublicError("draft_field_unsupported")
        target = draft.get("target", "")
        credential = draft.get("credential", "")
        if not isinstance(target, str) or not isinstance(credential, str):
            raise PublicError("draft_selector_invalid")
        config = draft.get("config") or {}
        inputs = draft.get("inputs") or {}
        if not isinstance(config, dict) or not isinstance(inputs, dict):
            raise PublicError("draft_values_invalid")
        background = draft.get("background", False)
        if type(background) is not bool:
            raise PublicError("background must be a boolean")
        safe_config = {
            name: value for name, value in config.items()
            if name not in SECRET_CONFIG_FIELDS and not is_secret_key(name)
        }
        invocation = {"id": cap_id, "config": safe_config, "inputs": inputs}
        if target.strip():
            invocation["target"] = target.strip()
        if credential.strip():
            invocation["credential"] = credential.strip()
        form = self.form(invocation)
        specs = {item.get("name"): item for item in form.get("params", [])}
        unknown = set(inputs) - set(specs)
        if unknown:
            raise PublicError("unknown_parameter")
        safe_draft = self._safe_workspace_draft(cap_id, {
            "target": target.strip(), "credential": credential.strip(),
            "config": safe_config, "inputs": inputs, "background": background,
        }, specs)
        if len(json.dumps(safe_draft, separators=(",", ":"))) > 262_144:
            raise PublicError("draft_too_large")
        current = self.workspace(cap_id)
        value = {"draft": safe_draft, "last_result": current.get("last_result")}
        self.framework.database.set_operator_state(self._workspace_key(cap_id), value)
        self.framework.database.set_operator_state("registry.selected", cap_id)
        return {"selected": cap_id, **value}

    def _remember_result(self, cap_id: str, result: dict) -> None:
        # The broker deliberately returns a public capability_not_found
        # envelope for unknown IDs.  There is no valid workspace key to retain
        # for that envelope, and trying to load one would turn the coded 200
        # response into a 404 after execution had already failed closed.
        if cap_id not in self.broker.registry:
            return
        current = self.workspace(cap_id)
        self.framework.database.set_operator_state(self._workspace_key(cap_id), {
            "draft": current.get("draft") or {}, "last_result": result,
        })
        self.framework.database.set_operator_state("registry.selected", cap_id)

    def _consume_private_result(self, result) -> None:
        """Project a module execution into application views, then release it.

        Broker private products are deliberately short-lived.  The module
        adapter's normalized ``execution`` record is the only private product
        the application service can consume; executor-specific receipts and
        recovered secrets stay in their dedicated stores and are never copied
        into browser job state.
        """
        from purplesploit.services.registry_runtime import consume_registry_result

        consume_registry_result(self.broker, result, self.services)

    def form(self, body: dict) -> dict:
        """Bind context/credentials without submitting; publish ONLY broker.form."""
        from purplesploit.registry.spec import CapabilityNotFound, ProviderError
        cap_id, runtime, resolved, target = self._invocation(
            body, illustrative=True,
        )
        credential_ref = resolved.credential_ref if resolved else None
        try:
            return self.broker.form(cap_id, runtime, target, credential_ref)
        except CapabilityNotFound:
            raise PublicNotFound("capability_not_found") from None
        except ProviderError as exc:
            raise PublicError(exc.code) from None

    # -- run one capability through the broker ------------------------------
    def _invocation(self, body: dict, *, illustrative: bool = False):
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
        resolver = self.runtime_factory.credential_resolver()
        try:
            resolved = resolver.resolve(body.get("credential"))
        except CredentialResolutionError as exc:
            raise PublicError(str(exc)) from None
        target = self.runtime_factory.resolve_target(cap_id, body.get("target"))
        effective_config = self.runtime_factory.bind_validation_config(
            cap_id, config or {}, body.get("target"),
            resolved.credential_ref if resolved else None,
        )
        runtime, _ = self._runtime_for_form(cap_id, effective_config) if illustrative \
            else self._runtime_for(cap_id, effective_config)
        return cap_id, runtime, resolved, target

    def _runtime_for_form(self, cap_id: str, config: dict):
        """Build read-only illustrative bindings without weakening live runs."""
        surface = self.broker.describe(cap_id).get("surface_kind") \
            if cap_id in self.broker.registry else None
        return self.runtime_factory.build(
            cap_id, config, illustrative=True, surface_kind=surface,
        )

    def run(self, body: dict) -> dict:
        cap_id, runtime, resolved, target = self._invocation(body)
        inputs = body.get("inputs")
        engagement_id = body.get("engagement_id")
        confirm = body.get("confirm_destructive") is True
        approval_id = body.get("approval_id")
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
                with activate_credential(runtime, resolved) as credential_ref:
                    broker_result = self.broker.run(
                        cap_id, runtime, target_or_finding=target,
                        credential_ref=credential_ref, inputs=inputs,
                        engagement_id=engagement_id, confirm_destructive=approved,
                        approval_id=approval_id)
                result = present_registry_result(broker_result.to_dict())
                self._consume_private_result(broker_result)
                self._remember_result(cap_id, result)
                return result

            snapshot = self.jobs.submit(cap_id, work).snapshot()
            self._remember_result(cap_id, snapshot)
            return snapshot

        with activate_credential(runtime, resolved) as credential_ref:
            result = self.broker.run(cap_id, runtime, target_or_finding=target,
                                     credential_ref=credential_ref, inputs=inputs,
                                     engagement_id=engagement_id,
                                     confirm_destructive=confirm,
                                     approval_id=approval_id)
        public = present_registry_result(result.to_dict())
        self._consume_private_result(result)
        self._remember_result(cap_id, public)
        return public

    def _runtime_for(self, cap_id: str, config: dict):
        surface = self.broker.describe(cap_id).get("surface_kind") \
            if cap_id in self.broker.registry else None
        return self.runtime_factory.build(cap_id, config, surface_kind=surface)


class _PublicProgressRunner:
    """Coarse progress only: never publish argv, tool output, or provider text."""

    def __init__(self, inner, job):
        self.inner, self.job = inner, job
        self.default_timeout = getattr(inner, "default_timeout", None)

    def run(self, argv, **kwargs):
        self.job.add_event("step", "command started")
        result = self.inner.run(argv, **kwargs)
        self.job.add_event("step", "command finished")
        return result

    def start(self, argv, **kwargs):
        self.job.add_event("step", "command started")
        return self.inner.start(argv, **kwargs)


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

    @router.get("/api/v1/registry/context")
    @_errors
    def context():
        return surface.context()

    @router.put("/api/v1/registry/context")
    @_errors
    def context_put(body: dict = Body(...)):
        return surface.save_context(body)

    @router.get("/api/v1/registry/workspace")
    @_errors
    def workspace(id: Optional[str] = Query(default=None)):
        return surface.workspace(id)

    @router.put("/api/v1/registry/workspace")
    @_errors
    def workspace_put(body: dict = Body(...)):
        return surface.save_workspace(body)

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
        return FileResponse(static_root / "index.html", headers={"Cache-Control": "no-store"})

    @router.get("/static/{asset_path:path}", include_in_schema=False)
    def asset(asset_path: str):
        path = (static_root / asset_path).resolve()
        if not path.is_relative_to(static_root) or not path.is_file():
            raise HTTPException(404, "not_found")
        return FileResponse(path, headers={"Cache-Control": "no-store"})

    return router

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
from typing import Any, Optional

from fastapi import APIRouter, Body, HTTPException, Query

from purplesploit.registry.spec import Runtime
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.credentials import (CredentialResolver,
                                               CredentialResolutionError)
from purplesploit.services.validation_jobs import (PublicError, PublicNotFound,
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
    to the broker. Never returns anything but the broker's public envelope.
    """

    def __init__(self, broker: ExecutionBroker, framework, data_dir: str | Path):
        self.broker = broker
        self.framework = framework
        self.data_dir = Path(data_dir)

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

    # -- run one capability through the broker ------------------------------
    def run(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise PublicError("request body must be a JSON object")
        cap_id = body.get("id")
        if not isinstance(cap_id, str) or not cap_id:
            raise PublicError("id is required")
        inputs = body.get("inputs")
        if inputs is not None and not isinstance(inputs, dict):
            raise PublicError("inputs must be an object")
        engagement_id = body.get("engagement_id")
        confirm = body.get("confirm_destructive") is True
        approval_id = body.get("approval_id")
        if approval_id is not None and not isinstance(approval_id, str):
            raise PublicError("approval_id must be a string")
        target = body.get("target")

        runtime, resolver = self._runtime_for(cap_id, body.get("config") or {})
        try:
            resolved = resolver.resolve(body.get("credential"))
        except CredentialResolutionError as exc:
            raise PublicError(str(exc)) from None
        credential_ref = resolved.credential_ref if resolved else None

        result = self.broker.run(cap_id, runtime, target_or_finding=target,
                                 credential_ref=credential_ref, inputs=inputs,
                                 engagement_id=engagement_id,
                                 confirm_destructive=confirm,
                                 approval_id=approval_id)
        return result.to_dict()        # PUBLIC only, by construction

    def _runtime_for(self, cap_id: str, config: dict):
        if cap_id.startswith("module/"):
            if self.framework is None:
                raise PublicError("module_capabilities_unavailable")
            # supplied-credential resolution; store refs also work if pinned.
            resolver = CredentialResolver.from_config(self._pin_config())
            return Runtime(framework=self.framework), resolver
        if cap_id.startswith("validation/"):
            if not isinstance(config, dict):
                raise PublicError("config must be an object")
            domain, dc_ip = config.get("domain"), config.get("dc_ip")
            if not domain or not dc_ip:
                raise PublicError("validation capabilities require config.domain and config.dc_ip")
            cfg = ValidationConfig(
                domain=str(domain), dc_ip=str(dc_ip),
                output_dir=self.data_dir / "registry-runs" / _safe_label(cap_id),
                cred_store_dir=str(self.data_dir / "cred-store"))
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


def _errors(function):
    """Map allowlisted (secret-free) exceptions to their code; reduce everything
    else to a generic code with the detail going only to the private server log."""
    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (KeyError, FileNotFoundError, ValueError, TypeError) as exc:
            status = 404 if isinstance(exc, (KeyError, FileNotFoundError)) else 422
            text = public_error_text(exc)
            if text is None:
                log_private_failure(f"registry request {function.__name__}", exc)
                text = "not_found" if status == 404 else "request_invalid (details are in the server log)"
            raise HTTPException(status, text) from None
    return call


def create_registry_router(surface: RegistrySurface) -> APIRouter:
    router = APIRouter(prefix="/api/v1/registry", tags=["registry"])

    @router.get("/capabilities")
    def capabilities(surface_kind: Optional[str] = Query(default=None)):
        return surface.catalog(surface_kind)

    @router.get("/capability")
    @_errors
    def capability(id: str = Query(...)):
        return surface.describe(id)

    @router.post("/run")
    @_errors
    def run(body: dict = Body(...)):
        return surface.run(body)

    return router

"""Fail-closed production service entry point for PurpleSploit 7."""

from __future__ import annotations

import json
import os
from pathlib import Path

from purplesploit.ai import AdvisoryPolicy, provider_from_environment
from purplesploit.core.database import canonical_data_dir, canonical_database_path
from purplesploit.core.framework import Framework
from purplesploit.core.policy import PolicyEngine
from purplesploit.distributed.security import AgentMessageAuthenticator
from purplesploit.plugins.security import PluginTrustStore
from purplesploit.services.api import create_app
from purplesploit.services.application import PurpleSploitServices
from purplesploit.services.security import (
    ApplicationSecurity,
    SecurityAuditLog,
    SecurityConfig,
    TokenAuthority,
)


def _mount_web_surfaces(app, framework, services, data_dir: Path, *,
                        enforce_policy: bool = False) -> None:
    """Make this ONE app the composition root: mount the validation router and the
    registry-driven surface (broker) on it, under the SAME ``ApplicationSecurity``
    middleware ``create_app`` already installed. S2a wiring -- the web UI (S3) and
    TUI (S4) repoint onto the broker this exposes. Never imports ``api.server.app``.
    """
    from purplesploit.registry import build_full_registry
    from purplesploit.services.broker import ExecutionBroker
    from purplesploit.services.registry_api import RegistrySurface, create_registry_router
    from purplesploit.services.validation_api import ValidationService, create_validation_router

    websvc_dir = Path(data_dir) / "websvc"

    # Validation engine surface (reuses the existing router + job model).
    validation_service = ValidationService(websvc_dir, framework=framework)
    app.include_router(create_validation_router(validation_service))

    # Registry-driven surface: ONE broker over BOTH worlds. Per the owner's
    # insecure-by-default directive AND the security review, the broker's engagement
    # PolicyEngine is DISABLED by default (the broker's enforced mode is
    # fail-closed-or-off; complete per-capability destination enforcement is a future
    # hardening sprint). Enforced authorization is opt-in via ``enforce_policy``
    # (PURPLESPLOIT_ENFORCE_POLICY), and only then uses the app's PolicyEngine.
    registry = build_full_registry(framework)
    broker_policy = services.policy if enforce_policy else None
    broker = ExecutionBroker(registry, policy=broker_policy)
    surface = RegistrySurface(broker, framework, websvc_dir, services=services)
    app.include_router(create_registry_router(surface))

    app.state.registry = registry
    app.state.broker = broker
    app.state.registry_surface = surface
    app.state.validation = validation_service


def _private_json(path: str | Path) -> dict:
    path = Path(path)
    if path.stat().st_mode & 0o077:
        raise PermissionError(f"Sensitive configuration must have mode 0600: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Configuration must be a JSON object: {path}")
    return value


def _trust_store(directory: str | Path | None) -> PluginTrustStore:
    trust = PluginTrustStore()
    if directory:
        for path in sorted(Path(directory).glob("*.pem")):
            trust.add_pem(path.stem, path.read_bytes())
    return trust


def build_application(
    *,
    api_token: str | None = None,
    data_dir: str | Path | None = None,
    allowed_origins: tuple[str, ...] | None = None,
    agent_records: dict | None = None,
    bind_host: str | None = None,
    insecure: bool = False,
    enforce_policy: bool | None = None,
):
    """Build the supported service -- the ONE composition root. No listener is started.

    This is the single web app: the module-framework services API, the validation
    engine surface, and the registry-driven (broker) surface, all mounted under one
    ``ApplicationSecurity``. It never imports the legacy ``api.server.app``.

    The production entry (``purplesploit-api`` / :func:`main`) stays FAIL-CLOSED: a
    token is mandatory by default (``insecure=False``). The insecure-by-default +
    opt-in ``--secure`` behavior for lab web surfaces is preserved -- pass
    ``insecure=True`` (a caller resolves it via
    :func:`purplesploit.services.security.resolve_insecure`) to run with no token /
    no Origin/CSRF guard. ``bind_host`` (default ``PURPLESPLOIT_HOST``) is accepted
    for Origin matching, which ignores the port."""
    root = canonical_data_dir(data_dir)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)

    trust_dir = os.getenv("PURPLESPLOIT_PLUGIN_TRUST_DIR")
    framework = Framework(
        db_path=str(canonical_database_path(data_dir)),
        plugins_dir=root / "plugins",
        plugin_config_dir=root / "plugin-state",
        plugin_manager_kwargs={
            "strict_security": True,
            "trust_store": _trust_store(trust_dir),
        },
    )
    framework.discover_modules()
    if agent_records is None:
        config_path = os.getenv("PURPLESPLOIT_AGENT_CONFIG")
        agent_records = _private_json(config_path) if config_path else {}
    agent_auth = AgentMessageAuthenticator(agent_records)
    advisory_policy = AdvisoryPolicy(
        provider_consent=os.getenv("PURPLESPLOIT_AI_PROVIDER_CONSENT", "false").lower() == "true"
    )
    services = PurpleSploitServices(
        framework,
        root / "application",
        advisory_provider=provider_from_environment(),
        advisory_policy=advisory_policy,
        policy=PolicyEngine(),
        agent_authenticator=agent_auth,
    )
    if insecure:
        # Lab opt-out: no token, no Origin/CSRF guard (loudly warned by the entry).
        security = None
    else:
        api_token = api_token or os.getenv("PURPLESPLOIT_API_TOKEN")
        if not api_token:
            raise RuntimeError("PURPLESPLOIT_API_TOKEN is required")
        if len(api_token) < 16:
            raise RuntimeError("PURPLESPLOIT_API_TOKEN must contain at least 16 characters")
        origins = allowed_origins or tuple(
            item.strip()
            for item in os.getenv(
                "PURPLESPLOIT_ALLOWED_ORIGINS", "http://localhost,http://127.0.0.1"
            ).split(",")
            if item.strip()
        )
        bind_host = bind_host or os.getenv("PURPLESPLOIT_HOST") or ""
        security = ApplicationSecurity(
            SecurityConfig(allowed_origins=origins, allowed_hosts=(bind_host,) if bind_host else ()),
            TokenAuthority(api_token),
            audit=SecurityAuditLog(root / "application" / "security-audit.jsonl", services.redactor),
        )
    if enforce_policy is None:
        enforce_policy = str(os.getenv("PURPLESPLOIT_ENFORCE_POLICY", "")).strip().lower() \
            in {"1", "true", "yes", "on"}
    app = create_app(services, security)
    if insecure:
        # Insecure (lab) mode disables CORS entirely: reflect ANY Origin, allow any
        # method/header, allow credentials, and answer preflight -- so a browser on any
        # origin can drive the dashboard and API with no cross-origin blocking. (Secure
        # mode keeps the strict ApplicationSecurity Origin guard instead.)
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(
            CORSMiddleware,
            allow_origin_regex=".*",
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )
    _mount_web_surfaces(app, framework, services, root, enforce_policy=bool(enforce_policy))
    # The versioned operator inventory + unified console and the compatibility
    # aliases share one runtime, Framework, database, and services object.
    from purplesploit.services.portal_compat import mount_portal_compat
    from purplesploit.services.operator_api import mount_operator_api
    portal_runtime = mount_portal_compat(app, framework, services)
    mount_operator_api(app, framework, services, portal_runtime)
    return app


def main():
    import uvicorn

    host = os.getenv("PURPLESPLOIT_HOST", "127.0.0.1")
    port = int(os.getenv("PURPLESPLOIT_PORT", "5000"))
    uvicorn.run(build_application(), host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()

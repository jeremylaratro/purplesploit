"""Canonical operator inventory and browser-console API.

The application-services, validation, registry, and browser surfaces all mount on
one composition root. This router supplies the versioned API piece that used to be
missing: shared Framework inventory CRUD and browser-console sessions. The old
unversioned ``/api/*`` routes remain aliases for older clients only.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, Body, File, HTTPException, UploadFile

from purplesploit import __version__
from purplesploit.core.framework import Framework
from purplesploit.services.portal_compat import (
    PortalRuntime,
    _credential,
    _exploit_findings,
    _target,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _find_target(framework: Framework, selector: str) -> dict:
    row = next(
        (item for item in framework.database.get_targets()
         if selector in {item.get("identifier"), item.get("name")}),
        None,
    )
    if row is None:
        raise HTTPException(404, "target_not_found")
    return row


def _find_credential(framework: Framework, selector: str) -> dict:
    matches = [
        item for item in framework.database.get_credentials()
        if selector in {item.get("account_ref"), item.get("name"), item.get("username")}
    ]
    if not matches:
        raise HTTPException(404, "credential_not_found")
    exact = next((item for item in matches if item.get("account_ref") == selector), None)
    if exact is not None:
        return exact
    if len(matches) > 1:
        raise HTTPException(409, "credential_selector_ambiguous")
    return matches[0]


def _target_values(body: dict) -> tuple[str, str, str, dict]:
    kind = str(body.get("type") or "network").strip().lower()
    identifier = str(body.get("identifier") or body.get("ip") or body.get("url") or "").strip()
    name = str(body.get("name") or identifier).strip()
    if kind not in {"network", "web"} or not identifier or any(c in identifier for c in "\r\n\0"):
        raise HTTPException(422, "target_invalid")
    if kind == "web":
        parsed = urlparse(identifier)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise HTTPException(422, "target_invalid")
    metadata = dict(body.get("metadata") or {}) if isinstance(body.get("metadata"), dict) else {}
    if body.get("description") is not None:
        metadata["description"] = str(body["description"])
    for field in ("domain", "dc_ip"):
        if body.get(field) is not None:
            value = str(body[field]).strip()
            if any(char in value for char in "\r\n\0"):
                raise HTTPException(422, "target_invalid")
            metadata[field] = value
    if body.get("role") is not None:
        role = str(body["role"]).strip().lower()
        if role not in {"generic", "domain_controller", "member", "web"}:
            raise HTTPException(422, "target_role_invalid")
        metadata["role"] = role
    return kind, identifier, name, metadata


def _overview(framework: Framework, services, registry_surface=None) -> dict:
    targets = framework.database.get_targets()
    credentials = framework.database.get_credentials()
    detected = framework.database.get_services()
    exploits = _exploit_findings(framework)
    registry_jobs = registry_surface.jobs.list_ids() if registry_surface is not None else []
    return {
        "version": __version__,
        "status": "operational",
        "total_targets": len(targets),
        "total_credentials": len(credentials),
        "total_services": len(detected),
        "total_exploits": len(exploits),
        "total_modules": len(services.modules()),
        "total_findings": len(services.finding_list()),
        "total_jobs": len(services.job_list()) + len(registry_jobs),
        "services_by_type": dict(Counter(row.get("service") or "unknown" for row in detected)),
        "targets_with_services": len({row.get("target") for row in detected}),
    }


def create_operator_router(framework: Framework, services, runtime: PortalRuntime) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["operator console"])

    @router.get("/console")
    def console_manifest():
        return {
            "name": "PurpleSploit unified operator console",
            "version": __version__,
            "api": "/api/v1",
            "docs": "/api/docs",
            "surfaces": [
                "overview", "inventory", "capabilities", "validation", "assessments",
                "workflows", "findings", "jobs", "reports", "integrations", "plugins",
                "imports", "graph", "terminal",
            ],
            "legacy_aliases": {"prefix": "/api", "status": "deprecated"},
        }

    @router.get("/status")
    @router.get("/overview")
    def overview():
        return _overview(framework, services, runtime.registry_surface)

    @router.get("/targets")
    def targets():
        return [_target(row) for row in framework.database.get_targets()]

    @router.post("/targets", status_code=201)
    def target_add(body: dict = Body(...)):
        kind, identifier, name, metadata = _target_values(body)
        if not framework.database.add_target(kind, identifier, name, metadata):
            raise HTTPException(409, "target_exists")
        session_value = {"type": kind, "name": name}
        session_value["url" if kind == "web" else "ip"] = identifier
        framework.session.targets.add(session_value)
        return _target(_find_target(framework, identifier))

    @router.get("/targets/{selector}")
    def target_get(selector: str):
        return _target(_find_target(framework, selector))

    @router.put("/targets/{selector}")
    def target_update(selector: str, body: dict = Body(...)):
        old = _find_target(framework, selector)
        kind, identifier, name, metadata = _target_values(body)
        try:
            updated = framework.database.update_target(
                old["identifier"], target_type=kind, new_identifier=identifier,
                name=name, metadata=metadata,
            )
        except Exception as exc:
            raise HTTPException(409, "target_update_conflict") from exc
        if not updated:
            raise HTTPException(404, "target_not_found")
        framework.session.targets.remove(old.get("name") or old["identifier"])
        value = {"type": kind, "name": name}
        value["url" if kind == "web" else "ip"] = identifier
        framework.session.targets.add(value)
        return _target(_find_target(framework, identifier))

    @router.delete("/targets/{selector}")
    def target_delete(selector: str):
        row = _find_target(framework, selector)
        if not framework.database.remove_target(row["identifier"]):
            raise HTTPException(404, "target_not_found")
        framework.session.targets.remove(row.get("name") or row["identifier"])
        return {"deleted": True, "identifier": row["identifier"]}

    @router.get("/credentials")
    def credentials():
        return [_credential(row) for row in framework.database.get_credentials()]

    @router.post("/credentials", status_code=201)
    def credential_add(body: dict = Body(...)):
        username = str(body.get("username") or "").strip()
        if not username:
            raise HTTPException(422, "username_required")
        before = {row.get("account_ref") for row in framework.database.get_credentials()}
        added = framework.add_credential(
            username, password=body.get("password"), domain=body.get("domain"),
            dcip=body.get("dcip") or body.get("dc_ip"), dns=body.get("dns"),
            hash_value=body.get("hash") or body.get("nt_hash"),
            name=body.get("name") or username, scope=body.get("scope"),
            local_host=body.get("local_host"),
        )
        if not added:
            raise HTTPException(409, "credential_exists")
        rows = framework.database.get_credentials()
        row = next((item for item in rows if item.get("account_ref") not in before), None)
        if row is None:
            row = next((item for item in rows if item.get("username") == username and
                        item.get("domain") == body.get("domain")), None)
        if row is None:
            raise HTTPException(409, "credential_not_created")
        return _credential(row)

    @router.get("/credentials/{selector}")
    def credential_get(selector: str):
        return _credential(_find_credential(framework, selector))

    @router.put("/credentials/{selector}")
    def credential_update(selector: str, body: dict = Body(...)):
        row = _find_credential(framework, selector)
        values = dict(body)
        if "nt_hash" in values and "hash" not in values:
            values["hash"] = values.pop("nt_hash")
        if "dc_ip" in values and "dcip" not in values:
            values["dcip"] = values.pop("dc_ip")
        if not framework.database.update_credential_record(row["account_ref"], values):
            raise HTTPException(422, "credential_update_empty")
        updated = _find_credential(framework, row["account_ref"])
        framework.session.credentials.remove(row["account_ref"])
        framework.session.credentials.add({
            key: updated.get(key) for key in (
                "account_ref", "username", "password", "scope", "domain",
                "local_host", "dcip", "dns", "hash", "name",
            )
        })
        return _credential(updated)

    @router.delete("/credentials/{selector}")
    def credential_delete(selector: str):
        row = _find_credential(framework, selector)
        if not framework.database.remove_credential_record(
            row["username"], row.get("domain"), row.get("name"), row.get("account_ref"),
            row.get("scope"), row.get("local_host"),
        ):
            raise HTTPException(404, "credential_not_found")
        framework.session.credentials.remove(row.get("account_ref") or row.get("name"))
        return {"deleted": True, "account_ref": row.get("account_ref")}

    @router.get("/services")
    def service_list(target: str | None = None):
        return framework.database.get_services(target)

    @router.get("/exploits")
    def exploit_list(target: str | None = None):
        return _exploit_findings(framework, target)

    @router.get("/targets/{selector}/analysis")
    def target_analysis(selector: str):
        row = _find_target(framework, selector)
        detected = framework.database.get_services(row["identifier"])
        exploits = _exploit_findings(framework, row["identifier"])
        critical = {"smb", "rdp", "mssql", "ssh", "telnet", "ftp"}
        return {
            "target": _target(row), "services": detected, "exploits": exploits,
            "service_count": len(detected), "exploit_count": len(exploits),
            "critical_services": [
                f"{item.get('service')}:{item.get('port')}" for item in detected
                if str(item.get("service") or "").lower() in critical
            ],
        }

    @router.post("/imports/nmap", status_code=201)
    async def import_nmap(file: UploadFile = File(...)):
        if not (file.filename or "").lower().endswith(".xml"):
            raise HTTPException(422, "nmap_xml_required")
        maximum = 10 * 1024 * 1024
        content = await file.read(maximum + 1)
        if len(content) > maximum:
            raise HTTPException(413, "nmap_xml_too_large")
        import tempfile
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as stream:
                stream.write(content)
                tmp_path = Path(stream.name)
            from purplesploit.modules.recon.nmap import NmapModule
            module = NmapModule(framework)
            parsed = module.parse_xml_output(str(tmp_path))
            module.process_discovered_hosts(parsed)
            hosts = parsed.get("hosts") or []
            return {
                "imported": True, "filename": file.filename,
                "hosts_discovered": len(hosts),
                "total_scanned": parsed.get("total_hosts", 0),
            }
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(422, f"nmap_import_failed:{type(exc).__name__}") from exc
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    @router.post("/console/command")
    async def console_command(body: dict = Body(...)):
        command = str(body.get("command") or "").strip()
        session_id = str(body.get("session_id") or "browser")
        if not command:
            raise HTTPException(422, "command_required")
        try:
            output = await runtime.command(command, session_id)
            runtime.remember(session_id, {
                "type": "command", "command": runtime.redact_command(command),
                "output": output, "timestamp": _now(),
            })
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return {"success": True, "output": output, "timestamp": _now(), "session_id": session_id}

    @router.get("/console/sessions")
    def console_sessions():
        return {"sessions": [
            {"id": key, **value} for key, value in sorted(runtime.sessions.items())
        ]}

    @router.delete("/console/sessions/{session_id}")
    def console_session_delete(session_id: str):
        if session_id not in runtime.sessions:
            raise HTTPException(404, "session_not_found")
        runtime.sessions.pop(session_id, None)
        runtime.modules.pop(session_id, None)
        instance = runtime.frameworks.pop(session_id, None)
        if instance is not None:
            instance.cleanup()
        return {"deleted": True, "session_id": session_id}

    return router


def mount_operator_api(app, framework: Framework, services, runtime: PortalRuntime) -> None:
    app.include_router(create_operator_router(framework, services, runtime))
    app.state.operator_runtime = runtime

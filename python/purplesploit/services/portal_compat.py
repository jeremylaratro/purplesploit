"""Compatibility API used by the packaged browser dashboard.

The static portal predates the versioned ``/api/v1`` service API.  The supported
``purplesploit-web`` composition root still serves those pages, so their small
operator API must be mounted on the *same* Framework instance rather than falling
back to the old module-global ``api.server`` application and its separate data
stores.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import re
import shlex
from typing import Any

from fastapi import APIRouter, Body, HTTPException, Query, WebSocket, WebSocketDisconnect

from purplesploit import __version__
from purplesploit.core.execution import generate_account_ref
from purplesploit.core.framework import Framework
from purplesploit.ui.banner import show_banner


_SESSION_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_SECRET_OPTION = re.compile(
    r"pass|hash|token|secret|api[_-]?key|private[_-]?key|aes[_-]?key", re.I)
_MAX_HISTORY = 1000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _target(row: dict) -> dict:
    metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    identifier = row.get("identifier", "")
    return {
        "id": row.get("id"),
        "name": row.get("name") or identifier,
        "identifier": identifier,
        "ip": identifier,
        "description": metadata.get("description", ""),
        "metadata": metadata,
        "type": row.get("type", "network"),
        "status": row.get("status", "unverified"),
        "added_at": row.get("added_at"),
    }


def _credential(row: dict) -> dict:
    metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    materials = metadata.get("validation_materials")
    material_types = {
        item.get("secret_type") for item in materials or []
        if isinstance(item, dict) and item.get("secret_type") in {"aeskey", "ccache", "pfx"}
    }
    secret_types = []
    if row.get("password"):
        secret_types.append("password")
    if row.get("hash"):
        secret_types.append("nthash")
    secret_types.extend(sorted(material_types))
    return {
        "account_ref": row.get("account_ref"),
        "name": row.get("name") or row.get("username"),
        "username": row.get("username"),
        "scope": row.get("scope"),
        "domain": row.get("domain"),
        "local_host": row.get("local_host"),
        "dcip": row.get("dcip"),
        "dns": row.get("dns"),
        "has_password": bool(row.get("password")),
        "has_hash": bool(row.get("hash")),
        "secret_types": secret_types,
        "selectors": [
            {"type": kind, "value": f'{row.get("account_ref")}#{kind}'}
            for kind in secret_types
        ],
    }


def _exploit_findings(framework: Framework, target: str | None = None) -> list[dict]:
    """Adapt explicitly exploit-like findings for the legacy Exploits page."""
    rows = framework.database.get_findings(target=target)
    result = []
    for row in rows:
        evidence = row.get("evidence")
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except (TypeError, ValueError):
                evidence = {}
        evidence = evidence if isinstance(evidence, dict) else {}
        title = str(row.get("title") or "")
        path = evidence.get("exploit_path") or evidence.get("path")
        edb_id = evidence.get("edb_id")
        if not (path or edb_id or "exploit" in title.lower()):
            continue
        service = evidence.get("service") or row.get("module_name") or "unknown"
        result.append({
            "id": row.get("id"),
            "target": row.get("target"),
            "service": service,
            "port": int(evidence.get("port") or 0),
            "version": evidence.get("version"),
            "exploit_title": title,
            "exploit_path": path,
            "edb_id": str(edb_id) if edb_id is not None else None,
            "platform": evidence.get("platform"),
            "exploit_type": evidence.get("exploit_type") or row.get("severity"),
            "created_at": row.get("created_at"),
        })
    return result


class PortalRuntime:
    """Per-browser console state over one shared persistent backend."""

    def __init__(self, framework: Framework, registry_surface=None):
        self.framework = framework
        self.registry_surface = registry_surface
        self.sessions: dict[str, dict[str, Any]] = {}
        self.frameworks: dict[str, Framework] = {}
        self.modules: dict[str, Any] = {}

    def session(self, session_id: str) -> dict[str, Any]:
        if not _SESSION_ID.fullmatch(session_id):
            raise ValueError("invalid_session_id")
        return self.sessions.setdefault(session_id, {
            "history": [], "created_at": _now(), "current_module": None,
            "current_target": None, "current_credential": None,
        })

    def session_framework(self, session_id: str) -> Framework:
        self.session(session_id)
        if session_id not in self.frameworks:
            # Per-session frameworks give module-state isolation, but they MUST inherit
            # the supported app's plugin-security posture: a bare Framework() defaults to
            # strict_security=False and would auto-import unsigned local plugins into the
            # service process, bypassing the trust store the supported app enforces.
            pm = getattr(self.framework, "plugin_manager", None)
            instance = Framework(
                modules_path=self.framework.modules_path,
                db_path=self.framework.database.db_path,
                plugins_dir=getattr(pm, "plugins_dir", None),
                plugin_config_dir=getattr(pm, "config_dir", None),
                plugin_manager_kwargs={
                    "strict_security": getattr(pm, "strict_security", False),
                    "trust_store": getattr(pm, "trust_store", None),
                } if pm is not None else None,
            )
            instance.discover_modules()
            self.frameworks[session_id] = instance
        return self.frameworks[session_id]

    def remember(self, session_id: str, entry: dict) -> None:
        history = self.session(session_id)["history"]
        history.append(entry)
        if len(history) > _MAX_HISTORY:
            del history[:-_MAX_HISTORY]

    @staticmethod
    def split(command: str) -> list[str]:
        lexer = shlex.shlex(command, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        lexer.escape = ""
        return list(lexer)

    @classmethod
    def redact_command(cls, command: str) -> str:
        try:
            parts = cls.split(command)
        except ValueError:
            return "[unparseable command redacted]"
        if parts and parts[0].lower() == "cred" and len(parts) > 1:
            return "cred [redacted]"
        if len(parts) > 2 and parts[0].lower() == "set" and _SECRET_OPTION.search(parts[1]):
            return f"set {parts[1]} [redacted]"
        return command

    @staticmethod
    def safe_options(options: dict) -> dict:
        result = {}
        for key, option in options.items():
            item = dict(option)
            # Redact by option NAME (pass/hash/token/aes-key/...) OR when the option's
            # own metadata declares it secret -- so a sensitive option is masked even if
            # its name doesn't match the pattern.
            if _SECRET_OPTION.search(str(key)) or item.get("secret") or item.get("sensitive"):
                for field in ("value", "default"):
                    if item.get(field) not in (None, ""):
                        item[field] = "[redacted]"
            result[key] = item
        return result

    async def command(self, command: str, session_id: str) -> str:
        state = self.session(session_id)
        runtime = self.session_framework(session_id)
        try:
            parts = self.split(command.strip())
        except ValueError as exc:
            return f"Unable to parse command: {exc}"
        if not parts:
            return ""
        cmd, args = parts[0].lower(), parts[1:]
        loop = asyncio.get_running_loop()

        if cmd == "help":
            return ("Available Commands:\n"
                    "  search <query>       - Search for modules\n"
                    "  use <module>         - Load a module\n"
                    "  show modules         - List all modules\n"
                    "  show options         - Show module options\n"
                    "  set <opt> <val>      - Set module option\n"
                    "  run                  - Execute current module\n"
                    "  back                 - Unload current module\n"
                    "  targets              - List targets\n"
                    "  target <host|CIDR>   - Set target\n"
                    "  creds                - List credentials\n"
                    "  cred <user:pass>      - Add credential\n"
                    "  stats                - Show statistics\n"
                    "  info                 - Show framework information\n"
                    "  clear                - Clear screen")
        if cmd == "search":
            if not args:
                return "Usage: search <query>"
            found = await loop.run_in_executor(None, runtime.search_modules, " ".join(args))
            if not found:
                return f"No modules found matching '{' '.join(args)}'"
            return "Found %d module(s):\n%s" % (
                len(found), "\n".join(f"  [{m.category}] {m.path} — {m.name}" for m in found))
        if cmd == "use":
            if not args:
                return "Usage: use <module_path>"
            path = " ".join(args)
            module = await loop.run_in_executor(None, runtime.use_module, path)
            if module is None:
                return f"Module not found: {path}"
            state["current_module"] = path
            self.modules[session_id] = module
            return f"Loaded module: {module.name}\nUse 'show options' to see available options."
        if cmd == "show":
            if not args:
                return "Usage: show [modules|options|targets|creds]"
            sub = args[0].lower()
            if sub == "modules":
                modules = runtime.list_modules()
                return f"Available Modules ({len(modules)}):\n" + "\n".join(
                    f"  [{m.category}] {m.path}" for m in modules)
            if sub == "options":
                module = self.modules.get(session_id)
                if module is None:
                    return "No module loaded. Use 'use <module>' first."
                options = self.safe_options(module.show_options())
                return "Module Options:\n" + "\n".join(
                    f"  {'[*]' if item.get('required') else '   '} {key:15} "
                    f"{str(item.get('value') or ''):20} {item.get('description') or ''}"
                    for key, item in options.items())
            if sub == "targets":
                cmd = "targets"
            elif sub == "creds":
                cmd = "creds"
            else:
                return f"Unknown show command: {sub}"
        if cmd == "set":
            if len(args) < 2:
                return "Usage: set <option> <value>"
            module = self.modules.get(session_id)
            if module is None:
                return "No module loaded. Use 'use <module>' first."
            value = " ".join(args[1:])
            if not module.set_option(args[0], value):
                return f"Unknown option: {args[0]}"
            shown = "[redacted]" if _SECRET_OPTION.search(args[0]) else value
            return f"Set {args[0]} => {shown}"
        if cmd in {"run", "exploit"}:
            module = self.modules.get(session_id)
            if module is None:
                return "No module loaded. Use 'use <module>' first."
            if self.registry_surface is None:
                return "Capability broker is unavailable"
            options = module.show_options()
            inputs = {
                key: item.get("value")
                for key, item in options.items()
                if item.get("value") not in (None, "")
            }
            invocation = {
                "id": f"module/{state['current_module']}",
                "inputs": inputs,
            }
            result = await loop.run_in_executor(
                None, self.registry_surface.run, invocation,
            )
            return "Module Execution Results:\n\n" + json.dumps(result, indent=2, default=str)
        if cmd == "back":
            state["current_module"] = None
            self.modules.pop(session_id, None)
            return "Unloaded current module"
        if cmd == "target":
            if not args:
                current = runtime.session.targets.get_current()
                return (f"Current target: {current.get('name')} - "
                        f"{current.get('ip', current.get('url'))}") if current else "No target set"
            identifier = args[0]
            kind = "web" if identifier.lower().startswith(("http://", "https://")) else "network"
            added = self.framework.add_target(kind, identifier, identifier)
            target = {"type": kind, "name": identifier,
                      "url" if kind == "web" else "ip": identifier}
            runtime.session.targets.add(target)
            runtime.session.targets.set_current(identifier)
            state["current_target"] = identifier
            return f"Target {'set' if added else 'selected'}: {identifier}"
        if cmd == "targets":
            targets = self.framework.database.get_targets()
            if not targets:
                return "No targets configured"
            return "Targets:\n" + "\n".join(
                f"  • {row.get('name') or row['identifier']} - {row['identifier']}" for row in targets)
        if cmd == "cred":
            if not args or ":" not in args[0]:
                return "Usage: cred <username:password>"
            username, password = args[0].split(":", 1)
            if not username:
                return "Username cannot be empty"
            added = self.framework.add_credential(username, password=password)
            state["current_credential"] = username
            return f"{'Added' if added else 'Selected'} credential: {username} [secret stored]"
        if cmd == "cred-select":
            if not args:
                return "Usage: cred-select <credential name>"
            selector = " ".join(args)
            row = next((item for item in self.framework.database.get_credentials()
                        if selector in {item.get('account_ref'), item.get('name'), item.get('username')}), None)
            if row is None:
                return f"Credential not found: {selector}"
            runtime.session.credentials.add(dict(row))
            runtime.session.credentials.set_current(row.get("name") or row.get("username"))
            state["current_credential"] = row.get("username")
            module = self.modules.get(session_id)
            if module is not None:
                module.auto_set_from_context()
            return f"Selected credential: {row.get('username')} [secret retained server-side]"
        if cmd == "creds":
            rows = self.framework.database.get_credentials()
            if not rows:
                return "No credentials configured"
            return "Credentials:\n" + "\n".join(
                f"  • {(row.get('domain') + '/') if row.get('domain') else ''}{row['username']} "
                f"[{'password set' if row.get('password') else 'hash set' if row.get('hash') else 'no secret'}]"
                for row in rows)
        if cmd == "stats":
            stats = self.framework.get_stats()
            return ("Framework Statistics:\n\n"
                    f"  Modules:     {stats['modules']}\n"
                    f"  Categories:  {stats['categories']}\n"
                    f"  Targets:     {len(self.framework.database.get_targets())}\n"
                    f"  Credentials: {len(self.framework.database.get_credentials())}")
        if cmd == "clear":
            return "\x1b[2J\x1b[H"
        if cmd == "info":
            return ("Framework Information:\n\n"
                    f"  Version:     {__version__}\n"
                    f"  Modules:     {len(runtime.modules)}\n"
                    f"  Categories:  {len(runtime.get_categories())}\n"
                    f"  Database:    {runtime.database.db_path}")
        return f"Unknown command: {cmd}\nType 'help' for available commands."


def create_portal_router(framework: Framework, services, runtime: PortalRuntime) -> APIRouter:
    router = APIRouter(tags=["portal compatibility"])

    @router.get("/api/banner")
    def banner(variant: int | None = Query(default=None, ge=0, le=7)):
        return {"banner": show_banner(variant), "variant": variant, "version": __version__}

    @router.get("/api/targets")
    def targets():
        return [_target(row) for row in framework.database.get_targets()]

    @router.post("/api/targets", status_code=201)
    def target_add(body: dict = Body(...)):
        identifier = str(body.get("ip") or body.get("identifier") or "").strip()
        name = str(body.get("name") or identifier).strip()
        if not identifier or not framework.add_target("network", identifier, name):
            raise HTTPException(409 if identifier else 422, "target_invalid_or_exists")
        return next(_target(row) for row in framework.database.get_targets()
                    if row["identifier"] == identifier)

    @router.delete("/api/targets/{identifier}")
    def target_delete(identifier: str):
        row = next((item for item in framework.database.get_targets()
                    if identifier in {item["identifier"], item.get("name")}), None)
        if row is None or not framework.database.remove_target(row["identifier"]):
            raise HTTPException(404, "target_not_found")
        framework.session.targets.remove(row.get("name") or row["identifier"])
        return {"message": f"Target '{identifier}' deleted"}

    @router.get("/api/credentials")
    def credentials():
        return [_credential(row) for row in framework.database.get_credentials()]

    @router.post("/api/credentials", status_code=201)
    def credential_add(body: dict = Body(...)):
        username = str(body.get("username") or "").strip()
        if not username:
            raise HTTPException(422, "username_required")
        added = framework.add_credential(
            username, password=body.get("password"), domain=body.get("domain"),
            hash_value=body.get("hash"), name=body.get("name") or username,
            scope=body.get("scope"), local_host=body.get("local_host"),
        )
        if not added:
            raise HTTPException(409, "credential_exists")
        row = next(item for item in framework.database.get_credentials()
                   if item.get("username") == username and item.get("domain") == body.get("domain"))
        return _credential(row)

    @router.delete("/api/credentials/{account_ref}")
    def credential_delete(account_ref: str):
        row = next((item for item in framework.database.get_credentials()
                    if account_ref in {item.get("account_ref"), item.get("name"), item.get("username")}), None)
        if row is None or not framework.database.remove_credential_record(
            row["username"], row.get("domain"), row.get("name"), row.get("account_ref"),
            row.get("scope"), row.get("local_host"),
        ):
            raise HTTPException(404, "credential_not_found")
        framework.session.credentials.remove(row.get("account_ref") or row.get("name"))
        return {"message": f"Credential '{account_ref}' deleted"}

    @router.get("/api/services")
    def service_list():
        return framework.database.get_services()

    @router.get("/api/services/{target}")
    def target_services(target: str):
        return framework.database.get_services(target)

    @router.get("/api/exploits")
    def exploits():
        return _exploit_findings(framework)

    @router.get("/api/exploits/target/{target}")
    def target_exploits(target: str):
        return _exploit_findings(framework, target)

    @router.get("/api/analysis/{identifier}")
    def analysis(identifier: str):
        row = next((item for item in framework.database.get_targets()
                    if identifier in {item["identifier"], item.get("name")}), None)
        if row is None:
            raise HTTPException(404, "target_not_found")
        service_rows = framework.database.get_services(row["identifier"])
        exploit_rows = _exploit_findings(framework, row["identifier"])
        critical = {"smb", "rdp", "mssql", "ssh", "telnet", "ftp"}
        return {
            "target": _target(row), "services": service_rows, "exploits": exploit_rows,
            "service_count": len(service_rows), "exploit_count": len(exploit_rows),
            "critical_services": [f"{item['service']}:{item['port']}" for item in service_rows
                                  if str(item.get("service", "")).lower() in critical],
        }

    @router.get("/api/stats/overview")
    def stats():
        target_rows = framework.database.get_targets()
        credential_rows = framework.database.get_credentials()
        service_rows = framework.database.get_services()
        counts: dict[str, int] = {}
        for item in service_rows:
            key = item.get("service") or "unknown"
            counts[key] = counts.get(key, 0) + 1
        return {
            "total_targets": len(target_rows), "total_credentials": len(credential_rows),
            "total_services": len(service_rows), "total_exploits": len(_exploit_findings(framework)),
            "services_by_type": counts,
            "targets_with_services": len({item.get("target") for item in service_rows}),
        }

    @router.get("/api/c2/modules")
    def modules():
        return services.modules()

    @router.get("/api/c2/module/{module_path:path}")
    def module(module_path: str):
        metadata = framework.get_module(module_path)
        if metadata is None:
            raise HTTPException(404, "module_not_found")
        instance = metadata.instance(framework)
        return {
            "path": metadata.path, "name": metadata.name, "category": metadata.category,
            "description": metadata.description, "author": metadata.author,
            "options": runtime.safe_options(instance.show_options()),
        }

    @router.post("/api/c2/command")
    async def command(body: dict = Body(...)):
        command_text = str(body.get("command") or "").strip()
        session_id = str(body.get("session_id") or "default")
        try:
            output = await runtime.command(command_text, session_id)
            runtime.remember(session_id, {
                "type": "command", "command": runtime.redact_command(command_text),
                "output": output, "timestamp": _now(),
            })
            return {"success": True, "output": output, "error": None,
                    "timestamp": _now(), "session_id": session_id}
        except (ValueError, KeyError) as exc:
            return {"success": False, "output": "", "error": str(exc),
                    "timestamp": _now(), "session_id": session_id}

    @router.post("/api/c2/module/execute")
    async def module_execute(body: dict = Body(...)):
        session_id = str(body.get("session_id") or "default")
        if runtime.registry_surface is None:
            raise HTTPException(503, "capability_broker_unavailable")
        try:
            state = runtime.session(session_id)
            from purplesploit.services.execution_alias import (
                execution_response, module_invocation,
            )
            invocation, compatibility = module_invocation(
                runtime.registry_surface, body,
                default_target=state.get("current_target"),
                default_credential=state.get("current_credential"),
            )
            public = await asyncio.get_running_loop().run_in_executor(
                None, runtime.registry_surface.run, invocation,
            )
            result = execution_response(public, compatibility)
        except KeyError as exc:
            raise HTTPException(404, str(exc).strip("'")) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return {"success": result["success"],
                "output": json.dumps(public, indent=2, default=str),
                "error": result["error"], "timestamp": _now(),
                "session_id": session_id, "result": public}

    @router.get("/api/c2/session/{session_id}")
    def session_get(session_id: str):
        try:
            return runtime.session(session_id)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    return router


def mount_portal_compat(app, framework: Framework, services) -> PortalRuntime:
    runtime = PortalRuntime(framework, getattr(app.state, "registry_surface", None))
    app.include_router(create_portal_router(framework, services, runtime))

    @app.websocket("/ws/c2/{session_id}")
    async def websocket_c2(websocket: WebSocket, session_id: str):
        security = getattr(app.state, "security", None)
        if security is not None:
            identity = await security.authenticate_websocket(websocket, kind="operator")
            if identity is None:
                return
        try:
            runtime.session(session_id)
        except ValueError:
            await websocket.close(code=1008, reason="Invalid session ID")
            return
        await websocket.accept()
        await websocket.send_json({"type": "connected", "session_id": session_id})
        try:
            while True:
                body = await websocket.receive_json()
                command_text = str(body.get("command") or "").strip()
                if not command_text:
                    continue
                output = await runtime.command(command_text, session_id)
                runtime.remember(session_id, {
                    "type": "command", "command": runtime.redact_command(command_text),
                    "output": output, "timestamp": _now(),
                })
                await websocket.send_json({
                    "type": "output", "command": runtime.redact_command(command_text),
                    "output": output, "success": True, "timestamp": _now(),
                })
        except WebSocketDisconnect:
            pass

    app.state.portal_runtime = runtime
    return runtime

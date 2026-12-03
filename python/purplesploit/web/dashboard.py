"""
Web Dashboard
Interactive web interface for PurpleSploit
"""

import os
import secrets
from pathlib import Path
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware

from purplesploit.models.database import db_manager, Credential, Target
from purplesploit.services.security import resolve_insecure, warn_insecure

# Get template directory
TEMPLATE_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

# Create FastAPI app
app = FastAPI(title="PurpleSploit Dashboard")

# Mount static files
STATIC_DIR.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Setup templates
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================================
# Authentication -- INSECURE by default (owner directive, 02DEC2026)
# ============================================================================
# The dashboard serves with NO authentication by default (lab use; loud stderr warning
# from main()). ``--secure`` / PURPLESPLOIT_SECURE=1 / a configured PURPLESPLOIT_API_TOKEN
# requires that token on every request, supplied ONLY in a header a browser never attaches
# on its own: ``Authorization: Bearer <token>`` or ``X-API-Key: <token>``.
#
# HTTP Basic is deliberately NOT accepted. After a browser Basic prompt the credential is
# cached and re-sent automatically to this origin, so a foreign page could drive the
# state-changing POST routes below (cross-site request forgery) with the operator's
# ambient credential. A custom header cannot be set by a cross-site form or simple
# request, and a preflighted request is refused by the CORS policy above, so there is
# no ambient-credential path. Browser access in secure mode therefore needs a client that
# injects the header (curl, a script, or a reverse proxy / extension).
SECURE = not resolve_insecure()


def _supplied_token(request: Request):
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    value = value.strip()
    if scheme.lower() == "bearer" and value:
        return value
    return request.headers.get("x-api-key") or None


@app.middleware("http")
async def require_token_when_secure(request: Request, call_next):
    if not SECURE:
        return await call_next(request)
    expected = os.getenv("PURPLESPLOIT_API_TOKEN", "")
    if len(expected) < 16:                      # fail closed: secure mode needs a real token
        return Response("secure mode requires PURPLESPLOIT_API_TOKEN (>=16 chars)",
                        status_code=503, media_type="text/plain")
    supplied = _supplied_token(request)
    if supplied and secrets.compare_digest(supplied.encode(), expected.encode()):
        return await call_next(request)
    # `Bearer`, never `Basic`: a Basic challenge would make the browser prompt for, and
    # then ambiently re-send, a credential (see the note above).
    return Response("Authentication required", status_code=401, media_type="text/plain",
                    headers={"WWW-Authenticate": 'Bearer realm="PurpleSploit"'})


# ============================================================================
# Routes
# ============================================================================

@app.get("/", response_class=HTMLResponse)
async def dashboard_home(request: Request):
    """Main dashboard page"""
    # Get statistics from models database
    raw_targets = db_manager.get_all_targets()
    raw_credentials = db_manager.get_all_credentials()
    raw_services = db_manager.get_all_services()

    # Transform targets to match template expectations
    targets = []
    for t in raw_targets:
        target_dict = t.to_dict()
        target_data = {
            'name': target_dict.get('name', ''),
            'ip': target_dict.get('ip', ''),
            'description': target_dict.get('description', '')
        }
        targets.append(type('obj', (object,), target_data))

    # Transform services to match template expectations
    services = []
    for s in raw_services:
        service_dict = s.to_dict()
        service_data = {
            'target': service_dict.get('target', ''),
            'service': service_dict.get('service', ''),
            'port': service_dict.get('port', 0),
            'version': service_dict.get('version', '')
        }
        services.append(type('obj', (object,), service_data))

    # Group services by type
    service_counts = {}
    for s in raw_services:
        service_dict = s.to_dict()
        service_type = service_dict.get('service', 'unknown')
        service_counts[service_type] = service_counts.get(service_type, 0) + 1

    return templates.TemplateResponse(request=request, name="dashboard.html", context={
        "total_targets": len(targets),
        "total_credentials": len(raw_credentials),
        "total_services": len(services),
        "service_counts": service_counts,
        "targets": targets[:10],  # Show top 10
        "services": services[:20],  # Show top 20
    })


@app.get("/targets", response_class=HTMLResponse)
async def targets_page(request: Request):
    """Targets management page"""
    raw_targets = db_manager.get_all_targets()

    # Transform targets to match template expectations
    targets = []
    for i, t in enumerate(raw_targets):
        target_dict = t.to_dict()
        target_data = {
            'index': i,
            'name': target_dict.get('name', ''),
            'ip': target_dict.get('ip', ''),
            'description': target_dict.get('description', '')
        }
        targets.append(type('obj', (object,), target_data))

    # Get services for each target
    target_services = {}
    for i, target in enumerate(raw_targets):
        target_dict = target.to_dict()
        target_ip = target_dict.get('ip', '')
        target_name = target_dict.get('name', target_ip)
        raw_services = db_manager.get_services_for_target(target_ip)
        # Transform services
        services = []
        for s in raw_services:
            service_dict = s.to_dict()
            service_data = {
                'target': service_dict.get('target', ''),
                'service': service_dict.get('service', ''),
                'port': service_dict.get('port', 0),
                'version': service_dict.get('version', '')
            }
            services.append(type('obj', (object,), service_data))
        target_services[target_name] = services

    return templates.TemplateResponse(request=request, name="targets.html", context={
        "targets": targets,
        "target_services": target_services,
    })


@app.post("/targets/delete/{identifier}")
async def delete_target_web(identifier: str):
    """Delete a target via web interface"""
    session = db_manager.get_targets_session()
    try:
        target = session.query(Target).filter(
            (Target.ip == identifier) | (Target.name == identifier)
        ).first()
        if target:
            session.delete(target)
            session.commit()
    finally:
        session.close()
    return RedirectResponse(url="/targets", status_code=303)


@app.get("/credentials", response_class=HTMLResponse)
async def credentials_page(request: Request):
    """Credentials management page"""
    raw_credentials = db_manager.get_all_credentials()

    # Add index to credentials
    credentials = []
    for i, c in enumerate(raw_credentials):
        cred_dict = c.to_dict()
        cred_dict['index'] = i
        cred_dict['has_password'] = bool(cred_dict.pop('password', None))
        cred_dict['has_hash'] = bool(cred_dict.pop('hash', None))
        credentials.append(cred_dict)

    return templates.TemplateResponse(request=request, name="credentials.html", context={
        "credentials": credentials,
    })


@app.post("/credentials/delete/{identifier}")
async def delete_credential_web(identifier: str):
    """Delete a credential via web interface"""
    session = db_manager.get_credentials_session()
    try:
        credential = session.query(Credential).filter(Credential.name == identifier).first()
        if credential is None and identifier.isdigit():
            credentials = session.query(Credential).all()
            index = int(identifier)
            credential = credentials[index] if 0 <= index < len(credentials) else None
        if credential:
            session.delete(credential)
            session.commit()
    finally:
        session.close()
    return RedirectResponse(url="/credentials", status_code=303)


@app.get("/services", response_class=HTMLResponse)
async def services_page(request: Request):
    """Services overview page"""
    raw_services = db_manager.get_all_services()

    # Transform services and group by target
    services_by_target = {}
    for s in raw_services:
        service_dict = s.to_dict()
        target = service_dict.get('target', 'unknown')
        service_data = {
            'target': service_dict.get('target', ''),
            'service': service_dict.get('service', ''),
            'port': service_dict.get('port', 0),
            'version': service_dict.get('version', '')
        }
        service_obj = type('obj', (object,), service_data)

        if target not in services_by_target:
            services_by_target[target] = []
        services_by_target[target].append(service_obj)

    return templates.TemplateResponse(request=request, name="services.html", context={
        "services_by_target": services_by_target,
        "total_services": len(raw_services),
    })


@app.get("/workspaces", response_class=HTMLResponse)
async def workspaces_page(request: Request):
    """Workspaces management page"""
    workspaces_dir = Path.home() / ".purplesploit" / "workspaces"
    workspaces = []

    if workspaces_dir.exists():
        for workspace_path in workspaces_dir.iterdir():
            if workspace_path.is_dir():
                variables_file = workspace_path / "variables.env"
                var_count = 0
                if variables_file.exists():
                    var_count = len([l for l in variables_file.read_text().splitlines() if "=" in l])

                workspaces.append({
                    "name": workspace_path.name,
                    "path": str(workspace_path),
                    "variable_count": var_count,
                })

    return templates.TemplateResponse(request=request, name="workspaces.html", context={
        "workspaces": workspaces,
    })


@app.get("/reports", response_class=HTMLResponse)
async def reports_page(request: Request):
    """Reports page"""
    return templates.TemplateResponse(request=request, name="reports.html", context={})


# ============================================================================
# Main Entry Point
# ============================================================================

def main():
    """Run the web dashboard (purplesploit-web) with the process command line."""
    run(None)


def run(argv=None):
    """Parse ``argv`` (default ``sys.argv[1:]``) and serve the dashboard.

    INSECURE by default (no token; loud stderr warning). ``--secure`` requires
    PURPLESPLOIT_API_TOKEN (>=16 chars) on every request."""
    import argparse
    import uvicorn

    global SECURE
    parser = argparse.ArgumentParser(prog="purplesploit-web",
                                     description="PurpleSploit web dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="bind port (default 8000)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--secure", action="store_true",
                      help="require PURPLESPLOIT_API_TOKEN on every request, sent as "
                           "'Authorization: Bearer' or 'X-API-Key' (no Basic auth) "
                           "(default is INSECURE: no token, lab use only)")
    mode.add_argument("--insecure", action="store_true",
                      help="no token (already the default; overrides a token in the environment)")
    args = parser.parse_args(argv)

    SECURE = not resolve_insecure(secure=args.secure, insecure=args.insecure)
    if SECURE and len(os.getenv("PURPLESPLOIT_API_TOKEN", "")) < 16:
        parser.exit(2, "error: --secure requires PURPLESPLOIT_API_TOKEN (>=16 chars)\n")
    if not SECURE:
        warn_insecure(args.host, args.port, "web dashboard")
    # Pass the app object (not an import string) so this process's SECURE setting is
    # the one the middleware reads, even under `python -m purplesploit.web.dashboard`.
    uvicorn.run(app, host=args.host, port=args.port, reload=False, log_level="info")


if __name__ == "__main__":
    main()

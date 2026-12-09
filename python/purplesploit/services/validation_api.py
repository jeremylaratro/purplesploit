"""Validation web service — HTTP surface over the purplesploit VALIDATION engine.

Sprint 1 (S1) of the validation web service (PLAN-WEBSVC, 01DEC2026). This is a
SEPARATE app from the module-framework services API (`services/api.py`): it drives
`purplesploit.validation` (discover / run a technique / IOC readiness / credential
store), not `core.framework`. It reuses the services security layer (token auth,
localhost CORS, audit log) so a new backbone was not reinvented.

S1 scope: the registry, IOC readiness, read-only discover, a synchronous technique
run, and a masked credential-store listing. Long-running async jobs, the destructive
authorization-gate approval flow, and the authenticated secret-reveal endpoint are S2.

Security model: the proof.v1 receipt returned by a technique run is secret-free by
design (recovered secrets travel a separate reveal channel, never the receipt), and
`CredentialStore.list()` is masked. No secret value is ever placed in a response body
in S1.
"""
from __future__ import annotations

import os
import re
import threading
from functools import wraps
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, Response, StreamingResponse

from purplesploit.services.validation_jobs import (
    PublicError, PublicNotFound, log_private_failure, public_error_text)
from purplesploit.services.validation_ui import DASHBOARD_HTML
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore, FrameworkCredentialStore
from purplesploit.validation.executors import is_implemented, get_executor, IMPLEMENTED
from purplesploit.validation.identity import CredentialScopeError, credential_scope
from purplesploit.validation.inputs import finding_from_inputs, TARGET_PARAM
from purplesploit.validation.orchestrator import (ValidationOrchestrator, AutoConfirm,
                                                  ValidationOutcome)

# Request-body keys an operator may set on a ValidationConfig over HTTP. output_dir is
# NOT here: the server assigns it under its data dir (no operator-controlled paths).
_CONFIG_FIELDS = frozenset({
    "domain", "dc_ip", "netbios_domain", "kdc_host", "dns_server",
    "username", "password", "nt_hash", "aes_key",
    "local_auth_host", "local_auth_realm", "service_auth_host", "service_auth_class",
    "use_kerberos_cache", "extra_targets", "authorized", "allow_destructive",
    "retain_access", "tool_timeout_s", "share_access_mode", "share_protocol",
    "collect_creds",
    "share_max_shares", "share_max_depth", "share_max_entries", "share_max_files",
})
# cred_store_dir / cred_store_file / loot_store_dir are DELIBERATELY NOT operator-
# settable over HTTP: a caller path could escape the data dir (absolute / ..). The
# credential store is pinned to <data_dir>/cred-store for every run, list, and reveal.


def _public_receipt(receipt: dict) -> dict:
    """Defensive: the proof.v1 receipt is already secret-free, but never serialize a
    private/underscore-prefixed key (e.g. a stray `_reveal`) over HTTP."""
    if not isinstance(receipt, dict):
        return receipt
    return {k: v for k, v in receipt.items() if not str(k).startswith("_")}


# A credential selector (the --as-cred grammar): a principal, principal@domain, or a
# zero-based credential-store index. A blank principal ("@corp.local") is NOT valid. This
# is only the SYNTAX gate; the selector is then RESOLVED against the pinned store
# (identity.credential_scope) before anything runs.
_SELECTOR_RE = re.compile(r"(?:\d+|[^@\s\\/]+(?:@[A-Za-z0-9][A-Za-z0-9._-]*)?)")
_SECRET_FIELDS = ("password", "nt_hash", "aes_key")
_SECRET_KEY_RE = re.compile(r"pass|pwd|secret|hash|key|token|cred", re.I)

# Process-wide: identity.credential_scope() swaps KRB5CCNAME in os.environ for the duration
# of one scoped command, so two concurrent scoped discovers must not interleave.
_SCOPE_LOCK = threading.Lock()

# ---- typed request fields: a wrong-typed value is REJECTED, never coerced -----------------
# (``password: {"x": 1}`` or ``use_kerberos_cache: "false"`` would otherwise be truthy and
# silently change what the run does / suppress the no-secret warning.)
_STR_FIELDS = frozenset({
    "domain", "dc_ip", "netbios_domain", "kdc_host", "dns_server", "username", "password",
    "nt_hash", "aes_key", "local_auth_host", "local_auth_realm", "service_auth_host",
    "service_auth_class", "share_access_mode", "share_protocol"})
_BOOL_FIELDS = frozenset({"use_kerberos_cache", "authorized", "allow_destructive",
                          "retain_access", "collect_creds"})
_INT_FIELDS = frozenset({"tool_timeout_s", "share_max_shares", "share_max_depth",
                         "share_max_entries", "share_max_files"})
_STRLIST_FIELDS = frozenset({"extra_targets"})
_ENUMS = {"share_protocol": ("smb", "nfs"), "share_access_mode": ("crawl", "mount")}


def _check_types(body: dict, *, str_=(), bool_=(), int_=(), strlist=(), obj=()) -> None:
    """Reject wrong-typed request fields with a fixed code that names the FIELD only
    (never the value). ``null`` is treated as 'not supplied'."""
    def bad(name: str, want: str):
        raise PublicError(f"field_type_invalid: {name} must be {want}")

    for name in str_:
        v = body.get(name)
        if v is not None and not isinstance(v, str):
            bad(name, "a string")
    for name in bool_:
        v = body.get(name)
        if v is not None and not isinstance(v, bool):
            bad(name, "a JSON boolean (true/false)")
    for name in int_:
        v = body.get(name)
        if v is not None and (not isinstance(v, int) or isinstance(v, bool)):
            bad(name, "an integer")
    for name in strlist:
        v = body.get(name)
        if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
            bad(name, "a list of strings")
    for name in obj:
        v = body.get(name)
        if v is not None and not isinstance(v, dict):
            bad(name, "an object")
    for name, allowed in _ENUMS.items():
        if body.get(name) is not None and body[name] not in allowed:
            raise PublicError(f"field_value_invalid: {name} must be one of {', '.join(allowed)}")


def _secret_literals(value: Any, _key: str = "") -> list[str]:
    """Every string/number the request submitted under a secret-looking key, at any depth
    (nested ``params`` included). Used ONLY to best-effort scrub the private server log;
    nothing public depends on it."""
    out: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out.extend(_secret_literals(v, str(k)))
    elif isinstance(value, (list, tuple)):
        for v in value:
            out.extend(_secret_literals(v, _key))
    elif _key and _SECRET_KEY_RE.search(_key) and value not in (None, "", True, False):
        out.append(str(value))
    return out


def _errors(function):
    """HTTP mapping for the validation routes. Only an ALLOWLISTED exception type (see
    ``validation_jobs.public_error_text``) has its message echoed to the client; any
    other ValueError/TypeError/KeyError becomes a fixed generic detail and its full text
    goes to the private server log, so engine/library error text can never leak."""
    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (KeyError, FileNotFoundError, ValueError, TypeError) as exc:
            status = 404 if isinstance(exc, (KeyError, FileNotFoundError)) else 422
            text = public_error_text(exc)
            if text is None:
                log_private_failure(f"validation request {function.__name__}", exc,
                                    _secret_literals(kwargs.get("body")))
                text = "not_found" if status == 404 else "request_invalid (details are in the server log)"
            raise HTTPException(status, text) from None
    return call


def _as_cred_selector(body: dict) -> str:
    """Validate the proposal credential selector SYNTAX before any scan runs or proposal
    is written. Raises PublicError (-> HTTP 422) for a missing / malformed selector, e.g.
    a blank username turned into the literal ``@corp.local``. Resolution against the
    credential store happens next, in :meth:`ValidationService.discover`."""
    selector = body.get("as_cred")
    if not isinstance(selector, str) or not selector.strip():
        raise PublicError("as_cred_required: proposals need a credential selector "
                          "(user, user@domain, or a credential-store index)")
    selector = selector.strip()
    if not _SELECTOR_RE.fullmatch(selector):
        raise PublicError(f"as_cred_unresolved: {selector!r} is not a valid credential selector "
                          "(is the username blank?); use user, user@domain, or a store index")
    return selector


def _auth_warnings(cfg: ValidationConfig) -> list[str]:
    """Non-fatal operator warnings about the identity the run will actually use. Works on
    the TYPE-VALIDATED config, so a wrong-typed field cannot mask the empty secret."""
    username = (cfg.username or "").strip()
    if username and not cfg.has_credentials():
        return [f"username {username!r} was given with an empty secret: the run is "
                "UNAUTHENTICATED (results differ from an authenticated run)"]
    return []


class ValidationService:
    """Programmatic facade over the validation engine for the HTTP layer."""

    def __init__(self, data_dir: str | Path, framework=None):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.framework = framework
        from purplesploit.services.validation_jobs import ValidationJobs
        self.jobs = ValidationJobs()

    def _bind_store(self, cfg: ValidationConfig) -> ValidationConfig:
        database = getattr(self.framework, "database", None)
        if database is not None:
            cfg._credential_store = FrameworkCredentialStore(database)
        return cfg

    def _credential_config(self, domain="placeholder.local", dc_ip="0.0.0.0"):
        return self._bind_store(ValidationConfig(
            domain=domain, dc_ip=dc_ip,
            output_dir=self.data_dir / "runs" / "creds",
            cred_store_dir=str(self.data_dir / "cred-store"),
        ))

    # ---- config ---------------------------------------------------------------
    def _config(self, body: dict, subdir: str) -> ValidationConfig:
        if not isinstance(body, dict):
            raise PublicError("request body must be a JSON object")
        _check_types(body, str_=_STR_FIELDS, bool_=_BOOL_FIELDS, int_=_INT_FIELDS,
                     strlist=_STRLIST_FIELDS)
        domain, dc_ip = body.get("domain"), body.get("dc_ip")
        if not domain or not dc_ip:
            raise PublicError("domain and dc_ip are required")
        # null == "not supplied"; every present value has just been type-validated.
        kwargs: dict[str, Any] = {k: body[k] for k in _CONFIG_FIELDS
                                  if body.get(k) is not None}
        kwargs["domain"], kwargs["dc_ip"] = domain, dc_ip
        kwargs["output_dir"] = self.data_dir / "runs" / subdir
        # One SHARED credential store for the whole dashboard, so creds recovered by any
        # run show up in the credential view / reveal (per-run stores would scatter them).
        kwargs.setdefault("cred_store_dir", str(self.data_dir / "cred-store"))
        return self._bind_store(ValidationConfig(**kwargs))

    # ---- read-only ------------------------------------------------------------
    def techniques(self) -> dict:
        items = [{"technique": t, "implemented": True,
                  "target_param": TARGET_PARAM.get(t)} for t in sorted(IMPLEMENTED)]
        return {"techniques": items, "count": len(items)}

    def ioc(self) -> dict:
        from purplesploit.capabilities.ioc import ioc25_status
        return ioc25_status()

    def creds_list(self, body: dict) -> dict:
        # Only the store location matters here; domain/dc_ip are not required.
        _check_types(body, str_=("domain", "dc_ip"))
        cfg = self._credential_config(
            body.get("domain") or "placeholder.local",
            body.get("dc_ip") or "0.0.0.0",
        )
        store = CredentialStore.from_config(cfg)
        return {"credentials": store.list()}        # masked (values not returned)

    # ---- discover (read-only) -------------------------------------------------
    def discover(self, body: dict) -> dict:
        cfg = self._config(body, subdir="discover")        # also type-checks the config fields
        _check_types(body, str_=("as_cred", "scope_domain", "bloodhound_zip"),
                     bool_=("proposals", "bloodhound_rescan"), strlist=("targets",))
        targets = body.get("targets") or []
        selector = _as_cred_selector(body) if body.get("proposals") else None

        def scan(active_cfg: ValidationConfig) -> dict:
            orch = ValidationOrchestrator(active_cfg, confirmer=AutoConfirm())
            return orch.discover(
                targets,
                exploit=False,                      # S1: discovery is strictly read-only
                allow_destructive=False,
                proposal_selector=selector,
                scope_domain=body.get("scope_domain"),
                bloodhound_source=body.get("bloodhound_zip"),
                bloodhound_rescan=bool(body.get("bloodhound_rescan")))

        warnings: list[str] = []
        acting_as = None
        if selector is None:
            report = scan(cfg)
            warnings = _auth_warnings(cfg)
        else:
            # Resolve the selector against the PINNED credential store BEFORE scanning and
            # run the whole scan under the resolved identity (as `--as-cred` does on the
            # CLI). An unresolvable / ambiguous selector is a 422 and nothing runs or is
            # written. The request's own username/password are NOT what authenticates.
            try:
                with _SCOPE_LOCK, credential_scope(cfg, selector) as (active, credential):
                    acting_as = f"{active.username}@{active.domain}"
                    form_user = (cfg.username or "").strip()
                    if form_user and form_user.casefold() not in (
                            active.username.casefold(), acting_as.casefold()):
                        warnings.append(
                            f"username {form_user!r} in the form was ignored: the scan "
                            f"ran as the stored credential {acting_as!r} selected by as_cred")
                    report = scan(active)
            except CredentialScopeError as exc:
                raise PublicError(
                    f"{exc}: as_cred must name a credential already in the credential "
                    "store (add it on the Credentials tab, or use a store index)") from None
        report = _public_receipt(report)
        if isinstance(report, dict):
            if acting_as:
                report["acting_as"] = acting_as
            if warnings:
                report["warnings"] = warnings
        return report

    # ---- run one technique (sync in S1; streamed via a job in S2) --------------
    def run_technique(self, technique: str, body: dict, job=None) -> dict:
        technique = (technique or "").upper()
        if not is_implemented(technique):
            raise PublicNotFound(f"unknown or unimplemented technique: {technique}")
        cfg = self._config(body, subdir=f"run-{technique.lower()}")
        orch = ValidationOrchestrator(cfg, confirmer=AutoConfirm())
        if cfg.collect_creds:
            store = CredentialStore.from_config(cfg)

            def collect(capabilities):
                try:
                    store.upsert(capabilities)
                except Exception as exc:            # store errors stay private
                    orch.context._private_errors.append(str(exc))
            orch.context.on_capabilities = collect
        if job is not None:
            # Stream one event per subprocess invocation, and pause mutating ops at
            # the destructive gate until the operator approves/denies in the browser.
            from purplesploit.services.validation_jobs import ValidationJobs
            orch.context.runner = ValidationJobs.progress_runner(orch.context.runner, job)
            orch.context.destructive_confirmer = ValidationJobs.web_confirmer(job)
        edge = get_executor(technique)
        _check_types(body, str_=("target",), obj=("params",))
        params = body.get("params") or {}
        target = body.get("target")
        finding = finding_from_inputs(orch.context, edge, target, params)
        receipt = edge.run(orch.context, finding, params)
        from purplesploit.validation import proof
        try:
            path = proof.write_receipt(
                receipt, cfg.output_dir / "receipts" / (edge.technique + ".json"))
            score = orch.score([ValidationOutcome(edge.technique, finding.finding_id,
                                                  path, receipt)])
        except OSError:
            score = {}
        return {"technique": edge.technique,
                "receipt": _public_receipt(receipt),
                "score": score,
                "complete": bool(receipt.get("complete"))}

    # ---- async job: run a technique in the background (S2) ---------------------
    def submit_run(self, technique: str, body: dict):
        technique = (technique or "").upper()
        if not is_implemented(technique):      # validate up front -> 404, not a failed job
            raise PublicNotFound(f"unknown or unimplemented technique: {technique}")
        # A malformed / wrong-typed body is a synchronous 422, not a 202 + failed job.
        self._config(body, subdir=f"run-{technique.lower()}")
        _check_types(body, str_=("target",), obj=("params",))
        # Secret values this request carries (at any depth) are best-effort scrubbed from
        # the PRIVATE failure log; the public job error never depends on that (see
        # validation_jobs: it is allowlist-gated, not scrubbed).
        redact = _secret_literals(body)
        return self.jobs.submit(technique, lambda job: self.run_technique(technique, body, job=job),
                                redact=redact)

    # ---- authenticated secret reveal (D3) -------------------------------------
    def reveal_credential(self, body: dict) -> dict:
        """Return ONE recovered secret value. Reachable only on the authenticated,
        localhost-bound server via this explicit per-item action (decision D3)."""
        _check_types(body, str_=("domain", "dc_ip"))
        cfg = self._credential_config(
            body.get("domain") or "placeholder.local",
            body.get("dc_ip") or "0.0.0.0",
        )
        store = CredentialStore.from_config(cfg)
        entries = store.load()                 # UNMASKED (values present)
        idx = body.get("index")
        # bool is an int subclass -> reject true/false so they can't index 0/1.
        if not isinstance(idx, int) or isinstance(idx, bool) or not (0 <= idx < len(entries)):
            raise PublicError("credential_index_invalid")
        entry = entries[idx]
        return {"index": idx, "principal": entry.get("principal"),
                "domain": entry.get("domain"), "secret_type": entry.get("secret_type"),
                "value": entry.get("value"), "revealed": True}

    # ---- autopwn: safe dry-run attack-path planner ----------------------------
    def autopwn_plan(self, body: dict) -> dict:
        from purplesploit.validation import states
        from purplesploit.validation.autopwn import plan
        cfg = self._config(body, subdir="autopwn")
        _check_types(body, str_=("goal",), int_=("max_hops", "max_time"),
                     strlist=("scope_enumerate",))
        scope_enum = body.get("scope_enumerate") or [cfg.domain]
        report = plan(cfg, scope_enumerate=tuple(scope_enum),
                      goal=body.get("goal") or states.S_DA,
                      max_hops=body.get("max_hops") or 1000,
                      max_time=body.get("max_time") or 300)
        return _public_receipt(report)

    # ---- ADCS read-only inventory ---------------------------------------------
    def _adcs_ctx(self, cfg):
        from purplesploit.validation.executors.base import (
            ExecutorContext, SubprocessRunner, AuthorizedLabProvider)
        return ExecutorContext(cfg, SubprocessRunner(default_timeout=cfg.tool_timeout_s),
                               AuthorizedLabProvider(cfg.authorized), cfg.output_dir)

    def adcs_inventory(self, body: dict) -> dict:
        from purplesploit.validation.adcs_inventory import run_inventory
        cfg = self._config(body, subdir="adcs-inventory")
        _check_types(body, bool_=("vulnerable_only",))
        return _public_receipt(run_inventory(self._adcs_ctx(cfg),
                                             vulnerable_only=bool(body.get("vulnerable_only"))))

    def adcs_ca_info(self, body: dict) -> dict:
        from purplesploit.validation.adcs_ca_info import run_ca_info
        cfg = self._config(body, subdir="adcs-ca-info")
        return _public_receipt(run_ca_info(self._adcs_ctx(cfg)))

    # ---- credential add (authenticated localhost; secret in the POST body) -----
    def creds_add(self, body: dict) -> dict:
        import re
        from purplesploit.validation.executors.base import Credential, CAP_PASSWORD, CAP_NT_HASH
        from purplesploit.validation import states
        _check_types(body, str_=("user", "username", "domain", "secret", "type", "dc_ip"))
        principal = (body.get("user") or body.get("username") or "").strip()
        domain = (body.get("domain") or "").strip().lower()
        secret = body.get("secret")
        stype = body.get("type") or "password"
        if not principal or not domain or any(x in principal for x in "\\/@"):
            raise PublicError("credential_identity_invalid")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", domain):
            raise PublicError("credential_domain_invalid")
        if not secret or (stype == "nthash" and not re.fullmatch(
                r"(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}", secret)):
            raise PublicError("credential_value_invalid")
        cfg = self._credential_config(domain, body.get("dc_ip") or "0.0.0.0")
        CredentialStore.from_config(cfg).upsert([Credential(
            state=states.S0_USER_CREDS,
            channel=CAP_PASSWORD if stype == "password" else CAP_NT_HASH,
            value=secret, principal=principal, domain=domain,
            is_machine=principal.endswith("$"), secret_type=stype, source_technique="OPERATOR")])
        return {"added": True, "principal": principal, "domain": domain, "secret_type": stype}

    # ---- jobs list ------------------------------------------------------------
    def list_jobs(self) -> dict:
        out = []
        for jid in self.jobs.list_ids():
            job = self.jobs.get(jid)
            if job is None:
                continue
            s = job.snapshot()
            out.append({"id": s["id"], "technique": s["technique"], "status": s["status"],
                        "created_at": s["created_at"], "error": s["error"]})
        out.sort(key=lambda j: j["created_at"], reverse=True)
        return {"jobs": out}


def create_validation_router(service: ValidationService) -> APIRouter:
    router = APIRouter(prefix="/api/v1/validation", tags=["validation"])

    @router.get("/techniques")
    def techniques():
        return service.techniques()

    @router.get("/ioc")
    def ioc():
        return service.ioc()

    @router.post("/creds/list")
    @_errors
    def creds_list(body: dict = Body(default={})):
        return service.creds_list(body)

    @router.post("/discover")
    @_errors
    def discover(body: dict = Body(...)):
        return service.discover(body)

    @router.post("/run/{technique}")
    @_errors
    def run(technique: str, body: dict = Body(default={})):
        return service.run_technique(technique, body)

    # -- async jobs (S2) --------------------------------------------------------
    @router.post("/jobs/run/{technique}", status_code=202)
    @_errors
    def jobs_run(technique: str, body: dict = Body(default={})):
        job = service.submit_run(technique, body)
        return job.snapshot()

    @router.get("/jobs/{job_id}")
    def job_get(job_id: str):
        job = service.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "no such job")
        return job.snapshot()

    @router.get("/jobs/{job_id}/stream")
    def job_stream(job_id: str):
        import json as _json
        import time as _time
        from purplesploit.services.validation_jobs import TERMINAL
        job = service.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "no such job")

        def gen():
            last = 0
            deadline = _time.time() + 3600          # safety cap on a held connection
            while True:
                for ev in job.events_after(last):
                    last = ev["revision"]
                    yield f"id: {ev['revision']}\nevent: {ev['kind']}\ndata: {_json.dumps(ev)}\n\n"
                if job.status in TERMINAL or _time.time() > deadline:
                    yield f"event: end\ndata: {_json.dumps({'status': job.status})}\n\n"
                    return
                _time.sleep(0.4)
        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store"})

    @router.post("/jobs/{job_id}/approve")
    @_errors
    def job_approve(job_id: str, body: dict = Body(default={})):
        job = service.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "no such job")
        approve = body.get("approve") is True          # ONLY a JSON boolean true approves
        ok = job.decide_gate(approve)
        if not ok:
            raise HTTPException(409, "job is not awaiting approval")
        return {"ok": True, "approved": approve}

    @router.post("/jobs/{job_id}/cancel")
    def job_cancel(job_id: str):
        job = service.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "no such job")
        job.cancel()
        return {"ok": True}

    # -- authenticated secret reveal (D3) ---------------------------------------
    @router.post("/creds/reveal")
    @_errors
    def creds_reveal(body: dict = Body(...)):
        return service.reveal_credential(body)

    @router.post("/creds/add", status_code=201)
    @_errors
    def creds_add(body: dict = Body(...)):
        return service.creds_add(body)

    # -- autopwn (safe dry-run planner) + ADCS inventory ------------------------
    @router.post("/autopwn")
    @_errors
    def autopwn(body: dict = Body(...)):
        return service.autopwn_plan(body)

    @router.post("/adcs/inventory")
    @_errors
    def adcs_inventory(body: dict = Body(...)):
        return service.adcs_inventory(body)

    @router.post("/adcs/ca-info")
    @_errors
    def adcs_ca_info(body: dict = Body(...)):
        return service.adcs_ca_info(body)

    @router.get("/jobs")
    def jobs_list():
        return service.list_jobs()

    return router


def build_validation_app(*, api_token: Optional[str] = None,
                         data_dir: str | Path | None = None,
                         allowed_origins: tuple[str, ...] | None = None,
                         security=None,
                         insecure: Optional[bool] = None,
                         bind_host: Optional[str] = None) -> FastAPI:
    """Build the validation web service app.

    Default is INSECURE (no API token, no Origin/CSRF guard) per the owner directive for
    web surfaces; auth is re-enabled by an explicit ``api_token`` / injected ``security``
    / ``PURPLESPLOIT_API_TOKEN`` / ``PURPLESPLOIT_SECURE=1`` (see
    :func:`purplesploit.services.security.resolve_insecure`) or ``insecure=False``. In
    secure mode the services security layer provides token auth + localhost CORS; pass
    ``security`` to inject (tests). ``bind_host`` is accepted for Origin matching (the
    port is always ignored)."""
    from purplesploit.services.security import resolve_insecure
    if security is not None:
        insecure = False                          # an injected security layer always wins
    elif insecure is None:
        insecure = False if api_token else resolve_insecure()
    insecure = bool(insecure)
    root = Path(data_dir or os.getenv("PURPLESPLOIT_DATA_DIR", ".data"))
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    service = ValidationService(root)

    app = FastAPI(title="PurpleSploit validation web service", version="1")
    app.state.validation = service
    app.state.insecure = insecure

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        return {"status": "ready", "techniques": len(IMPLEMENTED),
                "auth": "none" if insecure else "token"}

    app.include_router(create_validation_router(service))

    if insecure:
        security = None          # no token, no Origin / CSRF guard (lab opt-out)
    elif security is None:
        api_token = api_token or os.getenv("PURPLESPLOIT_API_TOKEN")
        if not api_token:
            raise RuntimeError("PURPLESPLOIT_API_TOKEN is required")
        if len(api_token) < 16:
            raise RuntimeError("PURPLESPLOIT_API_TOKEN must contain at least 16 characters")
        from purplesploit.services.security import (ApplicationSecurity, SecurityConfig,
                                                    SecurityAuditLog, TokenAuthority)
        origins = allowed_origins or tuple(
            item.strip() for item in os.getenv(
                "PURPLESPLOIT_ALLOWED_ORIGINS", "http://localhost,http://127.0.0.1"
            ).split(",") if item.strip())
        security = ApplicationSecurity(
            SecurityConfig(allowed_origins=origins,
                           allowed_hosts=(bind_host,) if bind_host else ()),
            TokenAuthority(api_token),
            audit=SecurityAuditLog(root / "validation-security-audit.jsonl"))

    if security is not None:
        from purplesploit.services.security import install_security_routes
        app.middleware("http")(security.middleware)
        install_security_routes(app, security)

    # Serve the operator dashboard at `/`. Registered LAST so it is the OUTERMOST
    # middleware: it answers the UI shell directly (public, no secrets) with a
    # UI-friendly CSP, so the strict API CSP never blocks the dashboard's own
    # inline script. The dashboard's JS calls the token-protected API.
    _ui_csp = ("default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
               "script-src 'self' 'unsafe-inline'; connect-src 'self'; form-action 'self'; "
               "base-uri 'none'; frame-ancestors 'none'")

    @app.middleware("http")
    async def _serve_ui(request, call_next):
        if request.url.path == "/":
            return HTMLResponse(DASHBOARD_HTML, headers={
                "Content-Security-Policy": _ui_csp,
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store"})
        if request.url.path == "/favicon.ico":
            return Response(status_code=204)
        return await call_next(request)

    return app


def main(argv=None):
    import argparse
    import uvicorn
    from purplesploit.services.security import resolve_insecure, warn_insecure
    parser = argparse.ArgumentParser(
        prog="purplesploit-validate-web",
        description="PurpleSploit validation web service + operator dashboard.")
    parser.add_argument("--host", default=os.getenv("PURPLESPLOIT_HOST", "127.0.0.1"),
                        help="bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int,
                        default=int(os.getenv("PURPLESPLOIT_VALIDATION_PORT", "5100")),
                        help="bind port (default 5100)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--secure", action="store_true",
                      help="require an API token (PURPLESPLOIT_API_TOKEN, >=16 chars); "
                           "default is INSECURE: no token, lab use only")
    mode.add_argument("--insecure", action="store_true",
                      help="run with no token (already the default; overrides a token in the env)")
    args = parser.parse_args(argv)
    insecure = resolve_insecure(secure=args.secure, insecure=args.insecure)
    try:
        app = build_validation_app(insecure=insecure, bind_host=args.host)
    except RuntimeError as exc:
        parser.exit(2, f"error: {exc}\n")
    if insecure:
        warn_insecure(args.host, args.port, "validation web service")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()

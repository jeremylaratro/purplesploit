"""Legacy module-execution payloads translated onto the registry surface.

These helpers contain no execution path of their own.  Both compatibility HTTP
endpoints use them to select the canonical ``module/...`` capability and then
delegate to :class:`RegistrySurface`, which owns credential resolution and the
shared broker gates.
"""
from __future__ import annotations

from typing import Any
from uuid import uuid4


def _strict_bool(body: dict, name: str, default: bool = False) -> bool:
    if name not in body:
        return default
    value = body[name]
    if type(value) is not bool:
        raise ValueError(f"{name} must be a boolean")
    return value


def _module_capability_id(surface, module_path: str, selector: Any) -> tuple[str, str | None]:
    module = surface.framework.instantiate_module(module_path)
    if module is None:
        raise KeyError("module_not_found")
    operation_id = None
    if selector not in (None, ""):
        if not isinstance(selector, str):
            raise ValueError("operation_name must be a string")
        operation = surface.framework.find_operation(module, selector)
        if operation is None:
            raise ValueError("operation_not_found_or_ambiguous")
        operation_id = operation["id"]
    cap_id = f"module/{module_path}"
    if operation_id:
        cap_id = f"{cap_id}#{operation_id}"
    if cap_id not in surface.broker.registry:
        # The framework catalog and registry are required to move together.  Do
        # not fall back to Framework.run_module when composition is incomplete.
        raise RuntimeError("capability_registry_incomplete")
    return cap_id, operation_id


def module_invocation(surface, body: dict, *, default_target=None,
                      default_credential=None) -> tuple[dict, dict]:
    """Translate one legacy module request to one canonical registry invocation.

    The former ``targets`` field was policy context, not a batching contract.  A
    single value maps cleanly to registry target context; multiple values cannot
    be represented by one broker job and are rejected rather than silently lost.
    """
    if not isinstance(body, dict):
        raise ValueError("request body must be a JSON object")
    module_path = body.get("module_path")
    if not isinstance(module_path, str) or not module_path.strip():
        raise ValueError("module_path is required")
    module_path = module_path.strip().removeprefix("module/")
    if "#" in module_path:
        raise ValueError("module_path must not include an operation")
    cap_id, operation_id = _module_capability_id(
        surface, module_path, body.get("operation_name") or body.get("operation"),
    )

    options = body.get("options") or {}
    if not isinstance(options, dict):
        raise ValueError("options must be an object")
    inputs = {str(key).upper(): value for key, value in options.items()}

    target = body.get("target", default_target)
    targets = body.get("targets") or []
    if not isinstance(targets, list) or any(not isinstance(item, str) for item in targets):
        raise ValueError("targets must be a list of strings")
    if len(targets) > 1:
        raise ValueError("multiple_targets_not_supported")
    if targets:
        if target not in (None, "", targets[0]):
            raise ValueError("target_conflict")
        target = targets[0]

    credential = body.get("credential", default_credential)
    auth_context = body.get("auth_context")
    if auth_context is not None:
        if not isinstance(auth_context, dict):
            raise ValueError("auth_context must be an object or null")
        account_ref = auth_context.get("account_ref")
        if account_ref is not None and not isinstance(account_ref, str):
            raise ValueError("auth_context.account_ref must be a string")
        if credential is None and account_ref:
            credential = account_ref

    invocation = {
        "id": cap_id,
        "inputs": inputs,
        "confirm_destructive": _strict_bool(body, "confirm_destructive"),
        "background": _strict_bool(body, "background"),
    }
    if target not in (None, ""):
        invocation["target"] = target
    if credential not in (None, ""):
        invocation["credential"] = credential
    for name in ("engagement_id", "approval_id"):
        value = body.get(name)
        if value is not None:
            if not isinstance(value, str):
                raise ValueError(f"{name} must be a string")
            invocation[name] = value

    timeout = body.get("timeout_s")
    if timeout is not None:
        if (not isinstance(timeout, (int, float)) or isinstance(timeout, bool)
                or timeout <= 0 or int(timeout) != timeout):
            raise ValueError("timeout_s must be a positive whole number")
        invocation["config"] = {"tool_timeout_s": int(timeout)}

    compatibility = {
        "module_path": module_path,
        "operation_name": operation_id,
        "request_id": body.get("request_id") or str(uuid4()),
        "correlation_id": body.get("correlation_id") or str(uuid4()),
        "engagement_id": body.get("engagement_id"),
    }
    return invocation, compatibility


def execution_response(public: dict, compatibility: dict) -> dict:
    """Add safe legacy result aliases without exposing broker-private products."""
    detail = public.get("result") if isinstance(public.get("result"), dict) else {}
    status = str(public.get("status") or "")
    success = detail.get("success")
    if type(success) is not bool:
        success = status in {"success", "complete", "completed"}
    outcome = detail.get("outcome")
    if not isinstance(outcome, str):
        if public.get("id") and status not in {"complete", "completed", "failed", "error"}:
            outcome = "running"
        elif detail.get("allowed") is False:
            outcome = "rejected"
        else:
            outcome = "success" if success else (status or "failed")
    error = detail.get("error_code")
    if not error and not success:
        error = detail.get("reason")

    return {
        **public,
        **compatibility,
        "job_id": public.get("job_id") or public.get("id"),
        "success": success,
        "outcome": outcome,
        "exit_code": detail.get("exit_code"),
        "started_at": detail.get("started_at"),
        "finished_at": detail.get("finished_at"),
        "observations": [],
        "artifacts": [],
        "error": error,
    }


def record_public_execution(services, public: dict, compatibility: dict) -> None:
    """Retain the old assessment sink using only the broker's public projection.

    A submitted synchronous module result has a typed public execution summary.
    Rebuild only that safe summary for the assessment repository; observations,
    argv, stdout, artifacts, and raw results remain in the broker-private store.
    """
    engagement_id = compatibility.get("engagement_id")
    detail = public.get("result") if isinstance(public.get("result"), dict) else {}
    outcome = detail.get("outcome")
    if (not engagement_id or type(detail.get("success")) is not bool
            or outcome not in {"success", "failed", "timed_out", "cancelled",
                               "running", "rejected", "error"}):
        return
    from purplesploit.core.execution import ExecutionResult
    record = ExecutionResult.from_dict({
        "request_id": compatibility["request_id"],
        "module_path": compatibility["module_path"],
        "operation_name": compatibility.get("operation_name"),
        "correlation_id": compatibility.get("correlation_id"),
        "engagement_id": engagement_id,
        "job_id": public.get("job_id"),
        "outcome": outcome,
        "success": detail["success"],
        "exit_code": detail.get("exit_code"),
        "started_at": detail.get("started_at"),
        "finished_at": detail.get("finished_at"),
        "observations": [],
        "artifacts": [],
        "error": detail.get("error_code"),
        "raw_result": {},
    })
    services.assessments.record_execution(engagement_id, record)
    services.store.put_record(
        "execution", record.request_id, engagement_id, record.to_dict(),
        actor="execution",
    )

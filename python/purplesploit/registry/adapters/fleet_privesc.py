"""Fleet privesc-audit capability (S7): ``aranum/fleet-privesc``.

Takes a HOST SCOPE (CIDR / VLAN-as-CIDR / host-list / ``@file``, 100+ hosts) and
FANS OUT the merged, secret-safe ``aranum/privesc-enum`` capability (S5) across
every host under a bounded worker pool with a per-host deadline and a global
wall-clock / host budget, then runs the cross-host aggregator
(:mod:`purplesploit.registry.fleet`) to emit a de-noised, severity/exploitability
RANKED signal view -- the top vector classes with affected-host counts + a capped
drill-down, never 100x raw per-host dumps.

Reuses ``aranum/privesc-enum`` UNCHANGED (constructed per host; never modified).
It consumes ONLY that capability's CODED vector records, so no raw evidence /
secret can reach the fleet report by construction. Every provider/runtime call is
routed through ``provider_guard``; ``submit`` returns a PUBLIC-only envelope
(coded counts + a ranked signal + a registry-owned findings path). Per-host
secret-bearing products stay out-of-band on the private store.

INJECTION SEAMS (for offline/deterministic tests, not per-invocation state):
``host_auditor`` replaces the default real-privesc per-host audit with a fake
privesc-capability; ``rank_score`` replaces the ranking strategy; ``clock``
replaces the monotonic clock. The default build wires none of them.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Optional

from .. import fleet as _fleet
from ..schema import CanonicalParamSpec, SOURCE_ARANUM
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, make_job_result, provider_guard,
                    ProviderError, record_diagnostic)
from . import aranum as _aranum


# ====================================================================== bounds
_DEFAULT_CONCURRENCY = 16
_CONCURRENCY_CEIL = 256
_DEFAULT_PER_HOST_DEADLINE = 120          # seconds, fleet-side per-host wall guard
_PER_HOST_DEADLINE_CEIL = 3600
_DEFAULT_WALL_BUDGET = 1800               # seconds, whole fleet run
_WALL_BUDGET_CEIL = 86_400
_DEFAULT_HOST_BUDGET = 1024               # max hosts actually audited
_DEFAULT_TOP_N = 25                       # ranked signal classes surfaced publicly
_TOP_N_CEIL = 500
_DEFAULT_DRILLDOWN = 20                   # affected hosts listed per class (public)
_DRILLDOWN_CEIL = 500
# privesc-enum runs its nxc transport with a subprocess hard timeout of
# ``overall_deadline + 30`` (aranum.py). To make a fleet worker thread RETURN
# within its per-host deadline (HIGH-1), cap the forwarded overall_deadline to
# ``deadline - _NXC_SUBPROCESS_SLACK`` so the subprocess is killed by then.
_NXC_SUBPROCESS_SLACK = 30


def _fleet_schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="scope", kind="target_host", required=False,
                           description="Host scope merged with the invocation scope: "
                                       "CIDR / host list / @file. Defaults to managed network targets.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="privesc_os", kind="str", required=False,
                           default="auto", choices=("auto", "linux", "windows"),
                           description="Per-host check family; auto is inferred from transport.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="transport", kind="str", required=False,
                           default="auto", choices=("auto", "ssh", "winrm", "smbexec"),
                           description="Per-host transport. Auto uses managed service inventory first, "
                                       "then bounded WinRM/SMBExec/SSH probes when inventory is absent.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="SSH/WinRM/SMBExec username applied to every host.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="SSH/WinRM/SMBExec password applied to every host.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="nt_hash", kind="str", required=False, secret=True,
                           description="NT hash applied to every host (-H).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="domain", kind="str", required=False,
                           description="AD domain applied to every host (-d).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="concurrency", kind="int", required=False,
                           default=_DEFAULT_CONCURRENCY,
                           description="Bounded worker-pool size (hosts audited in parallel).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="per_host_deadline", kind="int", required=False,
                           default=_DEFAULT_PER_HOST_DEADLINE,
                           description="Fleet-side per-host wall-clock deadline (s).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="wall_budget", kind="int", required=False,
                           default=_DEFAULT_WALL_BUDGET,
                           description="Global wall-clock budget for the whole fleet run (s).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="host_budget", kind="int", required=False,
                           default=_DEFAULT_HOST_BUDGET,
                           description="Max hosts actually audited (the rest coded budget_exhausted).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="top_n", kind="int", required=False,
                           default=_DEFAULT_TOP_N,
                           description="How many ranked vector classes the operator view surfaces.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="drilldown_hosts", kind="int", required=False,
                           default=_DEFAULT_DRILLDOWN,
                           description="Affected hosts listed per class in the operator view.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="per_script_deadline", kind="int", required=False,
                           default=_aranum._DEFAULT_PER_SCRIPT_DEADLINE,
                           description="privesc-enum remote per-script timeout (s).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="overall_deadline", kind="int", required=False,
                           default=_aranum._DEFAULT_OVERALL_DEADLINE,
                           description="privesc-enum remote whole-run deadline (s).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="max_bytes", kind="int", required=False,
                           default=_aranum._DEFAULT_MAX_BYTES,
                           description="privesc-enum remote head -c cap per script.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="output_dir", kind="path", required=False,
                           description="Fleet findings output root (registry-owned).",
                           source=SOURCE_ARANUM),
    ]


# privesc-enum inputs the fleet forwards per host (the knobs privesc accepts).
_PRIVESC_FORWARD = ("privesc_os", "transport", "per_script_deadline",
                    "overall_deadline", "max_bytes")


def _managed_target_records(runtime: Runtime) -> dict[str, dict]:
    """Snapshot canonical managed network targets, de-duplicated by identifier."""
    framework = getattr(runtime, "framework", None)
    records: dict[str, dict] = {}
    session = getattr(framework, "session", None)
    manager = getattr(session, "targets", None)
    if manager is not None:
        try:
            for item in manager.list():
                if not isinstance(item, dict) or item.get("type") == "web" or item.get("url"):
                    continue
                host = item.get("ip") or item.get("identifier")
                if host:
                    records[str(host)] = dict(item)
        except Exception:  # noqa: BLE001 - inventory fallback is best-effort
            pass
    database = getattr(framework, "database", None)
    if database is not None:
        try:
            for item in database.get_targets(target_type="network"):
                if not isinstance(item, dict):
                    continue
                host = item.get("identifier") or item.get("ip")
                if host:
                    records.setdefault(str(host), dict(item))
        except Exception:  # noqa: BLE001 - session inventory remains usable
            pass
    return records


def _transport_candidates(runtime: Runtime, host: str, requested: str,
                          os_hint: str) -> list[str]:
    """Return an ordered, truthful transport plan for one host.

    Explicit selection never falls through to another protocol.  Auto mode uses
    canonical service inventory and target OS metadata. If inventory is absent,
    it actively probes each supported transport in a deterministic order; the
    per-host deadline still bounds the entire fallback chain.
    """
    if requested != "auto":
        return [requested]
    framework = getattr(runtime, "framework", None)
    session = getattr(framework, "session", None)
    services: dict = {}
    service_manager = getattr(session, "services", None)
    if service_manager is not None:
        try:
            services = service_manager.get_services(host) or {}
        except Exception:  # noqa: BLE001
            services = {}
    names = {str(name).lower() for name in services}
    ports = {int(port) for values in services.values() for port in (values or [])
             if str(port).isdigit()}
    has_ssh = bool(names & {"ssh", "openssh"} or 22 in ports)
    has_winrm = bool(names & {"winrm", "wsman", "http-winrm", "https-winrm"}
                     or ports & {5985, 5986})
    has_smb = bool(names & {"smb", "microsoft-ds", "netbios-ssn"}
                   or ports & {139, 445})

    record = _managed_target_records(runtime).get(host, {})
    metadata = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
    platform = str(metadata.get("os") or metadata.get("platform")
                   or record.get("os") or "").lower()
    windows = os_hint == "windows" or "windows" in platform
    linux = os_hint == "linux" or any(token in platform for token in
                                      ("linux", "unix", "ubuntu", "debian", "centos"))
    if windows:
        ordered = (["winrm"] if has_winrm else []) + (["smbexec"] if has_smb else [])
        if has_ssh:
            ordered.append("ssh")
        return ordered or (["winrm", "smbexec"] if os_hint == "windows" else [])
    if linux:
        return ["ssh"] if has_ssh or os_hint == "linux" else []
    # Unknown platform: protocols themselves are the evidence. Prefer native
    # Windows management, fall back to SMBExec, then SSH.
    discovered = ((["winrm"] if has_winrm else [])
                  + (["smbexec"] if has_smb else [])
                  + (["ssh"] if has_ssh else []))
    return discovered or ["winrm", "smbexec", "ssh"]


class FleetPrivescProvider(CapabilityProvider):
    """Fan ``aranum/privesc-enum`` out across a host scope -> ranked fleet signal."""

    def __init__(self, host_auditor: Optional[Callable[..., _fleet.HostOutcome]] = None,
                 rank_score: Optional[Callable[[Any], Any]] = None,
                 clock: Optional[Callable[[], float]] = None):
        # Stateless collaborators (strategy objects), NOT per-invocation state.
        self._host_auditor = host_auditor
        self._rank_score = rank_score or _fleet.default_rank_score
        self._clock = clock

    @property
    def id(self) -> str:
        return "aranum/fleet-privesc"

    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id, name="aranum fleet privesc audit", category="local_privesc",
            surface_kind="aranum", execution_mode="background",
            description="fan out read-only privesc-enum across a host scope -> "
                        "de-noised, severity/exploitability-ranked fleet signal",
            cred_requirements=("username", "credential"),
            coarse_params=(),
            metadata={"read_only": False, "mutating": False,
                      # Fans out remote execution; require the destructive gate.
                      "destructive": True,
                      "fans_out": "aranum/privesc-enum",
                      "result_shape": "ranked_fleet_signal",
                      "scope_kinds": ["managed_targets", "cidr", "vlan", "host_list",
                                      "hosts_file"],
                      "transports": ["auto", "ssh", "winrm", "smbexec"],
                      "subset_linux": list(_aranum._PRIVESC_SUBSET["linux"]),
                      "subset_windows": list(_aranum._PRIVESC_SUBSET["windows"])},
        )

    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        spec = self.describe()
        cred = credential_ref if isinstance(credential_ref, dict) else {}
        # Scope prebinding is non-secret (operator-supplied host identifiers).
        scope_spec = target_or_finding
        request_options = getattr(getattr(runtime, "execution_request", None),
                                  "options", {}) or {}
        managed_scope = []
        if not scope_spec and not request_options.get("scope"):
            managed_scope = list(_managed_target_records(runtime))
        prebound = {
            "scope": managed_scope or None,
            "username": cred.get("username"),
            "password": cred.get("password"),       # SECRET -> private only
            "nt_hash": cred.get("nt_hash") or cred.get("hash"),   # SECRET -> private only
            "domain": cred.get("domain"),
            "output_dir": (str(runtime.output_dir) if runtime.output_dir else None),
        }
        prebound = {k: v for k, v in prebound.items() if v is not None}
        bound = []
        for p in _fleet_schema():
            pre = prebound.get(p.name)
            public_default = None if p.secret else (pre if pre is not None else p.default)
            bound.append(replace(p, default=public_default, resolved=pre is not None))

        def execute(provided: dict) -> JobResult:
            values = {p.name: (prebound.get(p.name) if prebound.get(p.name) is not None
                               else p.default) for p in bound}
            values.update(provided)
            return self._run(scope_spec, cred, values, runtime)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    # -- per-host audit -------------------------------------------------------
    def _audit_one(self, host: str, runtime: Runtime, cred: dict,
                   privesc_inputs: dict, deadline: float) -> _fleet.HostOutcome:
        """Audit one host by driving the real ``aranum/privesc-enum`` (default),
        or the injected fake privesc-capability. ``deadline`` is the engine's
        per-host budget: it BOUNDS THE WORK so the worker thread RETURNS within it
        (HIGH-1) -- the forwarded ``overall_deadline`` is capped so privesc's nxc
        subprocess (timeout ``overall + 30``) is killed by the deadline. Fail-
        closed is the engine's job; this never raises a secret-bearing exception."""
        if self._host_auditor is not None:
            return self._host_auditor(host, runtime, cred, privesc_inputs, deadline)
        inputs = dict(privesc_inputs)
        cap = max(1, int(deadline) - _NXC_SUBPROCESS_SLACK)
        overall = min(int(inputs.get("overall_deadline")
                          or _aranum._DEFAULT_OVERALL_DEADLINE), cap)
        inputs["overall_deadline"] = overall
        inputs["per_script_deadline"] = min(int(inputs.get("per_script_deadline")
                                                or _aranum._DEFAULT_PER_SCRIPT_DEADLINE),
                                            overall)
        requested = str(inputs.get("transport") or "auto").lower()
        os_hint = str(inputs.get("privesc_os") or "auto").lower()
        candidates = _transport_candidates(runtime, host, requested, os_hint)
        if not candidates:
            return _fleet.HostOutcome(
                host=host, status="inconclusive", os="unknown", transport="",
                error_code="transport_unresolved",
                private={"transport_attempts": []},
            )
        attempts = []
        attempt_private = {}
        selected = None
        for transport in candidates:
            attempt_inputs = dict(inputs)
            attempt_inputs["transport"] = transport
            # Explicit transport is authoritative about the command family. In
            # auto mode, let each candidate select its own Linux/Windows subset.
            if os_hint == "auto":
                attempt_inputs["privesc_os"] = "linux" if transport == "ssh" else "windows"
            provider = _aranum.AranumPrivescEnumProvider()
            prepared = provider.prepare(runtime, {"host": host}, cred)
            result = prepared.submit(attempt_inputs)
            pub = result.public if isinstance(result.public, dict) else {}
            attempts.append({"transport": transport, "status": result.status,
                             "error_code": pub.get("error_code"),
                             "checks_run": int(pub.get("checks_run") or 0)})
            attempt_private[transport] = result.private
            selected = (result, transport)
            # Any framed check proves the transport worked. Do not duplicate the
            # full audit merely because one script was partial.
            if result.status == "complete" or int(pub.get("checks_run") or 0) > 0:
                break
        result, transport = selected
        outcome = _outcome_from_privesc_result(result, host)
        outcome.transport = transport
        outcome.private = {
            "selected_transport": transport,
            "transport_attempts": attempts,
            "attempt_private": attempt_private,
            "host_result": result.private,
        }
        return outcome

    # -- run ------------------------------------------------------------------
    def _run(self, scope_spec: Any, cred: dict, values: dict, runtime: Runtime) -> JobResult:
        # Shared per-host credential: schema values override the prebound cred so a
        # surface can set username/password/nt_hash/domain inline; secrets stay private.
        host_cred = {
            "username": values.get("username") or cred.get("username"),
            "password": values.get("password") or cred.get("password"),
            "nt_hash": values.get("nt_hash") or cred.get("nt_hash") or cred.get("hash"),
            "domain": values.get("domain") or cred.get("domain"),
            "auth_scope": cred.get("auth_scope"),
            "local_auth_host": cred.get("local_auth_host"),
        }
        privesc_inputs = {k: values.get(k) for k in _PRIVESC_FORWARD
                          if values.get(k) is not None}

        # Resolve the scope (merge the invocation scope with an inline ``scope`` value).
        try:
            hosts = _fleet.parse_host_scope([scope_spec, values.get("scope")],
                                            max_hosts=_fleet.MAX_SCOPE_HOSTS)
        except ValueError as exc:
            code = "scope_too_large" if "too_large" in str(exc) else "invalid_scope"
            return self._inconclusive(code)
        except Exception as exc:                        # noqa: BLE001 - detail private
            return self._inconclusive("fleet_scope_error",
                                      private={"diagnostic_id": record_diagnostic(repr(exc))})
        if not hosts:
            return self._inconclusive("empty_scope")

        concurrency = _clamp(values.get("concurrency"), _DEFAULT_CONCURRENCY, 1, _CONCURRENCY_CEIL)
        per_host_deadline = _clamp(values.get("per_host_deadline"),
                                   _DEFAULT_PER_HOST_DEADLINE, 1, _PER_HOST_DEADLINE_CEIL)
        wall_budget = _clamp(values.get("wall_budget"), _DEFAULT_WALL_BUDGET, 1, _WALL_BUDGET_CEIL)
        host_budget = _clamp(values.get("host_budget"), _DEFAULT_HOST_BUDGET, 0,
                             _fleet.MAX_SCOPE_HOSTS)
        top_n = _clamp(values.get("top_n"), _DEFAULT_TOP_N, 0, _TOP_N_CEIL)
        drilldown = _clamp(values.get("drilldown_hosts"), _DEFAULT_DRILLDOWN, 0, _DRILLDOWN_CEIL)

        auditor = lambda h, deadline: self._audit_one(  # noqa: E731
            h, runtime, host_cred, privesc_inputs, deadline)
        run_kwargs = dict(concurrency=concurrency, per_host_deadline=per_host_deadline,
                          wall_budget=wall_budget, host_budget=host_budget)
        if self._clock is not None:
            run_kwargs["clock"] = self._clock

        try:
            with provider_guard("fleet_fanout_error"):
                outcomes, stats = _fleet.run_fleet(hosts, auditor, **run_kwargs)
        except ProviderError as exc:
            return self._inconclusive(exc.code, private={"diagnostic_id": exc.diagnostic_id})

        budget = {"concurrency_cap": stats.concurrency_cap,
                  "per_host_deadline": per_host_deadline,
                  "wall_budget": wall_budget, "host_budget": host_budget,
                  "wall_elapsed": round(stats.wall_elapsed, 3)}
        return self._project(hosts, outcomes, stats, top_n, drilldown,
                             Path(values.get("output_dir") or "./aranum-fleet"),
                             budget=budget)

    # -- projection -----------------------------------------------------------
    def _project(self, hosts, outcomes, stats, top_n, drilldown, out_root,
                 budget=None) -> JobResult:
        agg = _fleet.build_signal(outcomes, top_n=top_n, drilldown_hosts=drilldown,
                                  rank_score=self._rank_score)
        # The registry-owned findings.json is the FULL coded drill-down: every
        # vector class, each enumerating EVERY affected host (drilldown_hosts=None,
        # no truncation -- HIGH-2). Host ids are operator-supplied + non-secret.
        full = _fleet.build_signal(outcomes, top_n=0, drilldown_hosts=None,
                                   rank_score=self._rank_score)

        status_counts: dict[str, int] = {}
        for oc in outcomes:
            status_counts[oc.status] = status_counts.get(oc.status, 0) + 1
        hosts_audited = sum(1 for oc in outcomes if oc.audited)
        hosts_affected = sum(1 for oc in outcomes if oc.affected)
        hosts_inconclusive = sum(1 for oc in outcomes if not oc.audited)

        # Compact (capped) list of hosts that did NOT audit cleanly, with a coded
        # reason -- NOT a per-host row for all 100 hosts.
        inconclusive = [{"host": oc.host, "error_code": oc.error_code}
                        for oc in outcomes if not oc.audited]
        inconclusive_shown = inconclusive[:drilldown]

        all_complete = bool(outcomes) and all(oc.status == "complete" for oc in outcomes)
        status = "complete" if (all_complete and not stats.halted) else "incomplete"

        public = {
            "capability_id": self.id,
            "status": status,
            "scope_size": len(hosts),
            "hosts_submitted": stats.hosts_submitted,
            "hosts_audited": hosts_audited,
            "hosts_affected": hosts_affected,
            "hosts_inconclusive": hosts_inconclusive,
            "status_counts": status_counts,
            "severity_counts": agg["severity_counts"],
            "vector_classes_total": agg["vector_classes_total"],
            "signal_classes": len(agg["signal"]),
            "signal_truncated": agg["signal_truncated"],
            "signal": agg["signal"],                   # capped, ranked, coded
            "inconclusive_hosts": inconclusive_shown,
            "inconclusive_hosts_overflow": max(0, len(inconclusive) - len(inconclusive_shown)),
            "halted": stats.halted,
            "budget": budget if budget is not None else {
                "concurrency_cap": stats.concurrency_cap,
                "wall_elapsed": round(stats.wall_elapsed, 3),
            },
        }
        if not all_complete or stats.halted:
            public["error_code"] = "budget_halted" if stats.halted else "partial_fleet"

        findings_doc = {
            "schema": "aranum.fleet-privesc.v1",
            "capability_id": self.id,
            "status": status,
            "scope_size": len(hosts),
            "hosts_audited": hosts_audited,
            "hosts_affected": hosts_affected,
            "hosts_inconclusive": hosts_inconclusive,
            "status_counts": status_counts,
            "severity_counts": full["severity_counts"],
            "vector_classes_total": full["vector_classes_total"],
            "classes": full["classes"],                # full ranked coded drill-down
            "host_audits": [_host_audit_manifest(oc) for oc in outcomes],
            "inconclusive_hosts": inconclusive,        # coded host id + reason only
            "halted": stats.halted,
        }
        wrote = False
        token = secrets.token_hex(6)
        findings_dir = out_root / "fleet-privesc" / token
        findings_path = findings_dir / "findings.json"
        try:
            with provider_guard("findings_write_error"):
                findings_dir.mkdir(parents=True, exist_ok=True)
                findings_path.write_text(json.dumps(findings_doc, indent=2) + "\n",
                                         encoding="utf-8")
                wrote = True
        except ProviderError:
            wrote = False                              # forgiving: never lose the counts
        public["findings_ref"] = str(findings_path) if wrote else None

        # Per-host private products (may hold secrets) stay out-of-band; the fleet
        # public is built ONLY from coded vectors, so no secret can reach it.
        private = {
            "host_private": {oc.host: oc.private for oc in outcomes
                             if oc.private is not None},
            "findings_doc": findings_doc,
            "stats": {"scope_size": stats.scope_size,
                      "hosts_submitted": stats.hosts_submitted,
                      "halted": stats.halted,
                      "wall_elapsed": stats.wall_elapsed},
        }
        return make_job_result(self.id, "aranum", status, public=public, private=private)

    def _inconclusive(self, code: str, private: Optional[dict] = None) -> JobResult:
        return make_job_result(
            self.id, "aranum", "inconclusive",
            public={"capability_id": self.id, "status": "inconclusive",
                    "error_code": code}, private=private)


def _clamp(value: Any, default: int, lo: int, hi: int) -> int:
    """Clamp an int-ish value into ``[lo, hi]``, falling back to ``default``."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(n, hi))


def _coded_vectors(result: JobResult) -> list[dict]:
    """Extract ONLY the coded vector records from a privesc result.

    Pulls the 4 coded keys (``vector_id/script/section/severity``) from the
    privesc findings doc (private coded projection) or, failing that, the
    registry-owned coded findings.json. It NEVER touches ``raw_records`` /
    ``stdout`` / ``stderr``, so no secret can ride into the fleet aggregate even
    though the privesc private product holds them.
    """
    keys = ("vector_id", "script", "section", "severity")
    priv = result.private
    doc = priv.get("findings_doc") if isinstance(priv, dict) else None
    vectors = doc.get("vectors") if isinstance(doc, dict) else None
    if not isinstance(vectors, list):
        ref = result.public.get("findings_ref")
        if ref:
            try:
                with open(ref, "r", encoding="utf-8") as fh:
                    vectors = json.load(fh).get("vectors")
            except (OSError, ValueError):
                vectors = None
    if not isinstance(vectors, list):
        return []
    return [{k: v.get(k) for k in keys} for v in vectors if isinstance(v, dict)]


def _outcome_from_privesc_result(result: JobResult, host: str) -> _fleet.HostOutcome:
    """Map a privesc-enum :class:`JobResult` to a fleet :class:`HostOutcome`."""
    pub = result.public if isinstance(result.public, dict) else {}
    return _fleet.HostOutcome(
        host=host,
        status=result.status,
        os=str(pub.get("os") or "linux"),
        transport=str(pub.get("transport") or ""),
        vectors=tuple(_coded_vectors(result)),
        error_code=pub.get("error_code"),
        private=result.private,
    )


def _host_audit_manifest(outcome: _fleet.HostOutcome) -> dict:
    """Public-safe per-host execution manifest with exact-evidence references.

    Exact commands/evidence stay in the mode-0600 per-host artifact; this record
    carries only fixed technique metadata, hashes, and the artifact reference.
    """
    private = outcome.private if isinstance(outcome.private, dict) else {}
    host_private = private.get("host_result", private)
    findings = host_private.get("findings_doc") if isinstance(host_private, dict) else None
    return {
        "host": outcome.host,
        "status": outcome.status,
        "os": outcome.os,
        "transport": outcome.transport,
        "error_code": outcome.error_code,
        "transport_attempts": private.get("transport_attempts", []),
        "evidence_ref": (host_private.get("evidence_ref")
                         if isinstance(host_private, dict) else None),
        "checks": (findings.get("checks", []) if isinstance(findings, dict) else []),
    }

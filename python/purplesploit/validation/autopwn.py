"""Fenced dry-run planner and gated execution loop with causal capability paths.

Dry-run inspects only the start identity and never loads credential material;
its alternatives are projections. Execute mode is separately acceptance-gated,
fenced, budgeted, and audits each attempted hop without secret values.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
import signal
import sys
import time
import uuid
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from pathlib import Path
from tempfile import TemporaryDirectory

from . import discovery, probes, proof, states
from .adcs_candidates import (project_esc1_verdicts, project_esc2_verdicts,
                              project_esc3_verdicts, project_esc4_verdicts,
                              project_esc7_officer_verdicts)
from .bloodhound_collect import collect_identity_graph
from .bloodhound_candidates import project_acl_verdicts, project_da_verdicts
from .bloodhound_rank import BloodHoundRanker
from .credential_store import CredentialStore
from .executors import IMPLEMENTED, get_executor
from .executors.acl_common import dacledit_read_argv
from .executors.base import (ExecutorContext, AuthorizedLabProvider, Credential,
                             RunResult, SubprocessRunner)
from .engine import ChainEngine
from .findings import NormalizedFinding
from .identity import CredentialScopeError, credential_scope
from .recommend import resolve_params
from purplesploit.interop.bloodhound import import_bloodhound


def _resolved_mutating(executor, ctx, finding, overrides=None):
    """Use the selected recipe variant for operator warnings and retention gates."""
    try:
        return bool(executor.mutating_for(executor._params(ctx, finding, overrides)))
    except (KeyError, TypeError, ValueError):
        return True  # unknown recipe state must not bypass a mutation gate


def host_name(value):
    """Lexical fence only: no DNS, aliases, suffix tricks, URLs or tool options."""
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip('.').lower()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if len(value) > 253 or not value:
        return None
    if all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
           for label in value.split('.')):
        return value
    return None


def _items(values):
    if isinstance(values, str):
        values = [values]
    return [item.strip() for value in (values or []) for item in value.split(',') if item.strip()]


@dataclass
class ScopeFence:
    hosts: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    enumerated_hosts: set[str] = field(default_factory=set)
    enumeration_endpoints: set[str] = field(default_factory=set)

    @classmethod
    def parse(cls, hosts=(), domains=()):
        fence = cls()
        for values, dest in ((hosts, fence.hosts), (domains, fence.domains)):
            for value in _items(values):
                host = host_name(value)
                if not host or (dest is fence.domains and ('.' not in host or _is_ip(host))):
                    raise ValueError("invalid_scope")
                dest.add(host)
        return fence

    def contains(self, value):
        host = host_name(value)
        return bool(host and (host in self.hosts or host in self.enumerated_hosts or
                    host in self.enumeration_endpoints or
                    (not _is_ip(host) and any(host.endswith('.' + d) for d in self.domains))))

    def public(self):
        return {"hosts": sorted(self.hosts | self.enumerated_hosts | self.enumeration_endpoints),
                "domains": sorted(self.domains), "enumerated_hosts": sorted(self.enumerated_hosts),
                "enumeration_endpoints": sorted(self.enumeration_endpoints)}


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class PlanStopped(BaseException):
    def __init__(self, code):
        self.code = code


class Admission:
    def __init__(self, max_hops=1000, max_time=300, kill_file=None, clock=time.monotonic):
        if max_hops < 0 or not math.isfinite(max_time) or max_time < 0:
            raise ValueError("invalid_budget")
        self.max_hops, self.max_time = max_hops, max_time
        self.kill_file = Path(kill_file) if kill_file else None
        self.clock, self.started = clock, clock()
        self.expansions = 0
        self.interrupted = False

    def check(self, *, expansion=False):
        if self.interrupted:
            raise PlanStopped("interrupted")
        if self.kill_file and self.kill_file.exists():
            raise PlanStopped("kill_file")
        if self.clock() - self.started >= self.max_time:
            raise PlanStopped("max_time")
        if expansion and self.expansions >= self.max_hops:
            raise PlanStopped("max_hops")

    def expand(self):
        self.check(expansion=True)
        self.expansions += 1

    @contextmanager
    def signals(self):
        previous = signal.getsignal(signal.SIGINT)
        def stop(signum, frame):
            self.interrupted = True
        signal.signal(signal.SIGINT, stop)
        try:
            yield
        finally:
            signal.signal(signal.SIGINT, previous)


# Only these attributes can cross the tool boundary. No wildcard/credential
# attribute, read-file, module, script, ticket request, or execution option.
POSTURE_ATTRIBUTES = frozenset({
    "samaccountname", "useraccountcontrol", "msds-supportedencryptiontypes",
    "msds-allowedtodelegateto", "serviceprincipalname", "ms-ds-machineaccountquota",
    "msds-behavior-version", "dnshostname",
})


class PostureRunner:
    """Deny by default, including future probes with new command shapes.

    No argv, output, exception, or tool error is logged. Only fixed public
    events leave this boundary. Infrastructure is checked even for implicit
    authentication traffic; certipy/active coercion/listeners are never launched.
    """
    def __init__(self, cfg, runner, fence, admission, event):
        self.cfg, self.runner, self.fence = cfg, runner, fence
        self.admission, self.event = admission, event
        self.technique = None

    def run(self, argv, *, timeout=None, **kwargs):
        self.admission.check()
        cfg = self.cfg
        destinations = []
        permitted = False
        if len(argv) >= 3 and argv[:2] in (["nxc", "ldap"], ["nxc", "smb"]):
            host = argv[2]
            prefix = ["nxc", argv[1], host, *probes._nxc_auth(cfg)]
            tail = argv[len(prefix):]
            if argv[:len(prefix)] == prefix:
                permitted = not tail or (argv[1] == "smb" and tail == ["--shares"])
                if argv[1] == "ldap" and len(tail) == 3 and tail[0] == "--query":
                    attrs = tail[2].lower().split()
                    permitted = bool(attrs) and set(attrs) <= POSTURE_ATTRIBUTES
            destinations = [host]
        elif len(argv) >= 7 and argv[:4] == ["impacket-dacledit", "-action", "read", "-target"]:
            permitted = argv == dacledit_read_argv(cfg, argv[4], cfg.dc_ip)
            destinations = [cfg.dc_ip]
        # Conservatively fence DC/KDC/resolver for all authenticated tools: no
        # hidden domain-controller contact is authorized by a member-host fence.
        destinations += [cfg.dc_ip, cfg.kdc_host or cfg.dc_ip]
        if cfg.dns_server:
            destinations.append(cfg.dns_server)
        if not permitted or kwargs:
            raise ValueError("posture_command_denied")
        for host in destinations:
            if not self.fence.contains(host):
                self.event("skipped_out_of_scope", technique=self.technique,
                           target=host_name(host), in_scope=False)
                raise ValueError("out_of_scope")
        self.event("posture_read_requested", technique=self.technique,
                   target=host_name(destinations[0]), in_scope=True)
        self.admission.check()
        remaining = self.admission.max_time - (self.admission.clock() - self.admission.started)
        if remaining <= 0:
            raise PlanStopped("max_time")
        try:
            return self.runner.run(argv, timeout=min(timeout or 30, 30, remaining))
        except Exception:
            return RunResult(returncode=None, error="posture_read_failed")


# Free-form destination params not already tagged target_host/spn by executors.
DESTINATION_PARAMS = frozenset({"hosts", "coerce_victim", "external_listener", "callback",
                              "callback_host", "relay_target", "reauth_target", "dc", "kdc",
                              "dc_ip", "kdc_host", "dns_server", "ca_host"})
CALLBACK_TECHNIQUES = frozenset({"COERCION", "NTLM-RELAY", "ESC8", "ESC11", "UNCONSTRAINED-DELEG"})
# These selectors name AD directory objects, not hosts contacted by the tool.
# The actual LDAP/DC/CA endpoints remain separately fenced below.
DIRECTORY_OBJECT_PARAMS = {"GENERIC-ALL": frozenset({"target"}),
                           "SHADOW-CREDS": frozenset({"account"}),
                           "FORCE-CHANGE-PASSWORD": frozenset({"victim"})}


def resolved_destinations(cfg, finding, specs, values):
    """Resolve even incomplete defaults BEFORE probing; unknown endpoints fail closed."""
    hosts = [finding.host, cfg.dc_ip, cfg.kdc_host or cfg.dc_ip]
    # These executors append configured extra targets EVEN when a hosts param
    # was supplied. Mirror that resolution instead of fencing the param alone.
    if finding.technique in ("SIGNING-RELAY", "SHARE-LOOT"):
        hosts.extend(cfg.extra_targets)
    if cfg.dns_server:
        hosts.append(cfg.dns_server)
    for spec in specs:
        value = values.get(spec.name)
        if (spec.name in DIRECTORY_OBJECT_PARAMS.get(finding.technique, ())
                and not (finding.technique == "GENERIC-ALL" and spec.name == "target"
                         and values.get("pivot") == "rbcd")):
            continue
        if spec.kind == "target_host" or spec.name in DESTINATION_PARAMS:
            hosts.extend(_items([value]) if isinstance(value, str) else ([value] if value else []))
        elif (spec.kind == "spn" and value and '/' in value
              and not (finding.technique == "GENERIC-ALL"
                       and values.get("pivot") != "spn_kerberoast")):
            hosts.append(value.split('/', 1)[1])
    # Empty callbacks mean a runtime-chosen local interface, not an authorized
    # endpoint. Never project a hop with an unresolved callback.
    if finding.technique in CALLBACK_TECHNIQUES and not any(values.get(k) for k in
            ("listener_host", "external_listener", "unconstrained_host")):
        hosts.append(None)
    return hosts


def plan(cfg, *, scope=(), scope_domain=(), scope_enumerate=(), goal=states.S_DA,
         max_hops=1000, max_time=300, kill_file=None, params=None, runner=None,
         clock=time.monotonic):
    """Return/write a PUBLIC-only audit. ``params`` is TECH -> public selectors.

    Enumeration needs an already fenced DC (scope/scope-domain). For standalone
    scope-enumerate, a DC FQDN under the requested domain is the explicit bootstrap
    endpoint; an IP cannot prove domain membership and requires --scope <DC-IP>.
    Enumeration endpoints are recorded in the fence, but become planning targets
    only if explicitly scoped or returned by enumeration (never an empty fallback).
    """
    fence = ScopeFence.parse(scope, scope_domain)
    enum_domains = ScopeFence.parse(domains=scope_enumerate).domains
    dc = host_name(cfg.dc_ip)
    if dc and any(dc.endswith('.' + domain) for domain in enum_domains):
        fence.enumeration_endpoints.add(dc)
    if goal == "DA":
        goal = states.S_DA
    if goal not in states.BASE_STATES:
        raise ValueError("unknown_goal")
    params = params or {}
    if set(params) - IMPLEMENTED:
        raise ValueError("unknown_technique")
    admission = Admission(max_hops, max_time, kill_file, clock)
    principal = cfg.username or ""
    events, path = [], []
    audit_stream = None
    header = None

    def write(record):
        audit_stream.write(json.dumps(record) + '\n')
        audit_stream.flush()

    def open_audit():
        nonlocal audit_stream, header
        header = {"schema": "autopwn.plan.v1", "mode": "dry_run", "principal": principal,
                  "projection": "start_identity_alternatives",
                  "goal": goal, "fence": fence.public()}
        cfg.output_dir.mkdir(parents=True, exist_ok=True)
        audit = cfg.output_dir / ("autopwn-" + uuid.uuid4().hex + ".jsonl")
        audit_stream = audit.open('x', encoding='utf-8')
        write({"header": header})
        for pending in events:
            write(pending)
    # Event signature IS the public schema: no arbitrary dictionary copying.
    def event(outcome, *, technique=None, target=None, classification=None, in_scope=None):
        record = {"outcome": outcome, "technique": technique, "target": target,
                  "classification": classification, "principal": principal, "in_scope": in_scope}
        events.append(record)
        if audit_stream is not None:
            write(record)
    status = "empty_frontier"
    underlying = runner if runner is not None else SubprocessRunner()
    safe = PostureRunner(cfg, underlying, fence, admission, event)
    ctx = ExecutorContext(cfg, safe, AuthorizedLabProvider(False), cfg.output_dir)
    try:
        with admission.signals():
            admission.check(expansion=True)
            for domain in sorted(enum_domains):
                admission.check(expansion=True)
                res = probes._ldap_query(ctx, "(objectClass=computer)", ["dNSHostName"])
                admission.check()
                if res.returncode == 0 and not res.error and not res.timed_out:
                    # Parse only actual attribute rows, excluding auth/status
                    # banners. No raw text is copied into the public record.
                    for line in (res.stdout or "").splitlines():
                        if re.search(r"\[[-+*]\]", line):
                            continue
                        match = re.search(r"\bdNSHostName(?:\s*[:=]\s*|\s+)(\S+)\s*$", line, re.I)
                        host = host_name(match[1]) if match else None
                        if host and host.endswith('.' + domain):
                            fence.enumerated_hosts.add(host)
            # The complete fence is now resolved. Persist the header before the
            # first candidate expansion and append/flush public events as we go.
            open_audit()
            hosts = sorted({h for h in (fence.hosts | fence.enumerated_hosts |
                            set(cfg.extra_targets)) if fence.contains(h)})
            for host in cfg.extra_targets:
                if not fence.contains(host):
                    event("skipped_out_of_scope", target=host_name(host), in_scope=False)
            if not hosts:
                status = "empty_scope"
            for host in hosts:
                for technique in sorted(IMPLEMENTED):
                    admission.expand()
                    safe.technique = technique
                    ex = get_executor(technique)
                    finding = NormalizedFinding(source={}, finding_id="plan-" + technique,
                        host=host, technique=technique, technique_class=ex.technique_class,
                        entity={})
                    overrides = params.get(technique, {})
                    specs = ex.param_specs(ctx, finding)
                    vals = {s.name: overrides.get(s.name, s.recommended) for s in specs}
                    # Probe selectors must match the resolved executor defaults.
                    finding.entity = {k: v for k, v in vals.items() if isinstance(v, str)}
                    destinations = resolved_destinations(cfg, finding, specs, vals)
                    outside = [h for h in destinations if not fence.contains(h)]
                    if outside:
                        for dest in outside:
                            event("skipped_out_of_scope", technique=technique,
                                  target=host_name(dest), in_scope=False)
                        continue
                    try:
                        resolve_params(specs, overrides)
                    except Exception:
                        event("missing_parameters", technique=technique, target=host, in_scope=True)
                        continue
                    # Dedicated discovery excludes secret-bearing probes and
                    # never uses generic recon or candidate_findings([]).
                    result = discovery.discover_posture(ctx, finding)
                    admission.check()
                    # A delegation read can reveal additional SPN destinations.
                    # Fence these before accepting a projected hop; do not follow.
                    discovered = result.evidence.get("allowed_to_delegate_to")
                    if discovered:
                        endpoints = re.findall(r"[A-Za-z][A-Za-z0-9-]*/([^\s,;]+)", str(discovered))
                        if not endpoints or any(not fence.contains(h) for h in endpoints):
                            event("skipped_out_of_scope", technique=technique, target=host, in_scope=False)
                            continue
                    recipe_verified = ex.verified_recipe_for(
                        ex._params(ctx, finding, overrides))
                    classification = ("unknown" if result.unknown else
                                      "eligible" if result.viable and recipe_verified else "ineligible")
                    event("posture_checked", technique=technique, target=host,
                          classification=classification, in_scope=True)
                    if classification == "eligible":
                        reaches = goal in ex.eff
                        path.append({"technique": technique, "target": host, "principal": principal,
                                     "classification": "projected", "in_scope": True,
                                     "destinations": sorted({host_name(h) for h in destinations}),
                                     "would_gain_credential": bool(ex.can_gain_identity(ctx)),
                                     "would_refresh_identity": bool(ex.can_refresh_identity(ctx)),
                                     "would_reach_goal": reaches})
                        event("projected_hop", technique=technique, target=host,
                              classification="projected", in_scope=True)
    except PlanStopped as stopped:
        status = stopped.code
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception:
        # Never retain exception messages, including in _private_errors.
        status = "planning_failed"
    if audit_stream is None:
        open_audit()
    event(status)
    report = {"header": header,
              "events": events, "projected_path": path, "status": status,
              "goal_status": "projected" if any(h["would_reach_goal"] for h in path) else "not_established",
              "goal_reached": False}
    try:
        write({"status": status, "goal_status": report["goal_status"],
               "goal_reached": False, "projected_path": path})
    finally:
        audit_stream.close()
    return report


# ========================================================================= 4b
# The autopwn EXECUTION loop (ADR-003 Phase 4b). Dry-run ``plan`` above is the
# unchanged default; NOTHING below runs unless the CLI gate (all of
# ``--execute --yes --allow-destructive --scope`` + a typed risk acceptance, or
# ``--dangerous`` for the acceptance only) has already passed. The loop auto-
# executes mutating AD techniques toward a goal state. Its safety model is the
# plan's and is NON-NEGOTIABLE:
#   * EVERY resolved destination of EVERY hop is fenced at dispatch; an out-of-
#     fence target is audited ``skipped_out_of_scope`` and NEVER dispatched.
#   * The loop advances ONLY on a verified rollback; a dirty / unverified /
#     interrupted mutation HALTS it (never advance against dirty state).
#   * Kill (SIGINT / ``--kill-file``) + budget (``--max-hops`` / ``--max-time``)
#     are admitted before every hop AND every tool launch; an in-flight mutation
#     finishes its hardened rollback first.
#   * The audit is a PUBLIC allowlist (identities, techniques, targets, outcome
#     codes, rollback status) -- never a secret value, raw result, teardown
#     obligation, or exception text.

# The exact phrase the operator must type to accept the residual risk.
ACCEPT_PHRASE = "EXECUTE"


def recognized_destinations(argv):
    """Best-effort host extraction from a tool argv for the defense-in-depth tool-
    boundary fence. Conservative by design: it recognizes ONLY the leading shapes
    that reliably carry a host (``nxc <proto> <host>``, an impacket
    ``domain/user[:pass]@host`` auth target, and a ``-dc-ip``/``-target-ip``
    value), so it never produces a false out-of-fence refusal on an unrelated
    token. The PRIMARY destination guarantee is the pre-dispatch
    :func:`resolved_destinations` fence; this is only a backstop."""
    if not isinstance(argv, (list, tuple)) or not argv:
        return []
    hosts = []
    if len(argv) >= 3 and argv[0] == "nxc":
        hosts.append(argv[2])
    if isinstance(argv[0], str) and argv[0].startswith("impacket-"):
        for token in argv:
            if isinstance(token, str) and "/" in token and "@" in token.split("/", 1)[1]:
                hosts.append(token.rsplit("@", 1)[1])
    for flag in ("-dc-ip", "-target-ip", "-dc", "-ns", "-gc"):
        if flag in argv:
            i = argv.index(flag)
            if i + 1 < len(argv):
                hosts.append(argv[i + 1])
    return [h for h in (host_name(x) for x in hosts) if h]


class ExecuteRunner:
    """Wraps the real/injected command runner for the execute loop.

    Before every tool launch it admits the kill-switch + budget -- EXCEPT while a
    mutation's hardened rollback is in flight (``ctx._pending_teardown is not
    None``), so an in-flight rollback always finishes before the loop halts. It
    also fences every destination it can recognize (defense in depth); an out-of-
    fence recognized host is audited and refused, never dispatched."""

    def __init__(self, underlying, fence, admission, event, ctx_holder):
        self.underlying = underlying
        self.fence = fence
        self.admission = admission
        self.event = event
        self.ctx_holder = ctx_holder

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        ctx = self.ctx_holder[0]
        tearing_down = ctx is not None and getattr(ctx, "_pending_teardown", None) is not None
        if not tearing_down:
            # Kill-switch + budget BEFORE every (non-rollback) tool launch.
            self.admission.check()
        for host in recognized_destinations(argv):
            if not self.fence.contains(host):
                self.event("skipped_out_of_scope", target=host_name(host), in_scope=False)
                return RunResult(returncode=None, error="out_of_scope")
        kwargs = {"env": env, "timeout": timeout, "cwd": cwd}
        if input_data is not None:
            kwargs["input_data"] = input_data
        return self.underlying.run(argv, **kwargs)


@dataclass
class _Identity:
    """A frontier identity. ``selector`` is None for the operator start identity
    (the configured auth) and a ``principal@domain`` store selector for a gained
    one (re-scoped via the Phase-3 credential store)."""
    selector: object
    principal: str
    domain: str
    machine: bool = False
    auth_kind: str = "initial"
    auth_scope: str = "domain"
    auth_host: str = ""
    auth_service: str = ""
    resume: bool = False
    attempted: frozenset = frozenset()

    @property
    def key(self):
        return (self.principal.casefold(), (self.domain or "").casefold(),
                self.auth_kind, self.auth_scope,
                self.auth_host.casefold().rstrip("."), self.auth_service.casefold())


def _execute_warning(fence, goal):
    """The LOUD, PUBLIC residual-risk warning. Names only the declared scope
    (hosts/domains the operator chose) -- never a secret."""
    pub = fence.public()
    declared = (sorted(fence.hosts) + ["domain:" + d for d in sorted(fence.domains)]
                + ["enumerated:" + h for h in sorted(fence.enumerated_hosts)])
    scope_desc = ", ".join(declared) or "(empty)"
    return ("autopwn EXECUTE mode auto-executes mutating AD techniques toward "
            f"{goal}. Rollback is NOT guaranteed if the run is interrupted "
            "(SIGINT / kill-file may leave AD mutated). The scope fence "
            f"[{scope_desc}] is the ONLY boundary.")


def execute(cfg, *, scope=(), scope_domain=(), scope_enumerate=(), goal=states.S_DA,
            max_hops=1000, max_time=300, kill_file=None, params=None, runner=None,
            dangerous=False, warn_fn=None, prompt_fn=None, clock=time.monotonic,
            discover=None, bloodhound_source=None, bloodhound_rescan=False,
            prefer_techniques=(), start_selector=None, review_hops=False):
    """Run the fenced, gated autopwn EXECUTION loop. Returns a PUBLIC-only report
    and writes a PUBLIC-only append-only audit (``autopwn.execute.v1``).

    ``params`` is TECH -> public selector overrides. ``runner`` is the injected
    command runner the real executors drive (default :class:`SubprocessRunner`);
    the loop wraps it in :class:`ExecuteRunner`. ``discover`` is the per-identity
    discovery callable ``(ctx, hosts) -> verdicts`` (default the full
    :func:`discovery.build_verdicts` with ``allow_destructive``); each verdict
    exposes ``technique`` / ``host`` / ``eligible_for_autoexploit``."""
    fence = ScopeFence.parse(scope, scope_domain)
    enum_domains = ScopeFence.parse(domains=scope_enumerate).domains
    base_dc = host_name(cfg.dc_ip)
    if base_dc and any(base_dc.endswith('.' + domain) for domain in enum_domains):
        fence.enumeration_endpoints.add(base_dc)
    if goal == "DA":
        goal = states.S_DA
    if goal not in states.BASE_STATES:
        raise ValueError("unknown_goal")
    params = params or {}
    if set(params) - IMPLEMENTED:
        raise ValueError("unknown_technique")
    preferred = tuple(dict.fromkeys(name.upper() for name in prefer_techniques))
    if set(preferred) - IMPLEMENTED:
        raise ValueError("unknown_technique")
    priority = {name: index for index, name in enumerate(preferred)}
    admission = Admission(max_hops, max_time, kill_file, clock)
    warn_fn = warn_fn or (lambda s: print(s, file=sys.stderr))
    prompt_fn = prompt_fn if prompt_fn is not None else input
    auto_discover = discover is None
    if discover is None:
        def discover(ctx, hosts):
            return discovery.build_verdicts(ctx, hosts, allow_destructive=True,
                                            params=params, route_by_params=True)
    base_cfg = cfg
    start_principal = cfg.username or ""
    warning = _execute_warning(fence, goal)
    if review_hops:
        warning = warning.replace("auto-executes mutating AD techniques",
                                  "executes operator-approved AD techniques")

    events, path = [], []
    audit_stream = None
    header = None
    accept_mode = None
    current = {"principal": start_principal}

    def write(record):
        audit_stream.write(json.dumps(record) + '\n')
        audit_stream.flush()

    def open_audit():
        nonlocal audit_stream, header
        header = {"schema": "autopwn.execute.v1", "mode": "execute",
                  "principal": start_principal, "goal": goal, "fence": fence.public(),
                  "warning": warning, "accept_mode": accept_mode,
                  "access_lifecycle": "retain" if cfg.retain_access else "cleanup",
                  "credential_lifecycle": "ephemeral" if cfg.proof_only else "persistent",
                  "hop_approval": "per_hop" if review_hops else "automatic"}
        cfg.output_dir.mkdir(parents=True, exist_ok=True)
        audit = cfg.output_dir / ("autopwn-" + uuid.uuid4().hex + ".jsonl")
        audit_stream = audit.open('x', encoding='utf-8')
        write({"header": header})
        for pending in events:
            write(pending)

    # Event signature IS the public schema: identities, techniques, targets,
    # outcome codes, and rollback status ONLY -- never a secret / raw result.
    def event(outcome, *, technique=None, target=None, in_scope=None, rollback=None,
              principal=None):
        record = {"outcome": outcome, "technique": technique, "target": target,
                  "principal": principal if principal is not None else current["principal"],
                  "in_scope": in_scope, "rollback": rollback}
        events.append(record)
        if audit_stream is not None:
            write(record)

    def approve(steps, *, display=True, prompt=True):
        """Show a public path and decide one hop at a time."""
        if not review_hops:
            return "yes"
        public = [{"technique": step["technique"], "target": host_name(step["target"]),
                   "principal": current["principal"], "mutating": step["mutating"],
                   "predicted_effects": sorted(step["effects"])}
                  for step in steps]
        if display:
            warn_fn("proposed_path " + json.dumps(public, sort_keys=True))
        if not prompt:
            return "yes"
        try:
            answer = str(prompt_fn("Execute this proposed hop? [yes/skip/stop]: ")).strip().casefold()
        except (EOFError, KeyboardInterrupt):
            answer = "stop"
        if answer == "yes":
            for step in public:
                event("path_approved", technique=step["technique"],
                      target=step["target"], in_scope=True)
            return "yes"
        for step in public:
            event("path_declined", technique=step["technique"],
                  target=step["target"], in_scope=True)
        return "stop" if answer == "stop" else "skip"

    ctx_holder = [None]
    underlying = runner if runner is not None else SubprocessRunner()
    safe = ExecuteRunner(underlying, fence, admission, event, ctx_holder)
    store = CredentialStore.from_config(base_cfg)
    status = "empty_frontier"
    goal_reached = False
    bh_graph = None

    def in_fence_hosts(active_cfg):
        if active_cfg.local_auth_host or active_cfg.service_auth_host:
            host = active_cfg.local_auth_host or active_cfg.service_auth_host
            return [host] if fence.contains(host) else []
        return sorted({h for h in (fence.hosts | fence.enumerated_hosts |
                       set(active_cfg.extra_targets)) if fence.contains(h)})

    def make_ctx(active_cfg):
        return ExecutorContext(active_cfg, safe, AuthorizedLabProvider(active_cfg.authorized),
                               active_cfg.output_dir)

    try:
        with ExitStack() as start_stack, admission.signals():
            # Budget / existing kill-file gate BEFORE anything is read or accepted.
            admission.check(expansion=True)
            # Risk acceptance BEFORE any mutating hop (and before any read).
            warn_fn("\n*** autopwn EXECUTE -- DESTRUCTIVE, " +
                    ("REVIEW EACH HOP ***" if review_hops else "AUTONOMOUS ***"))
            warn_fn(warning)
            if dangerous:
                accept_mode = "dangerous"
            else:
                try:
                    answer = prompt_fn(f"Type '{ACCEPT_PHRASE}' to proceed, anything else aborts: ")
                except (EOFError, KeyboardInterrupt):
                    answer = ""
                if (answer or "").strip() != ACCEPT_PHRASE:
                    status = "acceptance_declined"
                    open_audit()
                    event(status)
                    write({"status": status, "goal_status": "not_established",
                           "goal_reached": False, "executed_path": path})
                    audit_stream.close()
                    return {"header": header, "events": events, "executed_path": path,
                            "status": status, "goal_status": "not_established",
                            "goal_reached": False}
                accept_mode = "interactive"
            if cfg.proof_only:
                # Copy an operator-selected start identity into an isolated
                # private store, then keep every gained credential and share
                # loot there until this execution stack exits. The original
                # store is never changed, including on interruption.
                transient_dir = Path(start_stack.enter_context(
                    TemporaryDirectory(prefix="purplesploit-proof-")))
                transient_store = CredentialStore(transient_dir / "creds.json")
                if start_selector is not None:
                    transient_store._save(store.load())
                base_cfg = replace(cfg, cred_store_file=str(transient_store.path),
                                   loot_store_dir=str(transient_dir / "loot-store"))
                base_cfg._credential_store = transient_store
                store = transient_store
            # Resolve an operator-selected stored identity only after the
            # execution gate and risk acceptance. Keep its cache scoped across
            # every scan and nested identity pivot in this run.
            if start_selector is not None:
                base_cfg, _ = start_stack.enter_context(
                    credential_scope(base_cfg, start_selector))
                start_principal = base_cfg.username or ""
                current["principal"] = start_principal
            if base_cfg.local_auth_host and enum_domains:
                raise PlanStopped("local_scope_enumeration_unsupported")
            if base_cfg.service_auth_host and enum_domains:
                raise PlanStopped("service_scope_enumeration_unsupported")
            # Resolve --scope-enumerate against the (fenced) DC, then persist the
            # header so the exact scope + accept-mode are recorded before any hop.
            boot_ctx = make_ctx(base_cfg)
            ctx_holder[0] = boot_ctx
            _enumerate_into_fence(boot_ctx, admission, fence, enum_domains)
            open_audit()
            event("warning_accepted")
            if bloodhound_source is not None:
                try:
                    admission.check()
                    bh_graph = import_bloodhound(bloodhound_source)
                    admission.check()
                    event("path_data_loaded")
                except PlanStopped:
                    raise
                except Exception:
                    event("path_data_unavailable")

            visited = set()
            frontier = [_Identity(None, start_principal, base_cfg.domain,
                                  machine=start_principal.endswith("$"),
                                  auth_scope=("local" if base_cfg.local_auth_host else
                                              "service" if base_cfg.service_auth_host else "domain"),
                                  auth_host=(base_cfg.local_auth_host or
                                             base_cfg.service_auth_host or ""),
                                  auth_service=base_cfg.service_auth_class or "")]
            while frontier:
                admission.check()                      # kill/budget BETWEEN hops
                identity = _pop_frontier(frontier)
                if identity.key in visited and not identity.resume:
                    continue
                visited.add(identity.key)
                current["principal"] = identity.principal
                scope_cm = (nullcontext((base_cfg, None)) if identity.selector is None
                            else credential_scope(base_cfg, identity.selector))
                try:
                    with scope_cm as (active_cfg, _cred):
                        ctx = make_ctx(active_cfg)
                        ctx.on_capabilities = None     # set per hop
                        ctx_holder[0] = ctx
                        # Infra must be explicitly in-fence to be touched.
                        infra = [active_cfg.dc_ip, active_cfg.kdc_host or active_cfg.dc_ip]
                        if active_cfg.dns_server:
                            infra.append(active_cfg.dns_server)
                        if any(not fence.contains(h) for h in infra):
                            for h in infra:
                                if not fence.contains(h):
                                    event("skipped_out_of_scope", target=host_name(h), in_scope=False)
                            continue
                        event("identity_resumed" if identity.resume else
                              "identity_entered", in_scope=True)
                        if (bloodhound_rescan and goal == states.S_DA
                                and not active_cfg.local_auth_host
                                and not active_cfg.service_auth_host):
                            try:
                                admission.check()
                                remaining = min(active_cfg.tool_timeout_s,
                                    max(0.001, admission.max_time -
                                        (admission.clock() - admission.started)))
                                refreshed = collect_identity_graph(active_cfg, safe, fence,
                                                                    remaining)
                                admission.check()
                                if refreshed is not None:
                                    bh_graph = refreshed
                                    event("path_data_refreshed")
                                elif active_cfg.username:
                                    event("path_data_unavailable")
                            except PlanStopped:
                                raise
                            except Exception:
                                event("path_data_unavailable")
                        if (auto_discover and bh_graph is not None and goal == states.S_DA
                                and not active_cfg.local_auth_host
                                and not active_cfg.service_auth_host):
                            direct = project_da_verdicts(
                                ctx, bh_graph, active_cfg, fence, params, admission)
                            if direct:
                                event("path_candidates_projected")
                                ctx_holder[0] = ctx
                                goal_reached = _run_identity_hops(
                                    ctx, active_cfg, fence, admission, goal, params,
                                    direct, store, frontier, visited, event, path,
                                    identity, approve)
                                if goal_reached:
                                    status = "goal_reached"
                                    break
                                # A graph-confirmed DA identity gets its direct
                                # replication proof before the broad probe sweep.
                                # If it fails cleanly, try other frontier identities.
                                continue
                        verdicts = list(discover(ctx, in_fence_hosts(active_cfg)) or [])
                        if (auto_discover and bh_graph is not None and goal == states.S_DA
                                and not active_cfg.local_auth_host
                                and not active_cfg.service_auth_host):
                            projected = project_esc1_verdicts(
                                ctx, bh_graph, active_cfg, fence, params, admission)
                            projected.extend(project_esc2_verdicts(
                                ctx, bh_graph, active_cfg, fence, params, admission))
                            projected.extend(project_esc3_verdicts(
                                ctx, bh_graph, active_cfg, fence, params, admission))
                            projected.extend(project_esc4_verdicts(
                                ctx, bh_graph, active_cfg, fence, params, admission))
                            projected.extend(project_esc7_officer_verdicts(
                                ctx, bh_graph, active_cfg, fence, params, admission))
                            if projected:
                                event("path_candidates_projected")
                                verdicts.extend(projected)
                        if (bh_graph is not None and goal == states.S_DA
                                and not active_cfg.local_auth_host
                                and not active_cfg.service_auth_host):
                            projected = project_acl_verdicts(ctx, bh_graph, active_cfg,
                                                              params, admission)
                            if projected:
                                event("path_candidates_projected")
                                verdicts.extend(projected)
                        if (bh_graph is not None and goal == states.S_DA
                                and not active_cfg.local_auth_host
                                and not active_cfg.service_auth_host):
                            ranked = BloodHoundRanker(bh_graph, active_cfg.domain).rank(
                                verdicts, params)
                            if ranked != verdicts:
                                event("path_candidates_ranked")
                            verdicts = ranked
                        # Operator preference changes only the order of already
                        # discovered verdicts. Probe eligibility, target fencing,
                        # rollback, and the hop budget remain mandatory.
                        if priority:
                            verdicts.sort(key=lambda v: priority.get(
                                getattr(v, "technique", None), len(priority)))
                        if identity.attempted:
                            verdicts = [v for v in verdicts
                                        if _verdict_key(v) not in identity.attempted]
                        composed = (False if active_cfg.retain_access else
                                    _run_composed_paths(
                                        ctx, active_cfg, fence, admission, goal, params,
                                        verdicts, store, frontier, visited, event, path,
                                        ctx_holder, identity, approve))
                        if composed is True:
                            goal_reached = True
                            status = "goal_reached"
                            break
                        if composed == "pivoted":
                            continue
                        ctx_holder[0] = ctx
                        goal_reached = _run_identity_hops(
                            ctx, active_cfg, fence, admission, goal, params,
                            verdicts, store, frontier, visited, event, path,
                            identity, approve)
                        if goal_reached:
                            status = "goal_reached"
                            break
                except _LoopHalt as halt:
                    status = halt.code
                    goal_reached = halt.code == "goal_reached"
                    break
                except Exception:
                    # Forgiving by default: a single unresolvable identity (bad
                    # re-scope / discovery error) is audited and SKIPPED -- it
                    # never aborts the whole engagement and never leaks a reason.
                    event("identity_skipped", in_scope=None)
                    continue
    except PlanStopped as stopped:
        status = stopped.code
    except CredentialScopeError:
        status = "start_credential_unavailable"
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception:
        # Never retain exception messages anywhere public.
        status = "execution_failed"
    if audit_stream is None:
        open_audit()
    event(status)
    goal_status = "established" if goal_reached else "not_established"
    report = {"header": header, "events": events, "executed_path": path,
              "status": status, "goal_status": goal_status, "goal_reached": goal_reached}
    try:
        write({"status": status, "goal_status": goal_status,
               "goal_reached": goal_reached, "executed_path": path})
    finally:
        audit_stream.close()
    return report


class _LoopHalt(BaseException):
    """Unwind BOTH loop levels on a terminal event (goal reached / rollback halt /
    kill / budget). Carries the PUBLIC status code only."""
    def __init__(self, code):
        self.code = code


def _pop_frontier(frontier):
    """New identities first; machine accounts retain priority among them."""
    for i, identity in enumerate(frontier):
        if not identity.resume and identity.machine:
            return frontier.pop(i)
    for i, identity in enumerate(frontier):
        if not identity.resume:
            return frontier.pop(i)
    return frontier.pop(0)


def _verdict_key(verdict):
    """Runtime-only identity of a candidate, including its graph-bound object."""
    return (getattr(verdict, "technique", None), getattr(verdict, "host", None),
            json.dumps(getattr(verdict, "candidate_params", None) or {},
                       sort_keys=True, default=str),
            json.dumps(getattr(verdict, "entity", None) or {},
                       sort_keys=True, default=str))


def _enumerate_into_fence(ctx, admission, fence, enum_domains):
    """Materialize ``--scope-enumerate`` domains into the host fence via the fenced
    DC (same read + parse as the dry-run planner); fail-closed and secret-safe."""
    for domain in sorted(enum_domains):
        admission.check()
        res = probes._ldap_query(ctx, "(objectClass=computer)", ["dNSHostName"])
        admission.check()
        if res.returncode == 0 and not res.error and not res.timed_out:
            for line in (res.stdout or "").splitlines():
                if re.search(r"\[[-+*]\]", line):
                    continue
                match = re.search(r"\bdNSHostName(?:\s*[:=]\s*|\s+)(\S+)\s*$", line, re.I)
                host = host_name(match[1]) if match else None
                if host and host.endswith('.' + domain):
                    fence.enumerated_hosts.add(host)


def _rollback_status(ctx):
    """Return the lifecycle state of the just-executed hop's mutation."""
    artifact = getattr(ctx, "_last_artifact", None) or {}
    mutation = artifact.get("mutation") or {}
    applied = bool(mutation.get("applied"))
    verified = (mutation.get("rollback") or {}).get("verified") is True
    if not applied:
        return "not_applicable"
    if verified:
        return "verified"
    if ctx.config.retain_access and mutation.get("retained") is True:
        return "retained"
    return "dirty"


def _extend_frontier(collected, active_cfg, store, frontier, visited):
    """Persist recovered secrets and queue only named authentication identities."""
    try:
        store.upsert(collected)
    except Exception:
        pass
    queued = {identity.key for identity in frontier}
    for cap in collected:
        if not (isinstance(cap, Credential) and cap.secret and cap.principal
                and cap.auth_usable):
            continue
        domain = cap.domain or active_cfg.domain
        account = cap.principal
        if domain and account.casefold().endswith("@" + domain.casefold()):
            account = account[:-(len(domain) + 1)]
        elif "\\" in account and account.split("\\", 1)[0].casefold() == (domain or "").casefold():
            account = account.split("\\", 1)[1]
        key = (account.casefold(), (domain or "").casefold(), cap.secret_type,
               cap.auth_scope, cap.auth_host.casefold().rstrip("."),
               cap.auth_service.casefold())
        if key not in visited and key not in queued:
            # The same principal can have a password and a newly issued ticket.
            # Select the exact stored entry so the ticket can establish a new
            # frontier without an ambiguous principal selector.
            try:
                selector = str(next(i for i, entry in enumerate(store.load())
                                    if entry["principal"] == cap.principal
                                    and entry["domain"] == cap.domain
                                    and entry["secret_type"] == cap.secret_type
                                    and entry.get("auth_scope", "domain") == cap.auth_scope
                                    and entry.get("auth_host", "") == cap.auth_host
                                    and entry.get("auth_service", "") == cap.auth_service))
            except (StopIteration, OSError, ValueError, KeyError):
                continue
            frontier.append(_Identity(selector, account, domain,
                                      machine=bool(cap.is_machine),
                                      auth_kind=cap.secret_type,
                                      auth_scope=cap.auth_scope,
                                      auth_host=cap.auth_host,
                                      auth_service=cap.auth_service))
            queued.add(key)


def _persist_receipt(output_dir, hop_number, receipt):
    """Keep the public per-hop proof for independent scoring after an operator run."""
    if not isinstance(receipt, dict) or receipt.get("schema") != proof.PROOF_SCHEMA:
        return None
    technique = receipt.get("technique")
    if not isinstance(technique, str) or technique not in IMPLEMENTED:
        return None
    name = f"autopwn-{hop_number:03d}-{technique}.json"
    proof.write_receipt(receipt, Path(output_dir) / "receipts" / name)
    return f"receipts/{name}"


def _run_composed_paths(ctx, active_cfg, fence, admission, goal, params,
                        verdicts, store, frontier, visited, event, path, ctx_holder,
                        identity=None, approve=None):
    """Execute causal capability paths while keeping their rollback deferred.

    Each candidate is independently fenced and budgeted. A failed path may be
    followed by another only after every mutation was verifiably torn down.
    """
    bindings = {}
    verdict_keys = {}
    for verdict in verdicts:
        if not getattr(verdict, "eligible_for_autoexploit", False):
            continue
        technique = getattr(verdict, "technique", None)
        executor = get_executor(technique)
        if executor is None or not (executor.pre and executor.eff):
            continue
        finding = NormalizedFinding(source={}, finding_id="autopwn-chain-" + str(technique),
                                    host=getattr(verdict, "host", None), technique=technique,
                                    technique_class=executor.technique_class,
                                    entity=getattr(verdict, "entity", {}) or {})
        overrides = {**(params.get(technique) or {}),
                     **(getattr(verdict, "candidate_params", None) or {})}
        finding._overrides = overrides
        try:
            specs = executor.param_specs(ctx, finding)
            vals = {s.name: overrides.get(s.name, s.recommended) for s in specs}
            outside = [h for h in resolved_destinations(active_cfg, finding, specs, vals)
                       if not fence.contains(h)]
            if outside:
                for dest in outside:
                    event("skipped_out_of_scope", technique=technique,
                          target=host_name(dest), in_scope=False)
                continue
            resolve_params(specs, overrides)
        except Exception:
            continue
        bindings[executor] = finding
        verdict_keys[executor] = _verdict_key(verdict)
    if len(bindings) < 2:
        return False

    executed = []
    attempted = set(identity.attempted if identity is not None else ())
    declined = set()

    def before_edge(edge, edge_ctx, finding):
        overrides = finding._overrides
        specs = edge.param_specs(edge_ctx, finding)
        vals = {s.name: overrides.get(s.name, s.recommended) for s in specs}
        outside = [h for h in resolved_destinations(edge_ctx.config, finding, specs, vals)
                   if not fence.contains(h)]
        if outside:
            for dest in outside:
                event("skipped_out_of_scope", technique=edge.technique,
                      target=host_name(dest), in_scope=False)
            raise PlanStopped("out_of_scope")
        if approve is not None:
            decision = approve([{"technique": edge.technique,
                                 "target": finding.host,
                                 "mutating": _resolved_mutating(edge, edge_ctx, finding,
                                                                 finding._overrides),
                                 "effects": edge.eff}], display=False)
            if decision != "yes":
                declined.add(verdict_keys[edge])
                return decision
        admission.expand()
        ctx_holder[0] = edge_ctx
        executed.append((edge, finding))
        event("executed_hop", technique=edge.technique, target=finding.host, in_scope=True)

    def before_teardown(edge, edge_ctx):
        ctx_holder[0] = edge_ctx

    engine = ChainEngine(list(bindings), goal=goal,
                         allow_destructive=active_cfg.allow_destructive,
                         before_edge=before_edge, before_teardown=before_teardown)
    candidates = [candidate for candidate in engine.search(ctx, bindings.get)
                  if 1 < len(candidate) <= admission.max_hops - admission.expansions]
    for candidate in candidates:
        admission.check()
        if any(verdict_keys[edge] in declined for edge in candidate):
            continue
        if approve is not None:
            approve([
                {"technique": edge.technique, "target": bindings[edge].host,
                 "mutating": _resolved_mutating(edge, ctx, bindings[edge],
                                                 bindings[edge]._overrides), "effects": edge.eff}
                for edge in candidate], prompt=False)
        executed.clear()
        collected = []
        chain_ctx = replace(ctx, output_dir=ctx.output_dir / ("autopwn-chain-" + uuid.uuid4().hex))
        chain_ctx.on_capabilities = lambda caps: collected.extend(c for c in caps if c is not None)
        try:
            report = engine.run(chain_ctx, bindings.get, candidate_paths=[candidate])
        except BaseException as exc:             # teardown was drained inside ChainEngine
            if executed:
                edge, finding = executed[-1]
                event("hop_interrupted", technique=edge.technique, target=finding.host,
                      rollback=("dirty" if engine.last_interruption_clean is False else "unknown"))
            if engine.last_interruption_clean is False:
                event("rollback_dirty_halt", rollback="dirty", in_scope=True)
                raise _LoopHalt("rollback_halt")
            raise _LoopHalt(exc.code if isinstance(exc, PlanStopped) else
                            "interrupted" if isinstance(exc, KeyboardInterrupt) else "execution_failed")
        for (edge, finding), receipt in zip(executed, report.receipts):
            mutation = receipt.get("mutation") or {}
            applied = bool(mutation.get("applied"))
            rollback = ("not_applicable" if not applied else
                        "verified" if (mutation.get("rollback") or {}).get("verified") else "dirty")
            complete = bool(receipt.get("complete"))
            entry = {"technique": edge.technique, "target": finding.host,
                         "principal": active_cfg.username or "", "mutating": bool(edge.mutating),
                         "rollback": rollback, "complete": complete,
                         "reached_goal": report.reached and report.clean
                         and goal in edge.eff and complete}
            receipt_ref = _persist_receipt(ctx.output_dir, len(path) + 1, receipt)
            if receipt_ref:
                entry["receipt"] = receipt_ref
            path.append(entry)
            event("hop_result", technique=edge.technique, target=finding.host,
                  rollback=rollback, in_scope=True)
        if not report.clean:
            event("rollback_dirty_halt", rollback="dirty", in_scope=True)
            raise _LoopHalt("rollback_halt")
        if report.note == "operator_stopped":
            raise _LoopHalt("operator_stopped")
        attempted.update(verdict_keys[edge] for edge, _ in executed)
        attempted.update(declined)
        if identity is not None:
            identity.attempted = frozenset(attempted)
        before = len(frontier)
        completed_sources = {edge.technique for (edge, _), receipt in
                             zip(executed, report.receipts) if receipt.get("complete")}
        _extend_frontier(
            [cap for cap in collected
             if getattr(cap, "source_technique", None) in completed_sources],
            active_cfg, store, frontier, visited)
        if report.note == "operator_skipped":
            if len(frontier) > before:
                if identity is not None:
                    frontier.append(replace(identity, resume=True,
                                            attempted=frozenset(attempted)))
                return "pivoted"
            continue
        if report.reached:
            edge, finding = executed[-1]
            event("goal_reached", technique=edge.technique, target=finding.host, in_scope=True)
            return True
        if len(frontier) > before:
            # A clean composed attempt can recover a credential even when its
            # terminal edge fails. Follow that identity before trying another
            # path or standalone hop with the old one.
            if identity is not None and any(
                    _verdict_key(v) not in attempted and
                    getattr(v, "eligible_for_autoexploit", False)
                    for v in verdicts):
                frontier.append(replace(identity, resume=True,
                                        attempted=frozenset(attempted)))
            return "pivoted"
    return False


def _run_identity_hops(ctx, active_cfg, fence, admission, goal, params,
                       verdicts, store, frontier, visited, event, path,
                       identity=None, approve=None):
    """Try eligible hops until a new identity or the terminal goal is gained.

    Returns True iff the goal was reached. Raises :class:`_LoopHalt` to stop the
    whole run on a dirty rollback, a kill/budget stop, or an interrupt mid-hop."""
    principal = active_cfg.username or ""
    attempted = set(identity.attempted if identity is not None else ())
    for index, verdict in enumerate(verdicts or []):
        admission.check()                              # kill/budget BEFORE each hop
        key = _verdict_key(verdict)
        if key in attempted:
            continue
        if not getattr(verdict, "eligible_for_autoexploit", False):
            continue
        technique = getattr(verdict, "technique", None)
        host = getattr(verdict, "host", None)
        executor = get_executor(technique)
        if executor is None:
            continue
        # Greedy toward the goal: a hop that GAINS a new identity or REACHES the goal.
        reaches_goal = goal in executor.eff
        if not (executor.can_gain_identity(ctx) or executor.can_refresh_identity(ctx)
                or reaches_goal):
            continue
        finding = NormalizedFinding(source={}, finding_id="autopwn-" + str(technique),
                                    host=host, technique=technique,
                                    technique_class=executor.technique_class,
                                    entity=getattr(verdict, "entity", {}) or {})
        overrides = {**(params.get(technique) or {}),
                     **(getattr(verdict, "candidate_params", None) or {})}
        mutating = _resolved_mutating(executor, ctx, finding, overrides)
        if active_cfg.retain_access and mutating and not executor.retention_supported:
            event("retention_unsupported", technique=technique, target=host,
                  in_scope=True)
            continue
        specs = executor.param_specs(ctx, finding)
        vals = {s.name: overrides.get(s.name, s.recommended) for s in specs}
        # Fence EVERY resolved destination at dispatch; out-of-fence -> never run.
        destinations = resolved_destinations(active_cfg, finding, specs, vals)
        outside = [h for h in destinations if not fence.contains(h)]
        if outside:
            for dest in outside:
                event("skipped_out_of_scope", technique=technique,
                      target=host_name(dest), in_scope=False)
            continue
        if approve is not None:
            decision = approve([{"technique": technique, "target": host,
                                 "mutating": mutating,
                                 "effects": executor.eff}])
            if decision == "stop":
                raise _LoopHalt("operator_stopped")
            if decision == "skip":
                attempted.add(key)
                continue
        admission.expand()                             # budget: count the hop
        attempted.add(key)
        event("executed_hop", technique=technique, target=host, in_scope=True)
        collected = []
        ctx.on_capabilities = lambda caps: collected.extend(c for c in caps if c is not None)
        try:
            receipt = executor.run(ctx, finding, overrides=overrides)
        except BaseException as exc:                   # noqa: BLE001 -- interrupt mid-hop
            # The hardened rollback already ran inside run(); inspect its result,
            # audit the rollback status, and HALT -- never advance on dirty state.
            rollback = _rollback_status(ctx)
            event("hop_interrupted", technique=technique, target=host,
                  rollback=rollback)
            raise _LoopHalt(exc.code if isinstance(exc, PlanStopped) else "interrupted")
        rollback = _rollback_status(ctx)
        complete = bool(receipt.get("complete"))
        if goal in states.CAPABILITY_BACKED_BASE_STATES:
            reaches_goal = reaches_goal and any(
                cap.state == goal and cap.value and
                (cap.secret or goal == states.S_DOMAIN_HASHES)
                for cap in collected)
        entry = {"technique": technique, "target": host, "principal": principal,
                     "mutating": mutating, "rollback": rollback,
                     "complete": complete, "reached_goal": reaches_goal and complete}
        receipt_ref = _persist_receipt(ctx.output_dir, len(path) + 1, receipt)
        if receipt_ref:
            entry["receipt"] = receipt_ref
        path.append(entry)
        event("hop_result", technique=technique, target=host, rollback=rollback,
              in_scope=True)
        # Advance ONLY on a verified rollback; a dirty mutation HALTS the loop.
        if rollback == "dirty":
            event("rollback_dirty_halt", technique=technique, target=host, rollback="dirty")
            raise _LoopHalt("rollback_halt")
        before = len(frontier)
        if complete:
            _extend_frontier(collected, active_cfg, store, frontier, visited)
        else:
            # A partial recovery may be worth operator review, but it cannot
            # autonomously authorize a new scan identity.
            try:
                store.upsert(collected)
            except Exception:
                pass
        if reaches_goal and complete:
            event("goal_reached", technique=technique, target=host, in_scope=True)
            return True
        if (complete and rollback == "retained" and identity is not None
                and executor.rescan_after_retained(ctx, receipt)):
            # The same principal can acquire new group rights without gaining
            # a new credential. Resume it with a fresh discovery pass, while
            # excluding the already attempted edge to prevent a repeat loop.
            frontier.append(replace(identity, resume=True,
                                    attempted=frozenset(attempted)))
            event("retained_identity_rescan", technique=technique, target=host,
                  in_scope=True)
            return False
        if len(frontier) > before:
            # Follow the newly gained identity before spending the next hop on
            # this one. Keep untried candidates as fallback if that path dies.
            if identity is not None and any(
                    _verdict_key(v) not in attempted and
                    getattr(v, "eligible_for_autoexploit", False)
                    for v in verdicts[index + 1:]):
                frontier.append(replace(identity, resume=True,
                                        attempted=frozenset(attempted)))
            return False
    return False

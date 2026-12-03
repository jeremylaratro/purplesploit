"""The operator-driven validation orchestrator: enum -> plan -> confirm -> execute -> score.

Implements the UX of claude-mem #66142:

1. The operator sets all inputs up front (:class:`ValidationConfig`).
2. :meth:`enumerate` drives aranum (``aranum run`` -> ``aranum report``) and
   parses ``findings.json`` into normalized, technique-mapped findings.
3. :meth:`plan` presents the discovered, validatable issues, each with a
   recommended-default parameter set the operator can override.
4. :meth:`confirm` asks the operator, per issue, whether to validate it (opt-in)
   and collects any parameter overrides.
5. :meth:`execute` runs the chosen executors; each emits an
   ``adlab.plan003.proof.v1`` receipt (with a verified rollback if mutating).
6. :meth:`score` hands the receipts to ad-lab-harness ``score_proof`` and reports
   proved / not-proved / inconclusive.

Enumeration and scoring are injected (:class:`AranumRunner`, :class:`ProofScorer`)
so the pipeline is testable without a lab or the harness on PATH, and so a
missing detection input or scorer degrades gracefully rather than crashing.
"""
from __future__ import annotations

import json
import math
import os
import signal
import subprocess
import sys
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .config import ValidationConfig
from .findings import NormalizedFinding, map_finding, validatable
from . import aranum_enum
from ..vendor.aranum import resource
from . import proof
from .probes import ProbeResult, run_probes
from .executors import (ExecutorContext, CommandRunner, SubprocessRunner,
                        AuthorizationProvider, AuthorizedLabProvider, ValidationPlan,
                        ProcessManager, SubprocessProcessManager,
                        DestructiveConfirmationProvider, InteractiveDestructiveConfirmer,
                        NonInteractiveDestructiveConfirmer,
                        get_executor, is_implemented)


# ------------------------------------------------------------------ enumeration
class AranumRunner(ABC):
    """Produces an aranum ``findings.json`` path for the configured target."""

    @abstractmethod
    def findings_path(self, config: ValidationConfig) -> Optional[Path]:
        ...


class CliAranumRunner(AranumRunner):
    """Drive aranum CLI enumeration, or both vendored passes for hybrid discovery.

    Legacy findings_json skips execution. In hybrid mode it reuses a prior
    first pass plus its sibling inventory, then executes the recursive pass.
    Every public failure is a fixed code; None is never a usable findings path.
    """

    def __init__(self, timeout: int = 1800):
        self.timeout = timeout
        self.reason = "aranum_not_started"

    @staticmethod
    def _auth(config):
        argv = ["--domain", config.domain, "--dc-ip", config.dc_ip]
        if config.username:
            argv += ["-u", config.username]
        if config.nt_hash:
            argv += ["-H", config.nt_hash]
        elif config.password is not None:
            argv += ["-p", config.password]  # PRIVATE, never a report/preview
        return argv

    def _invoke(self, argv, config, stage):
        """Bound the process AND its descendants; discard all tool text.

        A timed-out shell must not leave its recursive tools running. No raw
        exception (which can include argv/credentials) escapes this boundary.
        """
        if any(not math.isfinite(value) or value <= 0 for value in (self.timeout, config.tool_timeout_s)):
            raise aranum_enum.AranumFailure("aranum_invalid_timeout")
        timeout = min(self.timeout, config.tool_timeout_s)
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=timeout)
            raise aranum_enum.AranumFailure(f"aranum_{stage}_timeout") from None
        if rc != 0:
            raise aranum_enum.AranumFailure(f"aranum_{stage}_exit")

    def findings_path(self, config: ValidationConfig) -> Optional[Path]:
        """Return ONLY a validated file, or None plus a fixed reason code.

        Each invocation owns a fresh private directory, so old successful
        findings can never mask a failed run. --aranum resolves both scripts
        through the vendored resource resolver rather than an ambient CLI.
        """
        self.reason = "aranum_not_started"
        try:
            path = self._findings_path(config)
            aranum_enum.read_findings(path)
        except aranum_enum.AranumFailure as exc:
            self.reason = exc.args[0]
            return None
        except subprocess.TimeoutExpired:
            self.reason = "aranum_timeout"
            return None
        except Exception:
            self.reason = "aranum_error"
            return None
        self.reason = "aranum_complete"
        return path

    def _findings_path(self, config):
        if not config.aranum and config.findings_json is not None:
            return config.findings_json
        if config.nmap_input is None and config.findings_json is None:
            raise aranum_enum.AranumFailure("aranum_input_required")
        if not config.authorized:
            raise aranum_enum.AranumFailure("aranum_not_authorized")
        if config.aranum and (config.local_auth_host or config.service_auth_host
                              or config.use_kerberos_cache or (config.aes_key and not
                                                             (config.password or config.nt_hash))):
            raise aranum_enum.AranumFailure("aranum_auth_unsupported")
        root = config.output_dir / "enum"
        root.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="run-", dir=root))
        auth = self._auth(config)
        if config.aranum:
            auto_script = resource("aranumtoolkit", "network", "auto-enum.sh")
            iterative_script = resource("aranumtoolkit", "network", "iterative-enum.sh")
            report_script = resource("aranumtoolkit", "network", "report.py")
            if not all(p.is_file() for p in (auto_script, iterative_script, report_script)):
                raise aranum_enum.AranumFailure("aranum_resource_unavailable")
            report_argv = [sys.executable, str(report_script)]
        else:
            report_argv = [config.aranum_bin, "report", "-o"]
        if config.nmap_input is not None:
            first = out / "auto" if config.aranum else out
            first.mkdir(exist_ok=True)
            prefix = ["bash", str(auto_script)] if config.aranum else [config.aranum_bin, "run"]
            self._invoke(prefix + ["-i", str(config.nmap_input.resolve()), "-o", str(first.resolve())]
                         + auth, config, "auto")
            self._invoke(report_argv + [str(first.resolve())]
                         + (["--findings-only"] if config.aranum else []), config, "report")
            path = first / "findings.json"
        else:
            path = config.findings_json
            first = path.parent
        raw = aranum_enum.read_findings(path)
        if not config.aranum:
            return path
        # A supplied findings.json stands for an existing auto-enum first pass.
        # Never recover command lines/input paths from its untrusted metadata.
        inventory = aranum_enum.read_inventory(first / "inventory.json")
        iterative = out / "iterative"
        self._invoke(["bash", str(iterative_script), "--enum-output", str(first.resolve()),
                      "-o", str(iterative.resolve())] + auth, config, "iterative")
        iterative_inventory = aranum_enum.read_inventory(iterative / "inventory.json")
        view = out / "recursive-report"
        extra = aranum_enum.iterative_report_tree(iterative, view, iterative_inventory)
        self._invoke(report_argv + [str(view.resolve()), "--findings-only"], config, "iterative_report")
        raw += aranum_enum.read_findings(view / "findings.json") + extra
        (out / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
        path = out / "findings.json"
        path.write_text(json.dumps({"findings": raw}), encoding="utf-8")
        return path


# ------------------------------------------------------------------ scoring
class ProofScorer(ABC):
    """Scores a set of proof.v1 receipts -> proved/not-proved/inconclusive."""

    @abstractmethod
    def score(self, config: ValidationConfig, receipt_paths: list[Path],
              result_path: Path) -> dict:
        ...


class CliProofScorer(ProofScorer):
    """Invoke ad-lab-harness ``score_proof`` via ``config.score_proof_cmd``.

    Returns the parsed score-result JSON. When no scorer/truth is configured the
    orchestrator skips this and reports the raw receipts instead.
    """

    def score(self, config, receipt_paths, result_path) -> dict:
        if not config.score_proof_cmd or config.proof_truth is None:
            raise ValueError("score_proof_cmd and proof_truth must be configured")
        argv = list(config.score_proof_cmd) + ["--proof-truth", str(config.proof_truth)]
        for rp in receipt_paths:
            argv += ["--proof", str(rp)]
        argv += ["--result", str(result_path)]
        subprocess.run(argv, check=False, timeout=config.tool_timeout_s)
        return json.loads(Path(result_path).read_text(encoding="utf-8"))


# ------------------------------------------------------------------ confirmation
@dataclass
class Choice:
    """An operator's per-issue decision."""
    validate: bool
    overrides: dict[str, Any] = field(default_factory=dict)


class ConfirmationProvider(ABC):
    """Asks the operator whether to validate each planned issue and for overrides."""

    @abstractmethod
    def confirm(self, plan: ValidationPlan) -> Choice:
        ...


class AutoConfirm(ConfirmationProvider):
    """Accept every validatable plan with its recommended defaults (no prompt).

    For non-interactive runs (``config.auto_confirm``) and tests. By default it
    skips *unverified-recipe* plans and non-implemented (stub) techniques; pass
    ``include_unverified``/``include_stubs`` to force them.
    """

    def __init__(self, include_unverified: bool = False, include_stubs: bool = False):
        self.include_unverified = include_unverified
        self.include_stubs = include_stubs

    def confirm(self, plan: ValidationPlan) -> Choice:
        if not self.include_stubs and not is_implemented(plan.technique):
            return Choice(validate=False)
        if not self.include_unverified and not plan.verified_recipe:
            return Choice(validate=False)
        return Choice(validate=True)


class DeclineAll(ConfirmationProvider):
    def confirm(self, plan: ValidationPlan) -> Choice:
        return Choice(validate=False)


# ------------------------------------------------------------------ result record
@dataclass
class PlannedValidation:
    finding: NormalizedFinding
    executor: Any
    plan: ValidationPlan
    implemented: bool
    # ADR-002 D1 precondition-probe verdict (None if no probe registered for the
    # technique). A probe returning viable=False SKIPS the finding; viable=True and
    # unknown=True both proceed (unknown carries its reason into the plan).
    probe: Optional[ProbeResult] = None

    @property
    def skipped_by_probe(self) -> bool:
        """Skip ONLY on a CONFIDENT not-viable determination. An ``unknown`` result
        (the probe could not determine) NEVER skips -- even if a probe also set
        ``viable=False`` -- so the fail-safe does not depend on a probe honouring
        the "unknown implies viable" invariant (defence in depth)."""
        return (self.probe is not None
                and not self.probe.viable
                and not self.probe.unknown)


@dataclass
class ValidationOutcome:
    technique: str
    finding_id: str
    receipt_path: Optional[Path]
    receipt: dict
    overrides: dict[str, Any] = field(default_factory=dict)


# ------------------------------------------------------------------ orchestrator
class ValidationOrchestrator:
    def __init__(self, config: ValidationConfig, *,
                 runner: Optional[CommandRunner] = None,
                 authorizer: Optional[AuthorizationProvider] = None,
                 confirmer: Optional[ConfirmationProvider] = None,
                 aranum: Optional[AranumRunner] = None,
                 scorer: Optional[ProofScorer] = None,
                 proc_manager: Optional[ProcessManager] = None,
                 destructive_confirmer: Optional[DestructiveConfirmationProvider] = None):
        self.config = config
        self.runner = runner or SubprocessRunner(default_timeout=config.tool_timeout_s)
        self.authorizer = authorizer or AuthorizedLabProvider(config.authorized)
        self.confirmer = confirmer or (AutoConfirm() if config.auto_confirm else DeclineAll())
        self.aranum = aranum or CliAranumRunner()
        self.aranum_section = None
        self.scorer = scorer or CliProofScorer()
        # ADR-001 chassis extension: the shared background listener manager for
        # the listener-based executors (COERCION, NTLM-RELAY, UNCONSTRAINED-DELEG).
        self.proc_manager = proc_manager or SubprocessProcessManager()
        # T3: an INTERACTIVE run (not config.auto_confirm, the human-in-the-loop
        # default) always gets the press-yes prompt; a NON-INTERACTIVE run
        # (config.auto_confirm=True, e.g. CI/automation) gets the fail-closed,
        # explicit-flag-only path -- never a prompt that would hang forever.
        self.destructive_confirmer = destructive_confirmer or (
            NonInteractiveDestructiveConfirmer(allowed=config.allow_destructive)
            if config.auto_confirm else InteractiveDestructiveConfirmer())
        self.receipts_dir = config.output_dir / "receipts"
        self.context = ExecutorContext(config=config, runner=self.runner,
                                       authorizer=self.authorizer,
                                       output_dir=config.output_dir,
                                       proc_manager=self.proc_manager,
                                       destructive_confirmer=self.destructive_confirmer)

    # -- step 2 -----------------------------------------------------------
    def enumerate(self) -> list[NormalizedFinding]:
        """Run detection (or load a provided findings.json) -> mapped findings."""
        self._aranum_inventory = {}
        try:
            path = self.aranum.findings_path(self.config)
            if path is None:
                # Only trust codes from our runner, never injected runner text.
                reason = getattr(self.aranum, "reason", None)
                reason = reason if reason in aranum_enum.REASONS else "aranum_error"
                self.aranum_section = aranum_enum.section([], {}, [], self.config,
                                                        status="inconclusive", reason=reason)
                return []
            path = Path(path)
            raw = aranum_enum.read_findings(path)
            findings = [map_finding(row) for row in raw]
            if self.config.aranum:
                self._aranum_inventory = aranum_enum.read_inventory(path.parent / "inventory.json")
            self.aranum_section = aranum_enum.section(findings, self._aranum_inventory, [], self.config)
            return findings
        except aranum_enum.AranumFailure as exc:
            reason = exc.args[0]
        except Exception:
            reason = "aranum_error"
        self.aranum_section = aranum_enum.section([], {}, [], self.config,
                                                status="inconclusive", reason=reason)
        return []

    # -- step 3 (+ ADR-002 D1 precondition probing) -----------------------
    def plan(self, findings: list[NormalizedFinding]) -> list[PlannedValidation]:
        """Build a plan for every validatable finding that has a registered executor,
        and attach its non-destructive precondition-probe verdict (ADR-002 D1).

        Probes run concurrently and independently before planning is returned;
        ``confirm`` then skips any finding whose probe returned ``viable=False``.
        ``unknown=True`` and ``viable=True`` both proceed, and a technique with no
        registered probe proceeds exactly as before (no regression)."""
        candidates: list[tuple[NormalizedFinding, Any, ValidationPlan]] = []
        for finding in validatable(findings):
            executor = get_executor(finding.technique)
            if executor is None:
                continue
            try:
                vp = executor.plan(self.context, finding)
            except Exception:
                continue  # a plan failure must never abort the whole run
            candidates.append((finding, executor, vp))
        # Fan out the non-destructive probes concurrently (ADR-002 D1).
        probe_results = run_probes(self.context, [c[0] for c in candidates])
        return [PlannedValidation(
                    finding=finding, executor=executor, plan=vp,
                    implemented=is_implemented(finding.technique), probe=probe)
                for (finding, executor, vp), probe in zip(candidates, probe_results)]

    # -- step 4 -----------------------------------------------------------
    def confirm(self, plans: list[PlannedValidation]) -> list[tuple[PlannedValidation, Choice]]:
        """Ask the operator per issue; keep the ones opted-in to validate.

        A finding whose precondition probe returned ``viable=False`` is SKIPPED
        here (never offered, never executed) -- it is reported under ``skipped``.
        ``unknown``/``viable`` findings (and techniques with no probe) proceed."""
        chosen: list[tuple[PlannedValidation, Choice]] = []
        for pv in plans:
            if pv.skipped_by_probe:
                continue  # positive not-viable determination -> do not execute
            choice = self.confirmer.confirm(pv.plan)
            if choice.validate:
                chosen.append((pv, choice))
        return chosen

    # -- step 5 -----------------------------------------------------------
    def execute(self, chosen: list[tuple[PlannedValidation, Choice]]) -> list[ValidationOutcome]:
        """Run each chosen executor; write its proof.v1 receipt."""
        self.receipts_dir.mkdir(parents=True, exist_ok=True)
        outcomes: list[ValidationOutcome] = []
        for index, (pv, choice) in enumerate(chosen):
            receipt = pv.executor.run(self.context, pv.finding, choice.overrides)
            name = f"{index:02d}_{pv.finding.technique}_{pv.finding.finding_id or 'na'}.json"
            path = proof.write_receipt(receipt, self.receipts_dir / name)
            outcomes.append(ValidationOutcome(
                technique=pv.finding.technique, finding_id=pv.finding.finding_id,
                receipt_path=path, receipt=receipt, overrides=choice.overrides))
        return outcomes

    # -- step 6 -----------------------------------------------------------
    def score(self, outcomes: list[ValidationOutcome]) -> dict:
        """Score receipts via ad-lab-harness, or report receipts if no scorer set."""
        receipt_paths = [o.receipt_path for o in outcomes if o.receipt_path]
        if not (self.config.score_proof_cmd and self.config.proof_truth) or not receipt_paths:
            return {"scored": False, "reason": "no scorer/truth configured or no receipts",
                    "receipts": [str(p) for p in receipt_paths]}
        result_path = self.config.output_dir / "proof-score.json"
        try:
            result = self.scorer.score(self.config, receipt_paths, result_path)
        except Exception as exc:
            self.context._private_errors.append(str(exc))
            return {"scored": False, "reason": "scoring_error",
                    "receipts": [str(p) for p in receipt_paths]}
        return {"scored": True, "result_path": str(result_path), "result": result}

    # -- full pipeline ----------------------------------------------------
    def run(self) -> dict:
        """Run the whole pipeline and return an operator-facing report.

        ``planned`` lists the issues that proceed (probe viable/unknown or no
        probe), each annotated with its ``probe`` verdict so the operator sees any
        uncertainty an ``unknown`` probe carries. ``skipped`` lists the issues a
        precondition probe positively determined non-viable, each with the reason
        and evidence (ADR-002 D1, "explain every skip")."""
        findings = self.enumerate()
        plans = self.plan(findings)
        chosen = self.confirm(plans)
        outcomes = self.execute(chosen)
        score = self.score(outcomes)
        return {
            "config": self.config.redacted(),
            "findings_total": len(findings),
            "validatable": [f.summary() for f in validatable(findings)],
            "planned": [self._planned_entry(pv) for pv in plans
                        if not pv.skipped_by_probe],
            "skipped": [self._skip_entry(pv) for pv in plans if pv.skipped_by_probe],
            "executed": [{"technique": o.technique, "finding_id": o.finding_id,
                          "receipt": str(o.receipt_path),
                          "complete": o.receipt.get("complete"),
                          "terminal": bool(o.receipt.get("terminal_fact"))}
                         for o in outcomes],
            "score": score,
            "aranum_enumeration": self.aranum_section,
        }

    # -- capability discovery (probe-all + opt-in auto-exploit) -----------
    def discover(self, hosts, exploit: bool = False, allow_destructive: bool = False,
                 proposal_selector: Optional[str] = None,
                 cleanup_selector: Optional[str] = None,
                 params: Optional[dict[str, dict[str, str]]] = None,
                 bloodhound_source: Optional[str] = None,
                 bloodhound_rescan: bool = False,
                 scope_domain: Optional[str] = None) -> dict:
        """Probe EVERY technique from the operator's creds + scope and report viability;
        with ``exploit=True`` also auto-fire the ELIGIBLE set (see :mod:`discovery` for the
        safety gate). Discovery is read-only; only verified, viable, complete, non-mutating
        (unless ``allow_destructive``) techniques are auto-exploited."""
        from . import discovery
        params = dict(params or {})
        observed = []
        graph_status = "not_requested"
        if (proposal_selector and "ADCS-ESC1" not in params
                and not self.config.local_auth_host
                and not self.config.service_auth_host):
            from .adcs_inventory import run_inventory, esc1_candidates
            inventory = run_inventory(self.context, vulnerable_only=True)
            for index, candidate in enumerate(
                    esc1_candidates(inventory, hosts or [self.config.dc_ip])):
                observed.append(NormalizedFinding(
                    source={}, finding_id=f"discover-ADCS-ESC1-{index}",
                    host=candidate["host"], technique="ADCS-ESC1",
                    technique_class=get_executor("ADCS-ESC1").technique_class,
                    entity={}, _overrides=candidate["params"]))
        if (proposal_selector and not self.config.local_auth_host
                and not self.config.service_auth_host):
            from .ldap_candidates import (account_candidates, computer_candidates,
                                          constrained_delegation_candidates,
                                          rbcd_computer_candidates)
            for index, candidate in enumerate(account_candidates(
                    self.context, hosts or [self.config.dc_ip])):
                tech = candidate["technique"]
                if tech in params:
                    continue
                observed.append(NormalizedFinding(
                    source={}, finding_id=f"discover-{tech}-{index}",
                    host=candidate["host"], technique=tech,
                    technique_class=get_executor(tech).technique_class,
                    entity={"principal": candidate["params"]["principal"]},
                    _overrides=candidate["params"]))
            if "LAPS" not in params:
                for index, candidate in enumerate(computer_candidates(
                        self.context, hosts or [self.config.dc_ip])):
                    observed.append(NormalizedFinding(
                        source={}, finding_id=f"discover-LAPS-{index}",
                        host=candidate["host"], technique="LAPS",
                        technique_class=get_executor("LAPS").technique_class,
                        entity={"computer_name": candidate["params"]["computer_name"]},
                        _overrides=candidate["params"]))
            if "CONSTRAINED-DELEG-PT" not in params:
                for index, candidate in enumerate(constrained_delegation_candidates(
                        self.context, hosts or [self.config.dc_ip])):
                    observed.append(NormalizedFinding(
                        source={}, finding_id=f"discover-CONSTRAINED-DELEG-PT-{index}",
                        host=candidate["host"], technique="CONSTRAINED-DELEG-PT",
                        technique_class=get_executor("CONSTRAINED-DELEG-PT").technique_class,
                        entity={"host": candidate["host"], **candidate["params"]},
                        _overrides=candidate["params"]))
            if "RBCD" not in params:
                for index, candidate in enumerate(rbcd_computer_candidates(
                        self.context, hosts or [self.config.dc_ip])):
                    observed.append(NormalizedFinding(
                        source={}, finding_id=f"discover-RBCD-{index}",
                        host=candidate["host"], technique="RBCD",
                        technique_class=get_executor("RBCD").technique_class,
                        entity={"host": candidate["host"], **candidate["params"]},
                        _overrides=candidate["params"]))
        if proposal_selector and (bloodhound_source or bloodhound_rescan):
            graph_status = "unavailable"
            graph = None
            try:
                from .autopwn import ScopeFence
                if (not scope_domain or scope_domain.rstrip(".").casefold()
                        != self.config.domain.rstrip(".").casefold()
                        or self.config.local_auth_host or self.config.service_auth_host):
                    graph_status = "invalid_identity_or_scope"
                else:
                    fence = ScopeFence.parse(hosts=hosts or (), domains=[scope_domain])
                    if not fence.contains(self.config.dc_ip):
                        graph_status = "out_of_scope"
                    elif bloodhound_source:
                        from purplesploit.interop.bloodhound import import_bloodhound
                        graph = import_bloodhound(bloodhound_source)
                    else:
                        from .bloodhound_collect import collect_identity_graph
                        graph = collect_identity_graph(
                            self.config, self.runner, fence, self.config.tool_timeout_s)
            except Exception:
                graph = None
            if graph is not None:
                from .bloodhound_candidates import (acl_candidate_findings,
                                                     gpo_candidate_findings)
                observed.extend(acl_candidate_findings(
                    graph, self.config, hosts or (), params))
                observed.extend(gpo_candidate_findings(
                    graph, self.config, hosts or (), params))
                if "ADCS-ESC4" not in params:
                    from .adcs_candidates import project_esc4_verdicts
                    from .autopwn import Admission, PlanStopped
                    try:
                        esc4 = project_esc4_verdicts(
                            self.context, graph, self.config, fence, params,
                            Admission(max_time=max(60, self.config.tool_timeout_s * 2)),
                            require_auto=False)
                    except PlanStopped:
                        esc4 = []
                    for index, candidate in enumerate(esc4):
                        observed.append(NormalizedFinding(
                            source={}, finding_id=f"discover-ADCS-ESC4-{index}",
                            host=candidate.host, technique="ADCS-ESC4",
                            technique_class=get_executor("ADCS-ESC4").technique_class,
                            entity=candidate.entity,
                            _overrides=candidate.candidate_params))
                graph_status = "complete"
        cands = discovery.candidate_findings(
            self.config, hosts, **({"params": params} if params else {}))
        if observed:
            observed_hosts = {(item.host, item.technique) for item in observed}
            cands = [item for item in cands
                     if (item.host, item.technique) not in observed_hosts]
            cands.extend(observed)
        verdicts = discovery.build_verdicts(
            self.context, hosts, allow_destructive,
            **({"params": params} if params else {}),
            **({"candidates": cands} if observed else {}))
        outcomes: list[ValidationOutcome] = []
        if exploit:
            self.receipts_dir.mkdir(parents=True, exist_ok=True)
            for i, (finding, v) in enumerate(zip(cands, verdicts)):
                if not v.eligible_for_autoexploit:
                    continue
                executor = get_executor(finding.technique)
                receipt = executor.run(self.context, finding)
                name = f"disc_{i:02d}_{finding.technique}.json"
                path = proof.write_receipt(receipt, self.receipts_dir / name)
                outcomes.append(ValidationOutcome(
                    technique=finding.technique, finding_id=finding.finding_id,
                    receipt_path=path, receipt=receipt, overrides={}))
        score = self.score(outcomes) if outcomes else {"scored": False, "reason": "no auto-exploit"}
        from .proposals import offer
        proposals = (offer(self.context, verdicts, selector=proposal_selector,
                           cleanup_selector=cleanup_selector,
                           hosts=hosts, **({"params": params} if params else {}),
                           **({"findings": cands} if observed else {}))
                     if proposal_selector else [])
        if self.config.aranum:
            findings = self.enumerate()
            if self.aranum_section["status"] == "complete":
                self.aranum_section = aranum_enum.section(
                    findings, self._aranum_inventory, verdicts, self.config)
        return {
            "config": self.config.redacted(),
            "mode": "discover",
            "discovery": [v.to_dict() for v in verdicts],
            "proposals": proposals,
            "graph_status": graph_status,
            "summary": discovery.summarize(verdicts),
            "exploited": [{"technique": o.technique, "receipt": str(o.receipt_path),
                           "complete": o.receipt.get("complete"),
                           "terminal": bool(o.receipt.get("terminal_fact"))} for o in outcomes],
            "score": score,
            **({"aranum_enumeration": self.aranum_section} if self.config.aranum else {}),
        }

    # -- report helpers ---------------------------------------------------
    @staticmethod
    def _planned_entry(pv: PlannedValidation) -> dict:
        """The plan preview, annotated with the probe verdict (if any)."""
        entry = pv.plan.to_dict()
        if pv.probe is not None:
            entry["probe"] = pv.probe.to_dict()
        return entry

    @staticmethod
    def _skip_entry(pv: PlannedValidation) -> dict:
        """One entry for the run report's ``skipped`` list."""
        pr = pv.probe
        return {"technique": pv.finding.technique, "finding_id": pv.finding.finding_id,
                "reason": pr.reason if pr else "",
                "evidence": pr.evidence if pr else {}}

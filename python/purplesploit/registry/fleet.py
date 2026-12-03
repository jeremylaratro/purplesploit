"""Fleet privesc-audit engine (S7) -- the world-class search + signal extraction.

This module is the compute core behind the ``aranum/fleet-privesc`` capability
(:mod:`purplesploit.registry.adapters.fleet_privesc`). It never talks to a host
itself; it (1) expands a HOST SCOPE into an ordered host list, (2) fans a
per-host *auditor* out across the scope under a bounded worker pool with a
per-host deadline and a global wall-clock / host budget (one host's failure or
timeout is fail-closed for that host and NEVER aborts the fleet run), and
(3) folds the per-host CODED vectors into a de-noised, ranked cross-host signal
view so a 100+ host scope yields a short, prioritized list -- not 100x raw dumps.

SECRET-SAFETY: this module only ever consumes the CODED vector records
(``{vector_id, script, section, severity}``) that ``aranum/privesc-enum``
already proved secret-free. It never reads a host's raw evidence / stdout, so no
secret can ride into the aggregate by construction. The per-host private product
(which may hold secrets) is carried opaquely on :class:`HostOutcome.private` and
is the adapter's problem to keep out-of-band -- this module never puts it in any
ranked/aggregate structure.

The fan-out engine and the aggregator are pure/injectable: the auditor, the
monotonic clock, and the ranking strategy are all parameters, so the whole
engine is drivable offline and deterministically from unit tests with a fake
privesc-capability and a synthetic 100+ host fixture.
"""
from __future__ import annotations

import concurrent.futures as _cf
import hashlib
import ipaddress
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Sequence

# Safety ceiling on how many hosts a single scope may expand to, so a careless
# ``10.0.0.0/8`` folds to a coded error rather than an OOM. The adapter clamps
# the operator-facing host budget below this.
MAX_SCOPE_HOSTS = 65536


# ====================================================================== scope parsing
def _expand_entry(entry: str, acc: list[str], seen: set[str], max_hosts: int) -> None:
    """Expand one scope token into ``acc`` (order-preserving, de-duplicated).

    A token with a ``/`` is a CIDR and expands to its usable host addresses (a
    ``/32`` / ``/31`` yields the address(es) themselves); anything else is a
    single host/hostname token taken verbatim. ``# ...`` comments and blank
    tokens are ignored. Raises ``ValueError("scope_too_large")`` if the running
    total would exceed ``max_hosts``.
    """
    token = entry.split("#", 1)[0].strip()
    if not token:
        return
    if "/" in token:
        net = ipaddress.ip_network(token, strict=False)
        if net.num_addresses <= 2 and net.prefixlen >= (
                31 if net.version == 4 else 127):
            iterable = [net.network_address] if net.num_addresses == 1 else iter(net)
        else:
            iterable = net.hosts()        # LAZY generator -- never materialized
    else:
        iterable = (token,)
    # Enforce the ceiling PER ADDRESS so a huge CIDR (e.g. a /8) folds to a coded
    # error after ``max_hosts`` additions instead of expanding ~16.7M strings.
    for addr in iterable:
        h = str(addr)
        if h in seen:
            continue
        if len(acc) >= max_hosts:
            raise ValueError("scope_too_large")
        seen.add(h)
        acc.append(h)


def _read_hosts_file(path: str) -> list[str]:
    """Read a hosts file: whitespace/comma/newline separated, ``#`` comments stripped."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    tokens: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        for tok in line.replace(",", " ").split():
            tokens.append(tok)
    return tokens


def _gather(spec: Any, entries: list[str]) -> None:
    """Flatten a scope spec (str / list / dict) into raw entry tokens."""
    if spec is None:
        return
    if isinstance(spec, str):
        s = spec.strip()
        if s.startswith("@"):                      # @/path/to/hosts.txt
            entries.extend(_read_hosts_file(s[1:]))
        else:
            entries.extend(s.replace(",", " ").split())
        return
    if isinstance(spec, (list, tuple, set)):
        for item in spec:
            _gather(item, entries)
        return
    if isinstance(spec, dict):
        for key in ("hosts_file", "file"):
            if spec.get(key):
                entries.extend(_read_hosts_file(str(spec[key])))
        for key in ("hosts", "host", "cidr", "cidrs", "vlan", "vlans",
                    "targets", "target", "ip", "ips", "scope"):
            if key in spec and spec[key] is not None:
                _gather(spec[key], entries)
        return
    # unknown type -> stringify defensively
    entries.append(str(spec))


def parse_host_scope(spec: Any, *, max_hosts: int = MAX_SCOPE_HOSTS) -> list[str]:
    """Expand a host scope into an ordered, de-duplicated host list.

    Accepts a CIDR / VLAN-as-CIDR / comma-or-space host list / ``@file`` string,
    a list of any of those, or a dict with any of the keys ``hosts``, ``host``,
    ``cidr``/``cidrs``, ``vlan``/``vlans``, ``targets``/``target``, ``ip``/``ips``,
    ``hosts_file``/``file``, ``scope``. A VLAN is supplied as its CIDR or as an
    explicit host list -- there is no name->subnet resolution here. Raises
    ``ValueError`` on a malformed CIDR or an over-large scope.
    """
    entries: list[str] = []
    _gather(spec, entries)
    acc: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        _expand_entry(entry, acc, seen, max_hosts)
    return acc


# ====================================================================== per-host outcome
#: Statuses that mean the transport actually reached the host and produced a
#: (possibly partial) coded result. Everything else is a fail-closed non-audit.
AUDITED_STATUSES = frozenset({"complete", "incomplete"})


@dataclass
class HostOutcome:
    """One host's coded result inside a fleet run.

    ``vectors`` are CODED privesc vectors only (``{vector_id, script, section,
    severity}``). ``private`` carries the host's secret-bearing private product
    opaquely for the adapter to stash out-of-band -- this module never reads it
    into any aggregate.
    """
    host: str
    status: str
    os: str = "linux"
    vectors: tuple = ()
    error_code: Optional[str] = None
    private: Any = None

    @property
    def audited(self) -> bool:
        return self.status in AUDITED_STATUSES

    @property
    def affected(self) -> bool:
        return bool(self.vectors)


# ====================================================================== fan-out engine
@dataclass
class FleetRunStats:
    scope_size: int
    hosts_submitted: int
    halted: bool
    wall_elapsed: float
    concurrency_cap: int


def _safe_audit(auditor: Callable[[str], HostOutcome], host: str) -> HostOutcome:
    """Run one host audit, fail-closed: any exception -> coded inconclusive.

    A per-host failure must never propagate out of its worker and abort the
    fleet (the whole thesis of the engine), so the auditor is fully wrapped and
    a non-``HostOutcome`` return is itself coded.
    """
    try:
        outcome = auditor(host)
    except Exception:                                   # noqa: BLE001 - fail-closed
        return HostOutcome(host, "inconclusive", error_code="host_error")
    if not isinstance(outcome, HostOutcome):
        return HostOutcome(host, "inconclusive", error_code="bad_auditor_result")
    return outcome


def run_fleet(hosts: Sequence[str], auditor: Callable[[str], HostOutcome], *,
              concurrency: int, per_host_deadline: float, wall_budget: Optional[float],
              host_budget: Optional[int],
              clock: Callable[[], float] = time.monotonic,
              max_concurrency: int = 256) -> tuple[list[HostOutcome], FleetRunStats]:
    """Fan ``auditor`` out across ``hosts`` under bounded concurrency + budgets.

    * **Bounded concurrency** -- never more than ``concurrency`` audits run at
      once (gated BOTH by the pool size and by an explicit in-flight cap).
    * **Per-host deadline** -- a host still running after ``per_host_deadline``
      seconds is abandoned and coded ``per_host_timeout`` (its worker thread is
      left to the remote bounds; the fleet does not block on it).
    * **Global budget** -- ``host_budget`` caps how many hosts are attempted;
      ``wall_budget`` caps total seconds. When either trips, the run halts
      CLEANLY: hosts never started are coded ``budget_exhausted`` and the
      partial fleet result is returned (never an exception).

    Returns ``(outcomes, stats)`` with exactly one :class:`HostOutcome` per host
    in scope.
    """
    concurrency = max(1, min(int(concurrency), max_concurrency))
    scope = list(hosts)
    scope_size = len(scope)
    if host_budget is not None:
        attempt = scope[:max(0, int(host_budget))]
        overflow = scope[max(0, int(host_budget)):]
    else:
        attempt, overflow = scope, []

    outcomes: list[HostOutcome] = []
    queue = deque(attempt)
    in_flight: dict[Any, tuple[str, float]] = {}       # future -> (host, submit_time)
    start = clock()
    halted = False
    submitted = 0

    def _budget_spent() -> bool:
        return wall_budget is not None and (clock() - start) >= wall_budget

    executor = _cf.ThreadPoolExecutor(max_workers=concurrency)
    try:
        while queue or in_flight:
            # Top up the in-flight set up to the concurrency cap, unless the wall
            # budget is already spent (then stop scheduling new work).
            while queue and len(in_flight) < concurrency:
                if _budget_spent():
                    halted = True
                    break
                host = queue.popleft()
                fut = executor.submit(_safe_audit, auditor, host)
                in_flight[fut] = (host, clock())
                submitted += 1
            if not in_flight:
                break

            # Wait for the next completion, bounded by the soonest per-host
            # deadline and the remaining wall budget.
            now = clock()
            wait_timeout = min(per_host_deadline - (now - t)
                               for (_h, t) in in_flight.values())
            if wall_budget is not None:
                wait_timeout = min(wait_timeout, wall_budget - (now - start))
            wait_timeout = max(0.0, wait_timeout)
            done, _ = _cf.wait(list(in_flight), timeout=wait_timeout,
                               return_when=_cf.FIRST_COMPLETED)
            for fut in done:
                host, _t = in_flight.pop(fut)
                try:
                    outcomes.append(fut.result())
                except Exception:                       # noqa: BLE001 - fail-closed
                    outcomes.append(HostOutcome(host, "inconclusive",
                                                error_code="host_error"))

            # Expire per-host-deadline overruns (abandon the worker thread).
            now = clock()
            for fut in list(in_flight):
                host, t = in_flight[fut]
                if (now - t) >= per_host_deadline:
                    fut.cancel()
                    outcomes.append(HostOutcome(host, "inconclusive",
                                                error_code="per_host_timeout"))
                    in_flight.pop(fut)

            # Global wall budget: halt cleanly -- drain in-flight + queue as coded.
            if _budget_spent():
                halted = True
                for fut in list(in_flight):
                    host, _t = in_flight.pop(fut)
                    code = "budget_exhausted" if fut.cancel() else "per_host_timeout"
                    outcomes.append(HostOutcome(host, "inconclusive", error_code=code))
                while queue:
                    outcomes.append(HostOutcome(queue.popleft(), "inconclusive",
                                                error_code="budget_exhausted"))
                break
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    # Anything still queued (only possible on an early break) + the host-budget
    # overflow are fail-closed coded, so every scoped host has exactly one outcome.
    for host in list(queue):
        outcomes.append(HostOutcome(host, "inconclusive", error_code="budget_exhausted"))
    for host in overflow:
        outcomes.append(HostOutcome(host, "inconclusive", error_code="budget_exhausted"))

    stats = FleetRunStats(scope_size=scope_size, hosts_submitted=submitted,
                          halted=halted, wall_elapsed=clock() - start,
                          concurrency_cap=concurrency)
    return outcomes, stats


# ====================================================================== aggregator
# Exploitability tiers for the known read-only privesc subset scripts. These are
# coded, audited constants (NOT provider text) -- severity still dominates the
# ranking; exploitability only orders classes WITHIN a severity band.
_EXPLOIT_TIER_WEIGHT = {"direct": 3, "chain": 2, "recon": 1}
_SCRIPT_EXPLOITABILITY: dict[str, str] = {
    # linux
    "sudo-enum.sh": "direct",
    "suid-gtfobins.sh": "direct",
    "capabilities-enum.sh": "chain",
    "cron-enum.sh": "chain",
    "writable-files.sh": "chain",
    "host-posture.sh": "recon",
    # windows
    "Get-ADCSMisconfig.ps1": "direct",
    "Get-ServiceMisconfig.ps1": "direct",
    "Get-AlwaysInstallElevated.ps1": "direct",
    "Get-PrintNightmare.ps1": "direct",
    "Get-TokenPrivileges.ps1": "chain",
    "Get-ScheduledTasks.ps1": "chain",
    "Get-PetitPotamSignals.ps1": "chain",
    "Get-NamedPipes.ps1": "recon",
}
_SEVERITY_WEIGHT = {"critical": 3, "warn": 2, "info": 1}


def exploitability(script: str) -> str:
    """Audited exploitability tier for a subset script (unknown -> ``recon``)."""
    return _SCRIPT_EXPLOITABILITY.get(script, "recon")


def _class_id(os_name: str, script: str, section: str, severity: str) -> str:
    """Opaque, stable, non-reversible class id (encodes only coded fields)."""
    return hashlib.sha256(
        f"{os_name}|{script}|{section}|{severity}".encode("utf-8")).hexdigest()[:12]


@dataclass
class VectorClass:
    """One cross-host vector class: a de-duplicated ``(os, script, section,
    severity)`` signal with the hosts it affects and its total occurrences."""
    os: str
    script: str
    section: str
    severity: str
    affected_hosts: list = field(default_factory=list)   # ordered, distinct
    occurrences: int = 0

    @property
    def class_id(self) -> str:
        return _class_id(self.os, self.script, self.section, self.severity)

    @property
    def affected_host_count(self) -> int:
        return len(self.affected_hosts)

    @property
    def exploitability(self) -> str:
        return exploitability(self.script)


def cluster_vectors(outcomes: Sequence[HostOutcome]) -> dict[tuple, VectorClass]:
    """Collapse every host's coded vectors into cross-host vector classes.

    DEDUPE is two-level: within a host the same class counts the host ONCE toward
    ``affected_hosts`` (but every occurrence bumps ``occurrences``); across hosts
    the class is keyed by ``(os, script, section, severity)`` so the same signal
    on 100 hosts is a single class carrying an affected-host count of 100.
    """
    clusters: dict[tuple, VectorClass] = {}
    for oc in outcomes:
        seen_here: set[tuple] = set()
        for v in oc.vectors:
            if not isinstance(v, dict):
                continue
            key = (oc.os, v.get("script"), v.get("section"), v.get("severity"))
            vc = clusters.get(key)
            if vc is None:
                vc = VectorClass(os=oc.os, script=v.get("script"),
                                 section=v.get("section"), severity=v.get("severity"))
                clusters[key] = vc
            vc.occurrences += 1
            if key not in seen_here:
                seen_here.add(key)
                vc.affected_hosts.append(oc.host)
    return clusters


def default_rank_score(vc: VectorClass) -> tuple:
    """Default ranking key (sorted DESCENDING).

    Severity DOMINATES (a single ``critical`` outranks any volume of ``warn`` /
    ``info`` noise -- the de-noise guarantee), then exploitability, then breadth
    (affected-host count), then raw occurrences as a final tie-break. Returning a
    tuple makes the lexicographic precedence explicit and un-fudgeable.
    """
    return (
        _SEVERITY_WEIGHT.get(vc.severity, 0),
        _EXPLOIT_TIER_WEIGHT.get(vc.exploitability, 0),
        vc.affected_host_count,
        vc.occurrences,
    )


def scalar_score(vc: VectorClass) -> int:
    """A single monotone integer score for display (same precedence as the key)."""
    return (_SEVERITY_WEIGHT.get(vc.severity, 0) * 1_000_000
            + _EXPLOIT_TIER_WEIGHT.get(vc.exploitability, 0) * 10_000
            + min(vc.affected_host_count, 9_999))


def class_entry(vc: VectorClass, *, drilldown_hosts: int) -> dict:
    """Serialize one vector class to a coded, public-safe dict (capped drill-down)."""
    hosts = vc.affected_hosts[:max(0, drilldown_hosts)]
    return {
        "class_id": vc.class_id,
        "os": vc.os,
        "script": vc.script,
        "section": vc.section,
        "severity": vc.severity,
        "exploitability": vc.exploitability,
        "affected_host_count": vc.affected_host_count,
        "occurrences": vc.occurrences,
        "score": scalar_score(vc),
        "affected_hosts": hosts,                         # operator host ids (non-secret)
        "affected_hosts_overflow": max(0, vc.affected_host_count - len(hosts)),
    }


def rank_classes(clusters: dict[tuple, VectorClass], *,
                 rank_score: Callable[[VectorClass], Any] = default_rank_score
                 ) -> list[VectorClass]:
    """Return all vector classes ranked best-signal-first by ``rank_score``."""
    return sorted(clusters.values(), key=rank_score, reverse=True)


def build_signal(outcomes: Sequence[HostOutcome], *, top_n: int, drilldown_hosts: int,
                 rank_score: Callable[[VectorClass], Any] = default_rank_score) -> dict:
    """Fold per-host coded vectors into the de-noised, ranked operator signal view.

    Returns a dict with the capped, ranked ``signal`` (<= ``top_n`` classes, each
    with a capped ``affected_hosts`` drill-down), the FULL ranked ``classes`` list
    (for the registry-owned findings reference), and the aggregate counts. The
    output size is bounded by ``top_n``/``drilldown_hosts`` -- NOT by the scope
    size -- so a 100+ host fleet still yields a short, prioritized list.
    """
    clusters = cluster_vectors(outcomes)
    ranked = rank_classes(clusters, rank_score=rank_score)
    top = ranked[:max(0, top_n)]
    signal = [dict(class_entry(vc, drilldown_hosts=drilldown_hosts), rank=i)
              for i, vc in enumerate(top, start=1)]

    severity_counts = {"info": 0, "warn": 0, "critical": 0}
    for vc in ranked:
        severity_counts[vc.severity] = severity_counts.get(vc.severity, 0) + vc.occurrences

    return {
        "signal": signal,
        "classes": [class_entry(vc, drilldown_hosts=drilldown_hosts) for vc in ranked],
        "vector_classes_total": len(ranked),
        "signal_truncated": len(ranked) > len(top),
        "severity_counts": severity_counts,
    }

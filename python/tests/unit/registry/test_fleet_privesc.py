"""S7 -- fleet privesc-audit engine: fan-out, aggregation, de-noise, secrecy.

Proves the Goal-4 bar on synthetic >=100 host fixtures (a fake privesc-capability
and a fake nxc runner, so nothing touches a real host):

  * SCOPE: CIDR / VLAN-as-CIDR / host-list / @file expand to an ordered,
    de-duplicated host list; an over-large scope folds to a coded error.
  * FAN-OUT: bounded concurrency is never exceeded; one host's failure/timeout is
    isolated (coded inconclusive) and never aborts the fleet; the global
    wall-clock AND host-count budgets halt the run CLEANLY.
  * AGGREGATOR: coded vectors are de-duped + clustered by vector class + RANKED
    by severity/exploitability into a SHORT operator view (top-N classes +
    affected-host counts + a capped drill-down), never 100x raw per-host dumps.
  * RANKING GATE (RED under mutation): severity dominates, so a rare critical
    floats above an info flood -- a count-only ranker drowns it (the gate fails).
  * SECRECY: a sentinel in a host's private product is ABSENT from the fleet
    public envelope + the registry-owned findings.json, present only privately.
"""
from __future__ import annotations

import base64
import dataclasses
import json
from pathlib import Path
import re
import threading
import time
from types import SimpleNamespace

import pytest

from purplesploit.registry import (CapabilityRegistry, build_registry,
                                    FleetPrivescProvider, Runtime)
from purplesploit.registry.adapters import aranum as aranum_adapter
from purplesploit.registry.spec import InputValidationError, ReplayError
from purplesploit.registry import fleet
from purplesploit.core.session import ServiceManager, TargetManager
from purplesploit.services.broker import ExecutionBroker
from purplesploit.validation.executors.base import RunResult
from purplesploit.registry.fleet import (HostOutcome, run_fleet, parse_host_scope,
                                         build_signal, cluster_vectors,
                                         default_rank_score)

from .test_aranum_adapter import (FakeNxcRunner, _LINUX_OUTPUTS, SENTINEL_PRIVESC,
                                   NXC_AUTH_PW)

SENTINEL_FLEET = "S3NTINEL-FLEET-ev1dence-LEAKME"   # lives in a host private product


# ====================================================================== helpers
def _vec(script, section, severity):
    # a coded vector exactly as aranum/privesc-enum emits (opaque id + coded fields)
    return {"vector_id": "deadbeef0000", "script": script,
            "section": section, "severity": severity}


def _public_blob(result) -> str:
    return "\n".join([
        json.dumps(result.to_dict(), default=str),
        json.dumps(result.public, default=str),
        json.dumps(dataclasses.asdict(result), default=str),
        str(vars(result)),
    ])


def _max_list_len(obj) -> int:
    """Deepest list length anywhere in a nested structure (compactness probe)."""
    if isinstance(obj, list):
        return max([len(obj)] + [_max_list_len(x) for x in obj], default=len(obj))
    if isinstance(obj, dict):
        return max([0] + [_max_list_len(v) for v in obj.values()])
    return 0


# ====================================================================== scope parsing
def test_scope_cidr_expands_and_dedupes():
    hosts = parse_host_scope("10.0.0.0/24")
    assert len(hosts) == 254 and hosts[0] == "10.0.0.1" and hosts[-1] == "10.0.0.254"


def test_scope_host_list_and_dict_merge_dedupe_order():
    hosts = parse_host_scope({"cidr": "192.168.1.0/30",
                              "hosts": ["dc01", "dc01", "ws02"],
                              "vlan": "10.9.9.9/32"})
    # key order is hosts -> cidr -> vlan (see _gather); duplicates collapse.
    assert hosts == ["dc01", "ws02", "192.168.1.1", "192.168.1.2", "10.9.9.9"]


def test_scope_comma_space_string_and_32():
    assert parse_host_scope("a, b  c") == ["a", "b", "c"]
    assert parse_host_scope("10.0.0.5/32") == ["10.0.0.5"]


def test_scope_hosts_file_via_at_and_dict(tmp_path):
    f = tmp_path / "hosts.txt"
    f.write_text("10.0.0.1  10.0.0.2\n# a comment\n10.0.0.3, 10.0.0.1\n")
    assert parse_host_scope(f"@{f}") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert parse_host_scope({"hosts_file": str(f)}) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_scope_too_large_raises():
    with pytest.raises(ValueError):
        parse_host_scope("10.0.0.0/8", max_hosts=1000)


# ====================================================================== fan-out engine
def _tracking_auditor(spec_fn, *, record=None, sleep=0.0, raise_on=()):
    """A fake privesc-capability usable by BOTH run_fleet (1-arg) and the provider
    (4-arg). Records live concurrency and can sleep / raise to exercise bounds."""
    lock = threading.Lock()

    def auditor(host, *_a, **_k):
        if record is not None:
            with lock:
                record["cur"] += 1
                record["max"] = max(record["max"], record["cur"])
        try:
            if sleep:
                time.sleep(sleep)
            if host in raise_on:
                raise RuntimeError(f"audit blew up for {host}")
            status, os_name, vectors, private = spec_fn(host)
            return HostOutcome(host, status, os=os_name, vectors=tuple(vectors),
                               private=private)
        finally:
            if record is not None:
                with lock:
                    record["cur"] -= 1
    return auditor


def _one_info(host):
    return ("complete", "linux", [_vec("host-posture.sh", "preamble", "info")], None)


def test_concurrency_cap_is_respected():
    record = {"cur": 0, "max": 0}
    auditor = _tracking_auditor(_one_info, record=record, sleep=0.02)
    hosts = [f"h{i}" for i in range(50)]
    outcomes, stats = run_fleet(hosts, auditor, concurrency=4, per_host_deadline=10,
                                wall_budget=30, host_budget=1000)
    assert len(outcomes) == 50
    assert all(o.status == "complete" for o in outcomes)
    assert record["max"] <= 4                      # never exceeded the bounded pool
    assert record["max"] >= 2                       # ...but it DID run in parallel
    assert stats.concurrency_cap == 4


def test_per_host_failure_is_isolated():
    auditor = _tracking_auditor(_one_info, raise_on={"h3"})
    hosts = [f"h{i}" for i in range(6)]
    outcomes, _ = run_fleet(hosts, auditor, concurrency=6, per_host_deadline=10,
                            wall_budget=30, host_budget=1000)
    by_host = {o.host: o for o in outcomes}
    assert by_host["h3"].status == "inconclusive"
    assert by_host["h3"].error_code == "host_error"
    assert all(by_host[f"h{i}"].status == "complete" for i in range(6) if i != 3)


def test_per_host_deadline_times_out_one_host_only():
    def spec(host):
        if host == "slow":
            time.sleep(1.0)
        return _one_info(host)
    auditor = _tracking_auditor(spec)
    hosts = ["a", "b", "slow", "c", "d"]
    outcomes, _ = run_fleet(hosts, auditor, concurrency=5, per_host_deadline=0.3,
                            wall_budget=10, host_budget=1000)
    by_host = {o.host: o for o in outcomes}
    assert by_host["slow"].status == "inconclusive"
    assert by_host["slow"].error_code == "per_host_timeout"
    assert all(by_host[h].status == "complete" for h in ("a", "b", "c", "d"))


def test_global_wall_budget_halts_cleanly():
    auditor = _tracking_auditor(_one_info, sleep=0.05)
    hosts = [f"h{i}" for i in range(100)]
    outcomes, stats = run_fleet(hosts, auditor, concurrency=2, per_host_deadline=10,
                                wall_budget=0.25, host_budget=1000)
    assert len(outcomes) == 100                      # every scoped host accounted for
    done = [o for o in outcomes if o.status == "complete"]
    halted = [o for o in outcomes if o.error_code == "budget_exhausted"]
    assert stats.halted is True
    assert len(done) >= 1                            # some work got done
    assert len(halted) >= 1                          # ...and the budget stopped the rest
    assert len(done) + len([o for o in outcomes if o.status != "complete"]) == 100


def test_per_host_deadline_bounds_work_no_starvation_no_lingering(tmp_path):
    """HIGH-1 proving test. The per-host deadline is handed to the auditor, which
    BOUNDS ITS WORK (simulating the nxc subprocess being killed) and RETURNS
    within the deadline -- so at concurrency=1 a slow neighbor neither starves
    later hosts (each is still audited by its OWN auditor), nor makes run_fleet
    hang, nor leaves a worker thread alive after return."""
    invoked = set()
    inv_lock = threading.Lock()

    def honoring_auditor(host, deadline):
        with inv_lock:
            invoked.add(host)
        work = 10.0 if host == "h0" else 0.0            # h0 WOULD run 10s...
        sleep_for = min(work, max(0.0, deadline))        # ...but honors the deadline
        if sleep_for:
            time.sleep(sleep_for)
        timed_out = work > deadline
        return HostOutcome(host, "incomplete" if timed_out else "complete",
                           error_code="timeout" if timed_out else None)

    # idents of any fleet worker threads already alive (e.g. a prior test's
    # deliberately-stalled daemon) so we measure ONLY this call's leak, if any.
    before = {t.ident for t in threading.enumerate()
              if t.name.startswith("fleet-privesc")}
    hosts = ["h0", "h1", "h2", "h3"]
    t0 = time.monotonic()
    outcomes, stats = run_fleet(hosts, honoring_auditor, concurrency=1,
                                per_host_deadline=0.2, wall_budget=30, host_budget=100)
    elapsed = time.monotonic() - t0

    by = {o.host: o for o in outcomes}
    # NO STARVATION: every host's own auditor actually ran (old code starved h1..h3)
    assert invoked == set(hosts)
    # h0 is cut at the deadline by its OWN auditor (coded timeout), not abandoned
    assert by["h0"].status == "incomplete" and by["h0"].error_code == "timeout"
    assert all(by[h].status == "complete" for h in ("h1", "h2", "h3"))
    assert len(outcomes) == 4 and stats.hosts_submitted == 4
    # PROMPT: ~4 x 0.2s, nowhere near the 30s wall budget (old code could hang here)
    assert elapsed < 5.0
    # NO LINGERING: none of THIS call's worker threads outlive run_fleet
    time.sleep(0.05)
    new_leftover = [t for t in threading.enumerate()
                    if t.name.startswith("fleet-privesc") and t.ident not in before]
    assert new_leftover == []


def test_host_count_budget_halts_cleanly():
    auditor = _tracking_auditor(_one_info)
    hosts = [f"h{i}" for i in range(100)]
    outcomes, stats = run_fleet(hosts, auditor, concurrency=8, per_host_deadline=10,
                                wall_budget=30, host_budget=10)
    done = [o for o in outcomes if o.status == "complete"]
    halted = [o for o in outcomes if o.error_code == "budget_exhausted"]
    assert len(outcomes) == 100
    assert len(done) == 10 and len(halted) == 90
    assert stats.hosts_submitted == 10


# ====================================================================== aggregator
def test_cluster_dedupes_within_host_and_counts_hosts_across():
    # one host emits the SAME class 3x (dedupe to one affected-host, occ 3); a
    # second host emits it once -> affected_host_count 2, occurrences 4.
    outcomes = [
        HostOutcome("h1", "complete", os="linux", vectors=(
            _vec("sudo-enum.sh", "flags", "critical"),
            _vec("sudo-enum.sh", "flags", "critical"),
            _vec("sudo-enum.sh", "flags", "critical"))),
        HostOutcome("h2", "complete", os="linux", vectors=(
            _vec("sudo-enum.sh", "flags", "critical"),)),
    ]
    clusters = cluster_vectors(outcomes)
    assert len(clusters) == 1
    vc = next(iter(clusters.values()))
    assert vc.affected_host_count == 2 and vc.occurrences == 4
    assert vc.affected_hosts == ["h1", "h2"]


def test_exploitability_orders_within_same_severity():
    # same severity + same breadth: the 'direct' sudo class outranks the 'recon'
    # host-posture class purely on exploitability.
    outcomes = [HostOutcome("h1", "complete", os="linux", vectors=(
        _vec("sudo-enum.sh", "flags", "warn"),
        _vec("host-posture.sh", "preamble", "warn")))]
    agg = build_signal(outcomes, top_n=25, drilldown_hosts=20)
    assert agg["signal"][0]["script"] == "sudo-enum.sh"
    assert agg["signal"][0]["exploitability"] == "direct"
    assert agg["signal"][1]["exploitability"] == "recon"


def test_fleet_of_100_yields_compact_ranked_deduped_signal(tmp_path):
    # 120 hosts: every host carries 40 distinct info classes (the noise), and the
    # first 5 carry one critical sudo class (the signal).
    hosts = [f"h{i}" for i in range(120)]

    def spec(host):
        idx = int(host[1:])
        vectors = [_vec("host-posture.sh", f"sec{j}", "info") for j in range(40)]
        if idx < 5:
            vectors.append(_vec("sudo-enum.sh", "flags", "critical"))
        return ("complete", "linux", vectors, None)

    prov = FleetPrivescProvider(host_auditor=_tracking_auditor(spec))
    reg = CapabilityRegistry()
    reg.register(prov)
    result = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                         {"hosts": hosts}, {"username": "svc", "password": "pw"}
                         ).submit({"top_n": 25, "drilldown_hosts": 20,
                                   "concurrency": 16, "per_host_deadline": 30,
                                   "wall_budget": 60, "host_budget": 1000})
    pub = result.public
    assert result.status == "complete"
    assert pub["scope_size"] == 120 and pub["hosts_audited"] == 120
    assert pub["hosts_affected"] == 120
    # 41 distinct classes exist, but the operator view is SHORT + ranked + truncated.
    assert pub["vector_classes_total"] == 41
    assert len(pub["signal"]) == 25 and pub["signal_truncated"] is True
    # the rare critical (5 hosts) still ranks #1 above the 120-host info flood.
    assert pub["signal"][0]["severity"] == "critical"
    assert pub["signal"][0]["affected_host_count"] == 5
    # de-dupe: an info class affecting all 120 hosts is ONE entry with a capped
    # drill-down + an overflow count -- not 120 rows.
    info = pub["signal"][1]
    assert info["severity"] == "info" and info["affected_host_count"] == 120
    assert len(info["affected_hosts"]) == 20 and info["affected_hosts_overflow"] == 100
    # COMPACTNESS: no structure in the public envelope scales with the 120-host
    # scope; the biggest list is the top_n signal.
    assert _max_list_len(pub) <= 25 < pub["scope_size"]
    # the registry-owned findings.json is the coded drill-down (all 41 classes).
    doc = json.loads(open(pub["findings_ref"]).read())
    assert doc["schema"] == "aranum.fleet-privesc.v1"
    assert len(doc["classes"]) == 41


def test_findings_json_enumerates_all_affected_hosts_no_truncation(tmp_path):
    """HIGH-2 proving test. The PUBLIC view keeps its compact ``drilldown_hosts``
    cap (the de-noised operator view), but the registry-owned findings.json must
    enumerate EVERY affected host for a class -- even beyond the default host
    budget (1024) -- with no silent truncation."""
    n = 1100
    hosts = [f"10.0.{i // 256}.{i % 256}" for i in range(n)]

    def spec(host):
        return ("complete", "linux", [_vec("sudo-enum.sh", "flags", "critical")], None)

    prov = FleetPrivescProvider(host_auditor=_tracking_auditor(spec))
    reg = CapabilityRegistry()
    reg.register(prov)
    result = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                         {"hosts": hosts}, {"username": "svc"}
                         ).submit({"host_budget": 2000, "concurrency": 64,
                                   "drilldown_hosts": 20, "top_n": 10,
                                   "per_host_deadline": 30, "wall_budget": 120})
    pub = result.public
    assert pub["hosts_audited"] == n and pub["hosts_affected"] == n
    # PUBLIC stays compact: the single class's affected-host list is capped.
    top = pub["signal"][0]
    assert top["affected_host_count"] == n
    assert len(top["affected_hosts"]) == 20 and top["affected_hosts_overflow"] == n - 20
    # PRIVATE findings.json enumerates ALL n affected hosts for that class.
    doc = json.loads(open(pub["findings_ref"]).read())
    cls = doc["classes"][0]
    assert cls["affected_host_count"] == n
    assert len(cls["affected_hosts"]) == n and cls["affected_hosts_overflow"] == 0
    assert set(cls["affected_hosts"]) == set(hosts)


# ============================================= RANKING GATE: RED under mutation
def test_ranking_gate_is_red_under_a_signal_drowning_mutation(tmp_path):
    """Severity must DOMINATE so a rare critical is never buried under an info
    flood. The same gate (``signal[0]`` is the critical) is GREEN under the real
    ranker and RED under a count-only ranker -- proving the ranking is the thing
    doing the de-noising, not an accident of the fixture."""
    hosts = [f"h{i}" for i in range(103)]

    def spec(host):
        idx = int(host[1:])
        if idx < 3:                                  # 3 hosts: the rare critical
            return ("complete", "linux",
                    [_vec("sudo-enum.sh", "flags", "critical")], None)
        return ("complete", "linux",                 # 100 hosts: the info flood
                [_vec("host-posture.sh", "preamble", "info")], None)

    def run(rank_score):
        prov = FleetPrivescProvider(host_auditor=_tracking_auditor(spec),
                                    rank_score=rank_score)
        reg = CapabilityRegistry()
        reg.register(prov)
        return reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                           {"hosts": hosts}, {"username": "svc"}
                           ).submit({"top_n": 10}).public

    # GREEN: the real ranker floats the critical to the top despite 100 vs 3.
    real = run(default_rank_score)
    assert real["signal"][0]["severity"] == "critical"
    assert real["signal"][0]["affected_host_count"] == 3

    # RED: a ranker that sorts purely by raw occurrence count drowns the signal --
    # the info flood (100) outranks the critical (3), so the gate above FAILS.
    drowned = run(lambda vc: vc.occurrences)
    assert drowned["signal"][0]["severity"] == "info"
    assert drowned["signal"][0]["affected_host_count"] == 100


# ====================================================================== secrecy (fleet)
def test_host_secret_absent_from_fleet_report_present_only_privately(tmp_path):
    # a sentinel lives ONLY in each host's private product; the coded vectors carry
    # no secret. The fleet aggregate is built from coded vectors, so the sentinel
    # must never reach the fleet public envelope or the registry-owned findings.json.
    hosts = [f"h{i}" for i in range(100)]

    def spec(host):
        return ("complete", "linux",
                [_vec("sudo-enum.sh", "flags", "critical")],
                {"raw_evidence": f"[!] secret={SENTINEL_FLEET}", "host": host})

    prov = FleetPrivescProvider(host_auditor=_tracking_auditor(spec))
    reg = CapabilityRegistry()
    reg.register(prov)
    result = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                         {"hosts": hosts}, {"username": "svc"}).submit({})

    assert SENTINEL_FLEET not in _public_blob(result)
    on_disk = open(result.public["findings_ref"]).read()
    assert SENTINEL_FLEET not in on_disk
    # non-vacuous: the sentinel IS reachable privately (per-host private retained).
    assert SENTINEL_FLEET in json.dumps(result.private, default=str)


def test_fleet_over_real_privesc_capability_is_secret_safe(tmp_path):
    # End-to-end over the REAL aranum/privesc-enum (S5) driven by a fake nxc runner
    # keyed off the host in argv. The privesc secret + nxc's own auth password live
    # in each host's PRIVATE product; neither may reach the fleet public report.
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider())            # default = real privesc fan-out
    rt = Runtime(command_runner=runner, output_dir=tmp_path)
    hosts = ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9"]
    result = reg.prepare("aranum/fleet-privesc", rt, {"hosts": hosts},
                         {"username": "svc", "password": "op-pw"}
                         ).submit({"privesc_os": "linux", "concurrency": 4})
    pub = result.public
    assert result.status == "complete"
    assert pub["scope_size"] == 5 and pub["hosts_audited"] == 5
    assert pub["hosts_affected"] == 5 and pub["signal"]                 # real vectors clustered
    # a real privesc vector class carries the coded fields only
    top = pub["signal"][0]
    assert set(top) >= {"class_id", "script", "section", "severity",
                        "affected_host_count", "exploitability", "rank"}
    # neither the evidence secret nor nxc's own auth password reaches the report
    assert SENTINEL_PRIVESC not in _public_blob(result)
    assert NXC_AUTH_PW not in _public_blob(result)
    assert SENTINEL_PRIVESC not in open(pub["findings_ref"]).read()
    # ...present only privately (via retained per-host private products)
    priv = json.dumps(result.private, default=str)
    assert SENTINEL_PRIVESC in priv and NXC_AUTH_PW in priv


def test_broker_managed_fleet_auto_selects_and_falls_back_per_host(tmp_path):
    targets = TargetManager()
    for host in ("linux01", "win01", "smb01", "unknown01"):
        targets.add({"type": "network", "ip": host, "name": host})
    services = ServiceManager()
    services.add_service("linux01", "ssh", 22)
    services.add_service("win01", "winrm", 5985)
    services.add_service("win01", "smb", 445)
    services.add_service("smb01", "smb", 445)
    framework = SimpleNamespace(
        session=SimpleNamespace(targets=targets, services=services), database=None,
    )

    class TransportRunner:
        def __init__(self):
            self.calls = []

        @staticmethod
        def _wrapper(command):
            match = re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d", command)
            return base64.b64decode(match.group(1)).decode() if match else command

        def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None,
                stdin=None):
            self.calls.append((list(argv), input_data))
            tool = Path(argv[0]).name
            if tool == "nxc":
                transport, host = argv[1], argv[2]
                # Prove auto fallback: advertised WinRM produces no framed audit,
                # so the same host proceeds to its advertised SMB service.
                if transport == "winrm" and host == "win01":
                    return RunResult(1, stderr="winrm unavailable")
                command = argv[-1]
            else:
                transport = "smbexec"
                host = argv[-1].rsplit("@", 1)[-1]
                command = input_data or ""
            if host == "unknown01":
                return RunResult(1, stderr="transport unavailable")
            wrapper = self._wrapper(command)
            nonce = (re.search(r"\$N='([0-9a-f]{24})'", wrapper)
                     or re.search(r"N=([0-9a-f]{24})", wrapper)).group(1)
            os_name = "linux" if "sudo-enum.sh" in wrapper else "windows"
            names = aranum_adapter._PRIVESC_SUBSET[os_name]
            lines = []
            emitted = 0
            for name in names:
                if name not in wrapper:
                    continue
                evidence = base64.b64encode(f"[+] {host} {name}".encode()).decode()
                lines.append(f"{nonce}|{name}|0|false|{evidence}")
                emitted += 1
            lines.append(f"{nonce}|__DONE__|{emitted}|false")
            return RunResult(0, stdout="\n".join(lines))

    runner = TransportRunner()
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider())

    class CapturingPolicy:
        enforce = True

        def __init__(self):
            self.targets = None

        def authorize(self, request, *, targets, reserve):
            self.targets = list(targets)
            assert request.targets == list(targets)
            return {"allowed": True, "reservation": "fleet-reservation"}

        def release(self, engagement_id, reservation):
            assert engagement_id == "eng-managed"
            assert reservation == "fleet-reservation"

    policy = CapturingPolicy()
    broker = ExecutionBroker(reg, policy=policy)
    result = broker.run(
        "aranum/fleet-privesc",
        Runtime(framework=framework, command_runner=runner, output_dir=tmp_path),
        credential_ref={"username": "stored-user", "password": "stored-password"},
        inputs={"concurrency": 1}, engagement_id="eng-managed",
        confirm_destructive=True,
    )

    assert result.status == "incomplete"  # unknown01 exhausts every live probe
    assert result.result.get("scope_size") == 4, result.to_dict()
    assert result.result["hosts_audited"] == 4
    assert policy.targets == ["linux01", "win01", "smb01", "unknown01"]
    doc = json.loads(Path(result.result["findings_ref"]).read_text())
    audits = {item["host"]: item for item in doc["host_audits"]}
    assert set(audits) == {"linux01", "win01", "smb01", "unknown01"}
    assert audits["linux01"]["transport"] == "ssh"
    assert audits["win01"]["transport"] == "smbexec"
    assert [item["transport"] for item in audits["win01"]["transport_attempts"]] == [
        "winrm", "smbexec"]
    assert audits["smb01"]["transport"] == "smbexec"
    assert audits["unknown01"]["error_code"] != "transport_unresolved"
    assert [item["transport"] for item in audits["unknown01"]["transport_attempts"]] == [
        "winrm", "smbexec", "ssh",
    ]
    assert all(audits[host]["checks"] for host in ("linux01", "win01", "smb01"))
    assert all(audits[host]["evidence_ref"] for host in ("linux01", "win01", "smb01"))
    # Stored credentials reached all real transport invocations, including the
    # actual Impacket SMBExec target grammar.
    assert any("stored-user" in call[0] and "stored-password" in call[0]
               for call in runner.calls)


# ====================================================================== provider contract
def test_empty_scope_is_inconclusive(tmp_path):
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider())
    result = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                         {"hosts": []}, {}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "empty_scope"


def test_oversized_scope_is_coded(tmp_path):
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider())
    result = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                         "10.0.0.0/8", {}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "scope_too_large"


def test_secret_params_suppressed_and_envelope_public_only(tmp_path):
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider())
    prepared = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                           {"hosts": ["h1"]},
                           {"username": "svc", "password": "s3cr3t-pw",
                            "nt_hash": "aad3b-hash"})
    blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults(), default=str)
    assert "s3cr3t-pw" not in blob and "aad3b-hash" not in blob
    pw = next(p for p in prepared.schema() if p.name == "password")
    assert pw.secret is True and pw.default is None and pw.resolved is True


def test_one_shot_replay_guard(tmp_path):
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider(host_auditor=_tracking_auditor(_one_info)))
    prepared = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                           {"hosts": ["h1"]}, {})
    prepared.submit({})
    with pytest.raises(ReplayError):
        prepared.submit({})


def test_unknown_input_rejected(tmp_path):
    reg = CapabilityRegistry()
    reg.register(FleetPrivescProvider())
    prepared = reg.prepare("aranum/fleet-privesc", Runtime(output_dir=tmp_path),
                           {"hosts": ["h1"]}, {})
    with pytest.raises(InputValidationError):
        prepared.submit({"not_a_param": 1})


def test_build_registry_include_fleet_registers_capability(tmp_path):
    from .test_aranum_adapter import make_framework
    fw = make_framework(tmp_path)
    reg = build_registry(framework=fw, discover=False, include_fleet=True)
    assert "aranum/fleet-privesc" in reg
    spec = reg.describe("aranum/fleet-privesc")
    assert spec.surface_kind == "aranum"
    assert spec.metadata["fans_out"] == "aranum/privesc-enum"
    # default build has no fleet surface (opt-in, unchanged S1 posture)
    reg0 = build_registry(framework=fw, discover=False)
    assert "aranum/fleet-privesc" not in reg0

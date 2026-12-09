"""FREEZE-GATE (b): two CONCURRENT module runs with distinct target/credential
refs must not cross-contaminate. A companion test proves that SHARING the global
session (the pre-fix behaviour) deterministically DOES contaminate -- so the
view-based isolation is necessary and the gate is non-vacuous."""
from __future__ import annotations

import json
import threading

import pytest

from purplesploit.registry import CapabilityRegistry, ReplayError
from purplesploit.registry.adapters import ModuleCapabilityAdapter

from ._helpers import make_framework, make_runtime, ContextEchoModule, SliceEnumModule
from purplesploit.core.session import Session


def test_concurrent_runs_do_not_cross_contaminate(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/ctx_echo", ContextEchoModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/ctx_echo", ContextEchoModule))
    rt = make_runtime(framework=fw)

    invocations = [
        ({"type": "network", "ip": "10.0.0.1", "name": "n1"}, {"username": "alice", "password": "pa"}),
        ({"type": "network", "ip": "10.0.0.2", "name": "n2"}, {"username": "bob", "password": "pb"}),
        ({"type": "network", "ip": "10.0.0.3", "name": "n3"}, {"username": "carol", "password": "pc"}),
        ({"type": "network", "ip": "10.0.0.4", "name": "n4"}, {"username": "dave", "password": "pd"}),
    ]
    barrier = threading.Barrier(len(invocations))
    results: dict[str, dict] = {}

    def worker(target, cred):
        prepared = reg.prepare("module/test/ctx_echo", rt, target, cred)
        barrier.wait()                 # maximise interleaving of the runs
        res = prepared.submit({})
        results[target["ip"]] = res.private["data"]

    threads = [threading.Thread(target=worker, args=inv) for inv in invocations]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Each run saw ONLY its own target + credential.
    for target, cred in invocations:
        seen = results[target["ip"]]
        assert seen["seen_rhost"] == target["ip"]
        assert seen["seen_user"] == cred["username"]
    # And the global framework session was never mutated by any run.
    assert fw.session.get_current_target() is None
    assert fw.session.get_current_credential() is None
    # The isolated views still feed one serialized global/DB result sink.
    assert len(fw.session.module_history) == len(invocations)
    db_history = fw.database.get_module_history(limit=len(invocations))
    assert len(db_history) == len(invocations)
    global_ids = {
        item["execution"]["request_id"] for item in fw.session.module_history
    }
    db_ids = {
        json.loads(item["results"])["execution"]["request_id"]
        for item in db_history
    }
    assert db_ids == global_ids


def test_shared_global_session_would_cross_contaminate():
    """Deterministic proof that a SHARED session leaks across concurrent runs.

    Two workers each set their own target 'current' on ONE shared Session, sync
    at a barrier, then read: both observe the last writer's target. This is the
    exact failure the per-invocation view prevents."""
    shared = Session()
    shared.targets.add({"type": "network", "ip": "10.0.0.1", "name": "n1"})
    shared.targets.add({"type": "network", "ip": "10.0.0.2", "name": "n2"})
    barrier = threading.Barrier(2)
    seen: dict[str, str] = {}
    write_done = threading.Barrier(2)

    def worker(ip):
        shared.targets.set_current(ip)   # each writes its own selection
        write_done.wait()                # ensure both writes land before any read
        barrier.wait()
        cur = shared.get_current_target()
        seen[ip] = cur["ip"] if cur else None

    t1 = threading.Thread(target=worker, args=("10.0.0.1",))
    t2 = threading.Thread(target=worker, args=("10.0.0.2",))
    t1.start(); t2.start(); t1.join(); t2.join()
    # Both readers see the SAME (last-written) target -> contamination.
    assert len(set(seen.values())) == 1


# -- HIGH-3: one-shot lifecycle --------------------------------------------------
def _prepared(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule))
    return reg.prepare("module/test/slice_enum", make_runtime(framework=fw))


def test_sequential_replay_raises(tmp_path):
    prepared = _prepared(tmp_path)
    first = prepared.submit({"RHOST": "10.0.0.1"})
    assert first.status == "success"
    with pytest.raises(ReplayError):
        prepared.submit({"RHOST": "10.0.0.1"})


def test_concurrent_replay_claims_exactly_once(tmp_path):
    prepared = _prepared(tmp_path)
    barrier = threading.Barrier(6)
    outcomes = {"ok": 0, "replay": 0}
    lock = threading.Lock()

    def worker():
        barrier.wait()
        try:
            prepared.submit({"RHOST": "10.0.0.1"})
            with lock:
                outcomes["ok"] += 1
        except ReplayError:
            with lock:
                outcomes["replay"] += 1

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes["ok"] == 1          # exactly one submit executed
    assert outcomes["replay"] == 5      # all others rejected

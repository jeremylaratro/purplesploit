"""Bounded TimeRoast acquisition and proof-gated credential handoff."""
from __future__ import annotations

import json
import socket
import struct
import threading
from pathlib import Path

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, Credential, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.inputs import finding_from_inputs, InputError
from purplesploit.validation.probes import get_probe
from purplesploit.validation.timeroast_ntp import roast_one


RID = 1001
HASH = f"{RID}:$sntp-ms${'a' * 32}${'b' * 96}"
SECRET = "private-timeroast-password"
HOST = "192.0.2.10"


def test_single_rid_protocol_accepts_only_the_requested_response():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def respond():
        query, address = server.recvfrom(512)
        assert len(query) == 68
        assert struct.unpack("<I", query[-20:-16])[0] == RID
        server.sendto(bytes(48) + struct.pack("<I", RID + 1) + bytes.fromhex("aa" * 16),
                      address)
        server.sendto(bytes(48) + struct.pack("<I", RID) + bytes.fromhex("aa" * 16),
                      address)
        server.close()

    thread = threading.Thread(target=respond)
    thread.start()
    try:
        row = roast_one("127.0.0.1", RID, timeout=1, port=server.getsockname()[1])
    finally:
        thread.join(timeout=2)
    assert row == f"{RID}:$sntp-ms${'aa' * 16}${'00' * 48}"


@pytest.mark.parametrize("rid,timeout", [(-1, 1), (2**31, 1), (RID, 0), (RID, 31)])
def test_single_rid_protocol_rejects_unbounded_inputs(rid, timeout):
    with pytest.raises(ValueError, match="invalid_timeroast_bound"):
        roast_one("127.0.0.1", rid, timeout=timeout)


class Runner:
    def __init__(self, *, hash_row=HASH, plaintext=SECRET, login=True):
        self.hash_row = hash_row
        self.plaintext = plaintext
        self.login = login
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append(list(argv))
        if "purplesploit.validation.timeroast_ntp" in argv:
            return RunResult(0 if self.hash_row else 1,
                             stdout=self.hash_row + "\n" if self.hash_row else "")
        if argv[0] == "hashcat" and "--show" in argv:
            return RunResult(0, stdout=self.plaintext + "\n" if self.plaintext else "")
        if argv[0] == "hashcat":
            return RunResult(0)
        if argv[0] == "nxc":
            return RunResult(0 if self.login else 1,
                             stdout="SMB 192.0.2.10 [+] LAB\\NODE$" if self.login else "[-]")
        raise AssertionError(argv)


def _setup(tmp_path, runner):
    cfg = ValidationConfig(domain="lab.example", dc_ip=HOST,
                           username="low", password="low-password")
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    edge = get_executor("TIMEROAST")
    finding = NormalizedFinding(source={}, finding_id="timeroast-test", host=HOST,
                                technique="TIMEROAST", technique_class="timeroast",
                                entity={"rid": RID, "principal": "NODE$"})
    return edge, ctx, finding


def test_crack_and_login_produce_named_credential_without_public_secret(tmp_path):
    runner = Runner()
    edge, ctx, finding = _setup(tmp_path, runner)
    result = edge.run_composable(ctx, finding)
    assert result.complete
    credentials = [cap for cap in result.capabilities if isinstance(cap, Credential)]
    assert len(credentials) == 1
    assert (credentials[0].principal, credentials[0].value,
            credentials[0].auth_usable) == ("NODE$", SECRET, True)
    public = json.dumps(result.receipt)
    assert SECRET not in public and HASH not in public
    assert [step["name"] for step in result.receipt["steps"]] == [
        "roast", "crack", "reauth"]
    assert result.receipt["terminal_fact"]["ok"] is True
    private_dir, = Path(tmp_path).glob(f"timeroast-{RID}-*")
    assert private_dir.stat().st_mode & 0o777 == 0o700
    assert (private_dir / "hash").stat().st_mode & 0o777 == 0o600
    assert (private_dir / "pot").stat().st_mode & 0o777 == 0o600
    assert runner.calls[-1][-2:] == ["-p", SECRET]


def test_raw_hash_alone_never_becomes_a_credential(tmp_path):
    runner = Runner(plaintext="")
    edge, ctx, finding = _setup(tmp_path, runner)
    result = edge.run_composable(ctx, finding)
    assert not result.complete
    assert not any(isinstance(cap, Credential) for cap in result.capabilities)
    assert HASH not in json.dumps(result.receipt)
    assert not any(call[0] == "nxc" for call in runner.calls)


def test_wrong_rid_response_is_rejected_before_crack(tmp_path):
    edge, ctx, finding = _setup(tmp_path, Runner(hash_row=HASH.replace("1001:", "1002:")))
    result = edge.run_composable(ctx, finding)
    assert not result.complete
    assert result.receipt["steps"] == [{"name": "roast", "ok": False}]
    assert not result.capabilities


def test_failed_login_keeps_the_receipt_incomplete(tmp_path):
    edge, ctx, finding = _setup(tmp_path, Runner(login=False))
    result = edge.run_composable(ctx, finding)
    assert not result.complete
    assert result.receipt["terminal_fact"]["ok"] is False
    assert SECRET not in json.dumps(result.receipt)


def test_mapped_rid_is_required_and_probe_does_not_claim_viability(tmp_path):
    edge, ctx, _ = _setup(tmp_path, Runner())
    with pytest.raises(InputError, match="missing_required_params"):
        finding_from_inputs(ctx, edge, target=HOST, params={"principal": "NODE$"})
    finding = finding_from_inputs(ctx, edge, target=HOST,
                                  params={"principal": "NODE$", "rid": RID})
    assert edge.plan(ctx, finding).params["rid"].value == RID
    verdict = get_probe("TIMEROAST").check(ctx, finding)
    assert verdict.unknown and not verdict.viable
    assert not edge.verified_recipe

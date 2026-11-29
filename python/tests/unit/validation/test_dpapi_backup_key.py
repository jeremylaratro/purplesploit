"""Domain DPAPI backup-key edge: real receipt contract, private product, and chaining."""
from __future__ import annotations

import json

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.engine import ChainEngine
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_CCACHE, CAP_DPAPI_KEY, AuthorizedLabProvider, Capability,
    ComposableResult, ExecutorContext, RunResult, ValidationExecutor,
)
from purplesploit.validation.executors.dpapi_backup_key import _material
from purplesploit.validation.findings import NormalizedFinding


PREFERRED = "ab" * 600
LEGACY = "cd" * 128
OUTPUT = ("Legacy key:\n0x" + LEGACY + "\n\nPreferred key:\n"
          "PRIVATEKEYBLOB:{" + PREFERRED + "}\n")
SECRET = "DO-NOT-PRINT-password-274"
HOST = "dc.lab.example"


class Runner:
    def __init__(self, result=None):
        self.result = result or RunResult(0, stdout=OUTPUT)
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append((list(argv), dict(env or {})))
        return self.result


def ctx(tmp_path, runner=None, **config):
    opts = dict(domain="lab.example", dc_ip=HOST, username="da", password=SECRET,
                output_dir=tmp_path)
    opts.update(config)
    cfg = ValidationConfig(**opts)
    return ExecutorContext(cfg, runner or Runner(), AuthorizedLabProvider(True), tmp_path)


def finding():
    return NormalizedFinding(source={}, finding_id="backup-key", host=HOST,
                             technique="DPAPI-BACKUP-KEY", technique_class="dpapi", entity={})


def test_retrieval_receipt_is_secret_free_and_threads_key(tmp_path):
    runner = Runner()
    context = ctx(tmp_path, runner)
    executor = get_executor("DPAPI-BACKUP-KEY")
    result = executor.run_composable(context, finding())
    assert result.complete and result.receipt["terminal_fact"]["ok"]
    assert result.receipt["terminal_fact"]["preferred_present"] is True
    assert result.receipt["terminal_fact"]["legacy_present"] is True
    assert result.capabilities[0].state == states.S_DPAPI_BACKUP_KEY
    assert result.capabilities[0].channel == CAP_DPAPI_KEY
    assert result.capabilities[0].value == {"preferred": PREFERRED, "legacy": LEGACY}
    assert result.capabilities[0].secret
    public = json.dumps(result.receipt)
    assert all(value not in public for value in (PREFERRED, LEGACY, SECRET))
    assert runner.calls[0][0][0:2] == ["impacket-dpapi", "backupkeys"]


def test_no_banner_or_truncated_key_is_proof(tmp_path):
    assert _material("Preferred key:\nPRIVATEKEYBLOB:{" + "ab" * 12 + "}\n") == {}
    runner = Runner(RunResult(0, stdout="Preferred key:\n"))
    result = get_executor("DPAPI-BACKUP-KEY").run_composable(ctx(tmp_path, runner), finding())
    assert not result.complete and result.capabilities == []
    assert not result.receipt["terminal_fact"]["ok"]


def test_missing_auth_never_launches_tool(tmp_path):
    runner = Runner()
    receipt = get_executor("DPAPI-BACKUP-KEY").run(
        ctx(tmp_path, runner, username=None, password=None), finding())
    assert not receipt["complete"] and "missing_auth" in receipt["errors"]
    assert runner.calls == []


class Front(ValidationExecutor):
    technique = "FRONT"
    pre = frozenset({states.S0_USER_CREDS})
    eff = frozenset({states.DC_TGT})
    verified_recipe = True

    def param_specs(self, ctx, finding):
        return []

    def execute(self, ctx, finding, params):
        raise AssertionError("the composable seam is used")

    def run_composable(self, ctx, finding, overrides=None):
        return ComposableResult(
            receipt={"mutation": {"applied": False}, "complete": True}, complete=True,
            capabilities=[Capability(states.DC_TGT, CAP_CCACHE, "/tmp/private-dc.ccache",
                                     principal="dc01$")], executor=self)


def test_chain_threads_dc_ticket_into_backup_key_read(tmp_path):
    runner = Runner()
    context = ctx(tmp_path, runner, password=None)
    front = Front()
    backup = get_executor("DPAPI-BACKUP-KEY")
    engine = ChainEngine([front, backup], goal=states.S_DPAPI_BACKUP_KEY)
    binding = {
        front: NormalizedFinding(source={}, finding_id="front", host=HOST,
                                 technique="FRONT", technique_class="front", entity={}),
        backup: finding(),
    }
    report = engine.run(context, binding.get)
    assert report.reached and report.escalation and report.clean
    assert report.path == ["FRONT", "DPAPI-BACKUP-KEY"]
    argv, env = runner.calls[0]
    assert "-k" in argv and "-no-pass" in argv
    assert "lab.example/dc01$@dc.lab.example" in argv
    assert env["KRB5CCNAME"] == "/tmp/private-dc.ccache"
    assert PREFERRED not in json.dumps(report.to_dict())

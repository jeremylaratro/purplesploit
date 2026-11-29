"""Full-domain NTDS dump proof and typed credential handoff."""
from __future__ import annotations

import json

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_AES_KEY, CAP_NT_HASH, AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.inputs import finding_from_inputs


NT = "a1" * 16
NT2 = "b2" * 16
AES = "c3" * 32
OUTPUT = ("ESSOS\\Administrator:500:" + "0" * 32 + ":" + NT + ":::\n"
          "ESSOS\\krbtgt:502:" + "0" * 32 + ":" + NT2 + ":::\n"
          "ESSOS\\krbtgt:aes256-cts-hmac-sha1-96:" + AES + "\n")


class Runner:
    def __init__(self, result=None):
        self.result = result or RunResult(0, stdout=OUTPUT)
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append((list(argv), env))
        return self.result


def context(tmp_path, runner=None, **overrides):
    cfg = dict(domain="essos.local", dc_ip="dc03.essos.local", username="daenerys",
               password="private-password-274", output_dir=tmp_path)
    cfg.update(overrides)
    return ExecutorContext(ValidationConfig(**cfg), runner or Runner(),
                           AuthorizedLabProvider(True), tmp_path)


def finding():
    return NormalizedFinding(source={}, finding_id="ntds", host="dc03.essos.local",
                             technique="NTDS-DUMP", technique_class="domain_dump", entity={})


def test_full_dump_proof_and_private_credentials(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner)
    edge = get_executor("NTDS-DUMP")
    result = edge.run_composable(ctx, finding())
    assert result.complete
    fact = result.receipt["terminal_fact"]
    assert fact["kind"] == "replication_dump" and fact["ok"]
    assert fact["account_count"] == 2
    assert [c.state for c in result.capabilities[:2]] == [states.S_DOMAIN_HASHES, states.KRBTGT]
    assert result.capabilities[1].channel == CAP_AES_KEY
    credentials = [c for c in result.capabilities if c.channel == CAP_NT_HASH]
    assert {c.principal for c in credentials} == {"ESSOS\\Administrator", "ESSOS\\krbtgt"}
    assert all(c.secret for c in credentials)
    assert runner.calls[0][0][:2] == ["impacket-secretsdump", "-just-dc"]
    assert "-just-dc-user" not in runner.calls[0][0]
    public = json.dumps(result.receipt)
    assert not any(s in public for s in (NT, NT2, AES, "private-password-274"))


def test_single_account_or_failed_tool_never_proves_full_dump(tmp_path):
    first_line = OUTPUT.splitlines()[0] + "\n"
    for run in (RunResult(0, stdout=first_line), RunResult(1, stdout=OUTPUT)):
        result = get_executor("NTDS-DUMP").run_composable(context(tmp_path, Runner(run)), finding())
        assert not result.complete
        assert not result.receipt["terminal_fact"]["ok"]
        assert all(c.state != states.S_DOMAIN_HASHES for c in result.capabilities)


def test_threaded_ticket_and_standalone_binding(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner, password=None)
    ctx.input_caps = {"ccache": "/tmp/ephemeral.ccache", "principal": "dc03$"}
    ctx.env = {"KRB5CCNAME": "/tmp/ephemeral.ccache"}
    edge = get_executor("NTDS-DUMP")
    bound = finding_from_inputs(ctx, edge, target="dc03.essos.local")
    result = edge.run_composable(ctx, bound)
    assert result.complete
    argv, env = runner.calls[0]
    assert "-k" in argv and "-no-pass" in argv
    assert "essos.local/dc03$@dc03.essos.local" in argv
    assert env["KRB5CCNAME"] == "/tmp/ephemeral.ccache"

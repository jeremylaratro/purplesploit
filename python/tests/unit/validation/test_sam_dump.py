"""SAM extraction emits only host-scoped, verified credentials to a chain."""
import json
from dataclasses import replace
from pathlib import Path

from purplesploit.validation import states
from purplesploit.validation.autopwn import _extend_frontier
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.engine.chain_engine import ChainEngine
from purplesploit.validation.identity import credential_scope
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, Credential, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import POSTURE_PROBES, PROBE_REGISTRY


HOST = "192.0.2.23"
ADMIN_HASH = "ca" * 16
GUEST_HASH = "db" * 16
INPUT_HASH = "ef" * 16
SAM_OUTPUT = ("SMB  " + HOST + "  445  MEMBER  [+] LAB\\operator (Pwn3d!)\n"
              "SMB  " + HOST + "  445  MEMBER  [*] Dumping SAM hashes\n"
              "SMB  " + HOST + "  445  MEMBER  Administrator:500:" + "ad" * 16
              + ":" + ADMIN_HASH + ":::\n"
              "SMB  " + HOST + "  445  MEMBER  Guest:501:" + "ad" * 16
              + ":" + GUEST_HASH + ":::\n")
LOGIN_OUTPUT = "SMB  " + HOST + "  445  MEMBER  [+] MEMBER\\Administrator (Pwn3d!)\n"


class Runner:
    def __init__(self, sam=SAM_OUTPUT, login=LOGIN_OUTPUT):
        self.sam, self.login = sam, login
        self.calls = []
        self.nxc_paths = []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        if kwargs.get("env") and "NXC_PATH" in kwargs["env"]:
            nxc_path = kwargs["env"]["NXC_PATH"]
            assert Path(nxc_path).is_dir()
            Path(nxc_path, "secret.sam").write_text("transient secret")
            self.nxc_path = nxc_path
            self.nxc_paths.append(nxc_path)
        if "--sam" in argv:
            return RunResult(0, stdout=self.sam)
        return RunResult(0, stdout=self.login)


def context(tmp_path, runner=None, **overrides):
    opts = dict(domain="lab.example", dc_ip="192.0.2.10", username="operator",
                nt_hash=INPUT_HASH, output_dir=tmp_path,
                host_aliases={HOST: {"host_id": "MEMBER", "domain": "lab.example"}})
    opts.update(overrides)
    return ExecutorContext(ValidationConfig(**opts), runner or Runner(),
                           AuthorizedLabProvider(True), tmp_path)


def finding():
    return NormalizedFinding(source={}, finding_id="sam", host=HOST,
                             technique="SAM-DUMP", technique_class="credential_access",
                             entity={})


def test_sam_hashes_private_and_local_admin_bound_to_host(tmp_path):
    ctx = context(tmp_path)
    result = get_executor("SAM-DUMP").run_composable(ctx, finding())
    assert result.complete and result.receipt["terminal_fact"]["ok"]
    assert result.receipt["terminal_fact"]["local_admin_verified"]
    assert result.receipt["terminal_fact"]["account_count"] == 2
    public = json.dumps(result.receipt)
    assert all(value not in public for value in (ADMIN_HASH, GUEST_HASH, INPUT_HASH))
    by_state = {cap.state: cap for cap in result.capabilities}
    admin = by_state[states.cred_for("MEMBER\\Administrator")]
    guest = by_state[states.cred_for("MEMBER\\Guest")]
    assert admin.auth_usable and admin.domain == "MEMBER" and admin.value == ADMIN_HASH
    assert not guest.auth_usable
    assert by_state[states.local_admin_for(HOST)].value == ADMIN_HASH
    assert isinstance(by_state[states.local_admin_for(HOST)], Credential)
    assert by_state[states.local_admin_for(HOST)].auth_scope == "local"
    assert by_state[states.local_admin_for(HOST)].auth_host == HOST
    assert ctx.runner.calls[0][-1] == "--sam"
    assert not Path(ctx.runner.nxc_path).exists()
    assert len(ctx.runner.nxc_paths) == 2
    assert len(set(ctx.runner.nxc_paths)) == 1
    assert "--local-auth" in ctx.runner.calls[1]
    frontier = []
    store = CredentialStore(tmp_path / "private" / "creds.json")
    _extend_frontier(result.capabilities, ctx.config, store, frontier, set())
    assert [(identity.principal, identity.domain) for identity in frontier] == [
        ("Administrator", "MEMBER")]


def test_frontier_keeps_same_named_local_admins_on_distinct_hosts(tmp_path):
    ctx = context(tmp_path)
    result = get_executor("SAM-DUMP").run_composable(ctx, finding())
    local = next(cap for cap in result.capabilities
                 if cap.state == states.local_admin_for(HOST))
    other_host = "192.0.2.24"
    other = replace(local, state=states.local_admin_for(other_host),
                    auth_host=other_host)
    frontier = []
    _extend_frontier([local, other], ctx.config,
                     CredentialStore(tmp_path / "private" / "two-hosts.json"),
                     frontier, set())
    assert len(frontier) == 2
    assert {identity.auth_host for identity in frontier} == {HOST, other_host}
    assert len({identity.selector for identity in frontier}) == 2


def test_failed_or_unverified_sam_never_claims_admin(tmp_path):
    for sam, login in (("SMB [+] LAB\\operator (Pwn3d!)", LOGIN_OUTPUT),
                       (SAM_OUTPUT, "SMB [+] MEMBER\\Administrator")):
        result = get_executor("SAM-DUMP").run_composable(
            context(tmp_path, Runner(sam, login)), finding())
        assert states.local_admin_for(HOST) not in {c.state for c in result.capabilities}
        if sam != SAM_OUTPUT:
            assert not result.complete
        else:
            assert result.complete and not any(c.auth_usable for c in result.capabilities
                                               if hasattr(c, "auth_usable"))


def test_probe_checks_admin_without_sam_read(tmp_path):
    assert "SAM-DUMP" in POSTURE_PROBES
    ctx = context(tmp_path)
    probe = PROBE_REGISTRY["SAM-DUMP"]().check(ctx, finding())
    assert probe.viable and not probe.unknown
    assert len(ctx.runner.nxc_paths) == 1
    assert not Path(ctx.runner.nxc_paths[0]).exists()
    assert all("--sam" not in argv for argv in ctx.runner.calls)
    denied = PROBE_REGISTRY["SAM-DUMP"]().check(
        context(tmp_path, Runner(login="SMB [+] LAB\\operator")), finding())
    assert not denied.viable and not denied.unknown


def test_rescoped_local_credential_uses_local_auth(tmp_path):
    ctx = context(tmp_path, domain="MEMBER", username="Administrator")
    argv = get_executor("SAM-DUMP").read_argv(ctx, HOST, dump=True)
    assert "--local-auth" in argv and "-d" not in argv


def test_stored_local_credential_hands_off_to_sam_on_its_host(tmp_path):
    base = context(tmp_path).config
    store = CredentialStore.from_config(base)
    from purplesploit.validation.executors.base import Credential, CAP_PASSWORD
    store.upsert([Credential(
        state=states.cred_for("MEMBER\\Administrator"), channel=CAP_PASSWORD,
        value="fixture-secret", principal="MEMBER\\Administrator",
        domain="MEMBER", secret_type="password", source_technique="LAPS",
        auth_scope="local", auth_host=HOST)])
    assert store.list()[0]["auth_scope"] == "local"
    assert store.list()[0]["auth_host"] == HOST
    assert "value" not in store.list()[0]
    runner = Runner()
    with credential_scope(base, "0") as (active, _):
        assert active.domain == "lab.example"
        assert active.username == "Administrator"
        assert active.local_auth_realm == "MEMBER"
        result = get_executor("SAM-DUMP").run_composable(
            ExecutorContext(active, runner, AuthorizedLabProvider(True), tmp_path), finding())
    assert result.complete
    assert result.receipt["target"]["domain"] == "lab.example"
    assert runner.calls[0][:5] == ["nxc", "smb", HOST, "--local-auth", "-u"]
    assert "-d" not in runner.calls[0]
    assert "fixture-secret" not in json.dumps(result.receipt)


def test_local_credential_rejects_wrong_host_and_other_executor(tmp_path):
    base = context(tmp_path).config
    from purplesploit.validation.executors.base import Credential, CAP_PASSWORD
    CredentialStore.from_config(base).upsert([Credential(
        state=states.cred_for("MEMBER\\Administrator"), channel=CAP_PASSWORD,
        value="fixture-secret", principal="MEMBER\\Administrator",
        domain="MEMBER", secret_type="password", source_technique="LAPS",
        auth_scope="local", auth_host=HOST)])
    runner = Runner()
    with credential_scope(base, "0") as (active, _):
        ctx = ExecutorContext(active, runner, AuthorizedLabProvider(True), tmp_path)
        wrong = get_executor("SAM-DUMP").run_composable(
            ctx, finding(), {"target_host": "192.0.2.24"})
        assert not wrong.complete
        assert "local_credential_host_mismatch" in wrong.receipt["errors"]
        other = get_executor("GMSA-READ").run_composable(ctx, finding())
        assert not other.complete
        assert "local_credential_unsupported" in other.receipt["errors"]
    assert runner.calls == []


def test_pass_the_hash_threads_local_admin_into_sam(tmp_path):
    class ChainRunner(Runner):
        def run(self, argv, **kwargs):
            self.calls.append(list(argv))
            if "--sam" in argv:
                assert "--local-auth" in argv
                assert argv[argv.index("-H") + 1] == INPUT_HASH
                return RunResult(0, stdout=SAM_OUTPUT)
            if argv[argv.index("-H") + 1] == ADMIN_HASH:
                return RunResult(0, stdout=LOGIN_OUTPUT)
            return RunResult(0, stdout=("SMB " + HOST + " 445 MEMBER [+] "
                                        "MEMBER\\Administrator:" + INPUT_HASH + " (Pwn3d!)"))

    runner = ChainRunner()
    ctx = context(tmp_path, runner, username="MEMBER\\Administrator")
    edges = [get_executor("PASS-THE-HASH"), get_executor("SAM-DUMP")]
    report = ChainEngine(edges, seed={states.S_NT_HASH_CREDS},
                         goal=states.S_LOOTED_CREDS).run(
        ctx, lambda edge: NormalizedFinding(
            source={}, finding_id=edge.technique, host=HOST,
            technique=edge.technique, technique_class=edge.technique_class,
            entity={}))
    assert report.reached and report.clean
    assert report.path == ["PASS-THE-HASH", "SAM-DUMP"]
    assert "--local-auth" in runner.calls[1] and "--sam" in runner.calls[1]
    assert all(value not in json.dumps(report.to_dict())
               for value in (INPUT_HASH, ADMIN_HASH, GUEST_HASH))


def test_sam_rejects_threaded_local_admin_for_different_host(tmp_path):
    ctx = context(tmp_path)
    ctx.input_caps = {"local_auth_host": HOST, "nt_hash": INPUT_HASH,
                      "principal": "MEMBER\\Administrator"}
    wrong = NormalizedFinding(source={}, finding_id="wrong", host="192.0.2.24",
                              technique="SAM-DUMP", technique_class="credential_access",
                              entity={})
    result = get_executor("SAM-DUMP").run_composable(ctx, wrong)
    assert not result.complete
    assert "local_credential_host_mismatch" in result.receipt["errors"]
    assert not ctx.runner.calls

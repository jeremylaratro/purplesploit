"""A recovered SAM hash becomes a host-scoped, independently proved login."""
import json
from pathlib import Path

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.identity import credential_scope
from purplesploit.validation.engine.chain_engine import ChainEngine
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, Credential, ExecutorContext, RunResult, CAP_NT_HASH,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import PROBE_REGISTRY


HOST = "192.0.2.23"
HASH = "ab" * 16
SEED = "cd" * 16
SAM = (f"SMB {HOST} 445 MEMBER [*] Dumping SAM hashes\n"
       f"SMB {HOST} 445 MEMBER Administrator:500:{'ef' * 16}:{HASH}:::\n")
LOGIN = f"SMB {HOST} 445 MEMBER [+] MEMBER\\Administrator:{HASH} (Pwn3d!)\n"


class Runner:
    def __init__(self, login=LOGIN):
        self.login = login
        self.calls = []
        self.paths = []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        path = kwargs.get("env", {}).get("NXC_PATH")
        assert path and Path(path).is_dir()
        self.paths.append(path)
        Path(path, "transient-secret").write_text("private")
        return RunResult(0, stdout=SAM if "--sam" in argv else self.login)


def context(tmp_path, runner=None, **overrides):
    opts = dict(domain="lab.example", dc_ip="192.0.2.10", username="operator",
                nt_hash=SEED, output_dir=tmp_path,
                host_aliases={HOST: {"host_id": "MEMBER", "netbios": "MEMBER",
                                     "domain": "lab.example"}})
    opts.update(overrides)
    return ExecutorContext(ValidationConfig(**opts), runner or Runner(),
                           AuthorizedLabProvider(True), tmp_path)


def finding(technique="PASS-THE-HASH"):
    return NormalizedFinding(source={}, finding_id=technique, host=HOST,
                             technique=technique, technique_class="lateral_movement",
                             entity={})


def test_hash_login_requires_matching_principal_and_keeps_hash_private(tmp_path):
    ctx = context(tmp_path, username="MEMBER\\Administrator", nt_hash=HASH)
    result = get_executor("PASS-THE-HASH").run_composable(ctx, finding())
    assert result.complete and result.receipt["terminal_fact"]["local_admin"]
    assert HASH not in json.dumps(result.receipt)
    assert result.capabilities[0].state == states.local_admin_for(HOST)
    assert isinstance(result.capabilities[0], Credential)
    assert result.capabilities[0].auth_scope == "local"
    assert result.capabilities[0].auth_host == HOST
    assert result.capabilities[0].value == HASH
    assert "--local-auth" in ctx.runner.calls[0]
    assert len(ctx.runner.paths) == 1 and not Path(ctx.runner.paths[0]).exists()

    wrong = context(tmp_path, Runner(login=f"SMB {HOST} 445 MEMBER [+] OTHER\\Administrator:{HASH} (Pwn3d!)"),
                    username="MEMBER\\Administrator", nt_hash=HASH)
    failed = get_executor("PASS-THE-HASH").run_composable(wrong, finding())
    assert not failed.complete and not failed.capabilities


def test_sam_hash_threads_into_pass_the_hash_chain(tmp_path):
    ctx = context(tmp_path)
    sam = get_executor("SAM-DUMP")
    pth = get_executor("PASS-THE-HASH")
    result = sam.run_composable(ctx, finding("SAM-DUMP"))
    hash_cap = next(cap for cap in result.capabilities
                    if cap.state == states.S_NT_HASH_CREDS and cap.value == HASH)
    threaded = context(tmp_path / "threaded", username="operator", nt_hash=None)
    threaded.input_caps = {"nt_hash": hash_cap.value, "principal": hash_cap.principal}
    assert pth.run_composable(threaded, finding()).complete
    assert PROBE_REGISTRY["PASS-THE-HASH"]().check(
        context(tmp_path, username="MEMBER\\Administrator", nt_hash=HASH), finding()).viable
    assert not PROBE_REGISTRY["PASS-THE-HASH"]().check(
        context(tmp_path, nt_hash=None), finding()).viable

    chain_ctx = context(tmp_path / "chain")
    engine = ChainEngine([sam, pth], goal=states.local_admin_for(HOST))
    report = engine.run(chain_ctx, lambda edge: finding(edge.technique))
    assert report.reached and report.clean
    # SAM already made a fresh local-admin login; the planner stops at that
    # proved goal instead of adding a redundant PTH hop.
    assert report.path == ["SAM-DUMP"]
    assert HASH not in json.dumps(report.to_dict())
    assert any("--sam" in call for call in chain_ctx.runner.calls)
    assert any("--local-auth" in call and "-H" in call
               and "--sam" not in call for call in chain_ctx.runner.calls)


def test_stored_local_hash_reauthenticates_only_on_issuing_host(tmp_path):
    base = context(tmp_path).config
    CredentialStore.from_config(base).upsert([Credential(
        state=states.cred_for("MEMBER\\Administrator"), channel=CAP_NT_HASH,
        value=HASH, principal="MEMBER\\Administrator", domain="MEMBER",
        secret_type="nthash", source_technique="SAM-DUMP",
        auth_scope="local", auth_host=HOST)])
    runner = Runner()
    with credential_scope(base, "0") as (active, _):
        assert active.domain == "lab.example" and active.local_auth_realm == "MEMBER"
        ctx = ExecutorContext(active, runner, AuthorizedLabProvider(True), tmp_path)
        result = get_executor("PASS-THE-HASH").run_composable(ctx, finding())
        assert result.complete and result.receipt["terminal_fact"]["local_admin"]
        assert result.receipt["target"]["domain"] == "lab.example"
        assert "--local-auth" in runner.calls[0] and "-d" not in runner.calls[0]
        wrong = get_executor("PASS-THE-HASH").run_composable(
            ctx, finding(), {"target_host": "192.0.2.24"})
        assert not wrong.complete
        assert "local_credential_host_mismatch" in wrong.receipt["errors"]
    assert len(runner.calls) == 1


def test_domain_hash_admin_proof_keeps_domain_scope(tmp_path):
    domain_login = f"SMB {HOST} 445 MEMBER [+] lab.example\\da:{HASH} (Pwn3d!)"
    ctx = context(tmp_path, Runner(login=domain_login),
                  username="lab.example\\da", nt_hash=HASH)
    result = get_executor("PASS-THE-HASH").run_composable(ctx, finding())
    assert result.complete
    cap = result.capabilities[0]
    assert isinstance(cap, Credential) and cap.auth_scope == "domain"
    assert cap.auth_host == "" and cap.domain == "lab.example"
    assert "--local-auth" not in ctx.runner.calls[0]


def test_local_hash_accepts_observed_netbios_realm_for_fqdn_host(tmp_path):
    banner = f"SMB {HOST} 445 MEMBER [*] Windows (name:MEMBER) (domain:lab.example)\n"
    runner = Runner(login=banner + LOGIN)
    ctx = context(tmp_path, runner, username="member.lab.example\\Administrator",
                  nt_hash=HASH, local_auth_host=HOST,
                  local_auth_realm="member.lab.example")
    result = get_executor("PASS-THE-HASH").run_composable(ctx, finding())
    assert result.complete and result.receipt["terminal_fact"]["local_admin"]
    assert result.receipt["terminal_fact"]["impersonated"] == "MEMBER\\Administrator"
    assert result.receipt["target"]["principal"] == "MEMBER\\Administrator"
    assert result.capabilities[0].principal == "MEMBER\\Administrator"
    assert "--local-auth" in runner.calls[0]

    wrong_banner = Runner(login=banner.replace("name:MEMBER", "name:OTHER") + LOGIN)
    failed = get_executor("PASS-THE-HASH").run_composable(
        context(tmp_path, wrong_banner,
                username="member.lab.example\\Administrator", nt_hash=HASH,
                local_auth_host=HOST, local_auth_realm="member.lab.example"), finding())
    assert not failed.complete and not failed.capabilities

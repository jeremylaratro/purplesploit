"""Autopwn's scan -> credential -> rescan loop at two, three, and four hops.

The synthetic domain and identities are deliberately unrelated to GOAD. The
producer names are distinct because orchestration must use the credential
contract, not a special case for a particular technique pair.
"""
from __future__ import annotations

import json
import base64
import os
from itertools import permutations, product
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from purplesploit.validation import autopwn, cli, discovery, states
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import IMPLEMENTED, get_executor
from purplesploit.validation.executors.base import (
    CAP_PASSWORD, CAP_PFX, AuthorizedLabProvider, Credential, ExecutorContext, RunResult,
    SecretReveal, ValidationExecutor,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.recommend import resolve_params, ParamValidationError

from .test_autopwn import (DC, HOST, CRACKED, EXEC_SECRET, ExecRunner, Verdict,
                           _asrep_hook, exec_cfg)
from .test_t3_add_member import _PRECONDITION_SELFMEMBER


def test_every_implemented_technique_has_a_discovery_and_handoff_contract(tmp_path):
    from purplesploit.validation.probes import PROBE_REGISTRY

    # These prove posture/action but issue no reusable authentication or
    # control capability. ESC13's linked-group ticket is destroyed during
    # cleanup, so its account hash cannot authorize a successor hop.
    standalone = {"ADCS-ESC10", "ADCS-ESC10-ACCOUNT-REWRITE", "ADCS-ESC13",
                  "ADCS-ESC15-CLIENT-AUTH", "COERCION",
                  "GPO-ABUSE", "OPENSHARES-WRITE", "SIGNING-RELAY"}
    assert IMPLEMENTED <= PROBE_REGISTRY.keys()
    candidates = discovery.candidate_findings(exec_cfg(tmp_path), [DC])
    assert {finding.technique for finding in candidates} == IMPLEMENTED
    assert {name for name in IMPLEMENTED
            if not (autopwn.get_executor(name).recovers_credentials or
                    autopwn.get_executor(name).eff)} == standalone


@pytest.mark.parametrize("technique", sorted(
    name for name in IMPLEMENTED if get_executor(name).recovers_credentials))
def test_every_declared_recoverer_emits_the_same_typed_credential_contract(
        tmp_path, technique):
    """The generic engine can consume every declared producer's runtime type.

    Actual extraction and authentication predicates have their own executor
    tests. This gate pins the shared, named-secret handoff across the registry.
    """
    edge = get_executor(technique)
    cfg = exec_cfg(tmp_path)
    ctx = ExecutorContext(cfg, ExecRunner(), AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="contract", host=HOST, technique=technique,
        technique_class=edge.technique_class, entity={})
    principal = "LAB\\pivot"
    secret = "neutral-typed-handoff-secret"
    if technique == "CA-KEY-BACKUP":
        artifact = {"complete": True, "_ca_pfx_bytes": secret.encode()}
        params = {"ca_config": SimpleNamespace(value="CAHOST\\LAB-CA")}
    else:
        artifact = {"complete": False, "_verified_admin": "pivot",
                    "_verified": {principal.casefold()}, "_host": HOST,
                    "_reveal": [SecretReveal(technique, "password", principal, secret)]}
        params = {"victim": SimpleNamespace(value=principal)}
    credentials = [cap for cap in edge.produced(ctx, finding, params, artifact)
                   if isinstance(cap, Credential)]
    assert len(credentials) == 1
    cap = credentials[0]
    if technique == "CA-KEY-BACKUP":
        assert (cap.state, cap.channel, cap.principal, cap.secret_type,
                cap.source_technique, cap.auth_usable) == (
            states.S_CA_SIGNING_KEY, CAP_PFX, "LAB-CA", "pfx", technique, True)
        assert Path(cap.value).read_bytes() == secret.encode()
        return
    assert (cap.state, cap.channel, cap.principal, cap.value,
            cap.source_technique, cap.auth_usable) == (
        states.cred_for(principal), CAP_PASSWORD, principal, secret, technique, True)


def test_runtime_code_has_no_fixed_lab_targets():
    """Keep owned-lab names out of all shipped runtime source and descriptions."""
    import purplesploit.validation as validation

    root = Path(validation.__file__).parent.parent
    fixed = re.compile(
        r"192\.168\.56\.\d+|"
        r"\b(?:goad|essos|sevenkingdoms|winterfell|meereen|braavos|"
        r"pentos|castelblack|lannister|stark|targaryen|missandei|"
        r"srv0[1-9]|tywin|hodor)\b", re.I)
    offenders = []
    for path in root.rglob("*.py"):
        # Skip the verbatim-vendored third-party tree (purplesploit/vendor/*): its
        # content is governed upstream and copied byte-for-byte per VENDOR-SYNC.md
        # (aranum uses generic GoT-themed example hostnames). This audit is for
        # purplesploit's OWN runtime source; vendored code is covered by the
        # aranum wheel-safety gate instead.
        if "/vendor/" in str(path).replace("\\", "/"):
            continue
        if fixed.search(path.read_text(encoding="utf-8")):
            offenders.append(str(path.relative_to(root)))
    assert not offenders, offenders


@pytest.mark.parametrize("technique", ["ADCS-ESC1", "ADCS-ESC2", "ADCS-ESC3",
                                           "ADCS-ESC4", "ADCS-ESC9", "ADCS-ESC13"])
def test_adcs_lab_named_template_is_never_an_implicit_selector(tmp_path, technique):
    edge = get_executor(technique)
    cfg = exec_cfg(tmp_path)
    ctx = ExecutorContext(cfg, ExecRunner(), AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="unbound-template", host=HOST, technique=technique,
        technique_class=edge.technique_class, entity={})
    specs = edge.param_specs(ctx, finding)
    template = next(spec for spec in specs if spec.name == "template")
    assert not template.recommended
    with pytest.raises(ParamValidationError, match="template: a value is required"):
        resolve_params(specs)


class _CredentialHop(ValidationExecutor):
    recovers_credentials = True
    verified_recipe = True
    technique_class = "test_credential_hop"

    def __init__(self, index, source, target, source_secret, target_secret,
                 *, auth_usable=True, complete=True):
        self.technique = f"SYNTHETIC-HOP-{index}"
        self.source = source
        self.target = target
        self.source_secret = source_secret
        self.target_secret = target_secret
        self.auth_usable = auth_usable
        self.complete = complete
        # Identity pivots cross scan rounds. They are not a single ChainEngine
        # state path discovered from one identity's findings.
        self.pre = frozenset()
        self.eff = frozenset()
        self.mutating = False

    def param_specs(self, ctx, finding):
        return []

    def execute(self, ctx, finding, params):
        raise AssertionError("the test drives the public executor.run contract")

    def run(self, ctx, finding, overrides=None):
        assert ctx.config.username == self.source
        assert ctx.config.password == self.source_secret
        credential = Credential(
            state=states.cred_for(self.target), channel=CAP_PASSWORD,
            value=self.target_secret, principal=self.target, domain=ctx.config.domain,
            secret_type="password", source_technique=self.technique,
            auth_usable=self.auth_usable,
        )
        if ctx.on_capabilities is not None:
            ctx.on_capabilities([credential])
        return {"technique": self.technique, "complete": self.complete}


def _run_identity_chain(tmp_path, monkeypatch, depth, *, unusable_at=None,
                        incomplete_at=None, max_hops=None, review_answers=None):
    names = ["operator", "pivot_one", "pivot_two", "pivot_three"][:depth]
    secrets = {name: f"synthetic-secret-{index}-keep-private"
               for index, name in enumerate(names)}
    cfg = exec_cfg(tmp_path, username=names[0], password=secrets[names[0]])
    hops = [
        _CredentialHop(index, source, target, secrets[source], secrets[target],
                       auth_usable=index != unusable_at,
                       complete=index != incomplete_at)
        for index, (source, target) in enumerate(zip(names, names[1:]), start=1)
    ]
    by_name = {hop.technique: hop for hop in hops}
    real_get = autopwn.get_executor
    monkeypatch.setattr(autopwn, "get_executor",
                        lambda technique: by_name.get(technique) or real_get(technique))
    scanned = []

    def scan(ctx, hosts, **kwargs):
        principal = ctx.config.username
        assert ctx.config.password == secrets[principal]
        assert set(hosts) == {DC, HOST}
        scanned.append(principal)
        index = names.index(principal)
        if index < len(hops):
            return [Verdict(hops[index].technique, HOST)]
        return [Verdict("DCSYNC", DC)]

    monkeypatch.setattr(autopwn.discovery, "build_verdicts", scan)
    calls = []

    def tool(argv):
        if argv[0] == "impacket-secretsdump":
            calls.append(list(argv))
            assert argv[-1].split(":", 1)[0].endswith(f"/{names[-1]}")
            return RunResult(0, stdout=(
                "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                "0123456789abcdef0123456789abcdef:::"))
        # The real DCSync edge also resolves the domain name before replication.
        return RunResult(0)

    answers = iter(review_answers or [])
    report = autopwn.execute(
        cfg, scope=[f"{DC},{HOST}"], runner=ExecRunner(tool),
        dangerous=True, warn_fn=lambda message: None,
        max_hops=depth if max_hops is None else max_hops,
        review_hops=review_answers is not None,
        prompt_fn=lambda message: next(answers),
    )
    public = json.dumps(report) + "".join(
        path.read_text() for path in tmp_path.glob("autopwn-*.jsonl"))
    assert all(secret not in public for secret in secrets.values())
    return report, scanned, calls, hops, cfg


@pytest.mark.parametrize("depth", [2, 3, 4])
def test_each_gained_identity_is_rescanned_before_the_next_hop(
        tmp_path, monkeypatch, depth):
    report, scanned, calls, hops, cfg = _run_identity_chain(
        tmp_path, monkeypatch, depth)
    assert report["status"] == "goal_reached"
    assert report["goal_reached"] is True
    assert scanned == ["operator", "pivot_one", "pivot_two", "pivot_three"][:depth]
    assert [step["technique"] for step in report["executed_path"]] == [
        *(hop.technique for hop in hops), "DCSYNC"]
    assert [step["principal"] for step in report["executed_path"]] == scanned
    assert len(calls) == 1
    stored = CredentialStore.from_config(cfg).list()
    assert [entry["principal"] for entry in stored] == [*scanned[1:], "krbtgt"]


@pytest.mark.parametrize("depth", [2, 3, 4])
def test_reviewed_mode_approves_each_path_before_identity_rescan(
        tmp_path, monkeypatch, depth):
    report, scanned, calls, hops, _ = _run_identity_chain(
        tmp_path, monkeypatch, depth, review_answers=["yes"] * depth)
    assert report["status"] == "goal_reached"
    assert report["header"]["hop_approval"] == "per_hop"
    assert scanned == ["operator", "pivot_one", "pivot_two", "pivot_three"][:depth]
    assert [event["technique"] for event in report["events"]
            if event["outcome"] == "path_approved"] == [
        *(hop.technique for hop in hops), "DCSYNC"]
    assert len(calls) == 1


def test_reviewed_mode_can_stop_before_any_hop(tmp_path, monkeypatch):
    report, scanned, calls, _, cfg = _run_identity_chain(
        tmp_path, monkeypatch, 2, review_answers=["stop"])
    assert report["status"] == "operator_stopped"
    assert report["executed_path"] == []
    assert scanned == ["operator"]
    assert not calls
    assert CredentialStore.from_config(cfg).list() == []


def test_reviewed_mode_can_skip_a_candidate_without_execution(tmp_path, monkeypatch):
    report, scanned, calls, _, cfg = _run_identity_chain(
        tmp_path, monkeypatch, 2, review_answers=["skip"])
    assert report["status"] == "empty_frontier"
    assert report["executed_path"] == []
    assert scanned == ["operator"]
    assert not calls
    assert CredentialStore.from_config(cfg).list() == []
    assert any(event["outcome"] == "path_declined" for event in report["events"])


def test_unusable_credential_does_not_start_the_next_scan(tmp_path, monkeypatch):
    report, scanned, calls, hops, _ = _run_identity_chain(
        tmp_path, monkeypatch, 4, unusable_at=2)
    assert report["status"] == "empty_frontier"
    assert scanned == ["operator", "pivot_one"]
    assert [step["technique"] for step in report["executed_path"]] == [
        hops[0].technique, hops[1].technique]
    assert not calls


def test_incomplete_producer_does_not_start_the_next_scan(tmp_path, monkeypatch):
    report, scanned, calls, hops, cfg = _run_identity_chain(
        tmp_path, monkeypatch, 3, incomplete_at=1)
    assert report["status"] == "empty_frontier"
    assert scanned == ["operator"]
    assert [step["technique"] for step in report["executed_path"]] == [
        hops[0].technique]
    assert report["executed_path"][0]["complete"] is False
    assert not calls
    # The recovered material is available only to the operator for inspection.
    assert [entry["principal"] for entry in CredentialStore.from_config(cfg).list()] == [
        "pivot_one"]


def test_hop_budget_blocks_a_fourth_execution(tmp_path, monkeypatch):
    report, scanned, calls, hops, _ = _run_identity_chain(
        tmp_path, monkeypatch, 4, max_hops=3)
    assert report["status"] == "max_hops"
    assert scanned == ["operator", "pivot_one", "pivot_two", "pivot_three"]
    assert [step["technique"] for step in report["executed_path"]] == [
        hop.technique for hop in hops]
    assert not calls


@pytest.mark.parametrize("branches", [
    branch for count in (1, 2, 3) for branch in product(range(3), repeat=count)
])
def test_each_compatible_successor_can_follow_a_gained_identity(
        tmp_path, monkeypatch, branches):
    """A -> B/C/D fan-out, then the same choice at each later scan.

    This covers 3 two-hop, 9 three-hop, and 27 four-hop routes. Each selected
    successor receives the previous edge's real typed Credential through the
    private store and active config. DCSYNC remains the production terminal.
    """
    principal = "operator"
    secret = EXEC_SECRET
    credentials = {principal: secret}
    hops = []
    for stage, choice in enumerate(branches, start=1):
        target = f"pivot_{stage}_{choice}"
        target_secret = f"neutral-fanout-secret-{stage}-{choice}"
        hop = _CredentialHop(f"{stage}-{choice}", principal, target,
                             secret, target_secret)
        hops.append(hop)
        credentials[target] = target_secret
        principal, secret = target, target_secret
    names = ["operator", *(hop.target for hop in hops)]
    by_name = {hop.technique: hop for hop in hops}
    real_get = autopwn.get_executor
    monkeypatch.setattr(autopwn, "get_executor",
                        lambda technique: by_name.get(technique) or real_get(technique))
    scanned = []

    def discover(ctx, hosts):
        name = ctx.config.username
        assert ctx.config.password == credentials[name]
        assert set(hosts) == {DC, HOST}
        scanned.append(name)
        index = names.index(name)
        return [Verdict(hops[index].technique, HOST)] if index < len(hops) else [
            Verdict("DCSYNC", DC)]

    def hook(argv):
        if argv[0] == "impacket-secretsdump":
            assert argv[-1].split(":", 1)[0].endswith("/" + names[-1])
            return RunResult(0, stdout=(
                "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                "0123456789abcdef0123456789abcdef:::"))
        return RunResult(0)

    cfg = exec_cfg(tmp_path)
    report = autopwn.execute(cfg, scope=[f"{DC},{HOST}"],
                             runner=ExecRunner(hook), discover=discover,
                             dangerous=True, warn_fn=lambda message: None,
                             max_hops=len(branches) + 1)
    assert report["status"] == "goal_reached"
    assert scanned == names
    assert [step["technique"] for step in report["executed_path"]] == [
        *(hop.technique for hop in hops), "DCSYNC"]
    assert [step["principal"] for step in report["executed_path"]] == names


def test_operator_can_prefer_one_viable_successor_without_bypassing_gates(
        tmp_path, monkeypatch):
    first = _CredentialHop("FIRST", "operator", "pivot", EXEC_SECRET, "pivot-secret")
    b = _CredentialHop("B", "pivot", "b_user", "pivot-secret", "b-secret")
    c = _CredentialHop("C", "pivot", "c_user", "pivot-secret", "c-secret")
    by_name = {edge.technique: edge for edge in (first, b, c)}
    real_get = autopwn.get_executor
    monkeypatch.setattr(autopwn, "get_executor",
                        lambda technique: by_name.get(technique) or real_get(technique))
    monkeypatch.setattr(autopwn, "IMPLEMENTED", autopwn.IMPLEMENTED | by_name.keys())
    seen = []

    def discover(ctx, hosts):
        seen.append(ctx.config.username)
        if ctx.config.username == "operator":
            return [Verdict(first.technique, HOST)]
        if ctx.config.username == "pivot":
            return [Verdict(b.technique, HOST), Verdict(c.technique, HOST)]
        if ctx.config.username == "c_user":
            return [Verdict("DCSYNC", DC)]
        return []

    def hook(argv):
        if argv[0] == "impacket-secretsdump":
            assert argv[-1].split(":", 1)[0].endswith("/c_user")
            return RunResult(0, stdout=(
                "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                "0123456789abcdef0123456789abcdef:::"))
        return RunResult(0)

    report = autopwn.execute(
        exec_cfg(tmp_path), scope=[f"{DC},{HOST}"],
        runner=ExecRunner(hook), discover=discover, dangerous=True,
        warn_fn=lambda message: None, max_hops=3,
        prefer_techniques=[c.technique])
    assert report["status"] == "goal_reached"
    assert seen == ["operator", "pivot", "c_user"]
    assert [hop["technique"] for hop in report["executed_path"]] == [
        first.technique, c.technique, "DCSYNC"]
    assert b.technique not in [event["technique"] for event in report["events"]
                               if event["outcome"] == "executed_hop"]


def test_cli_exposes_operator_preference(tmp_path, monkeypatch):
    captured = {}

    def fake_execute(cfg, **kwargs):
        captured.update(kwargs)
        return {"status": "empty_frontier", "goal_reached": False}

    monkeypatch.setattr(autopwn, "execute", fake_execute)
    status = cli.main([
        "autopwn", "--domain", "lab.example", "--dc-ip", DC,
        "--scope", f"{DC},{HOST}", "--output", str(tmp_path),
        "--yes", "--allow-destructive", "--execute", "--dangerous",
        "--prefer-technique", "GENERIC-ALL", "--prefer-technique", "ADCS-ESC1",
    ])
    assert status == 0
    assert captured["prefer_techniques"] == ["GENERIC-ALL", "ADCS-ESC1"]


def test_cli_exposes_reviewed_hop_mode(tmp_path, monkeypatch):
    captured = {}
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(autopwn, "execute", lambda cfg, **kwargs:
                        captured.update(kwargs) or
                        {"status": "empty_frontier", "goal_reached": False})
    assert cli.main(["autopwn", "--domain", "lab.example", "--dc-ip", DC,
                     "--scope", f"{DC},{HOST}", "--output", str(tmp_path),
                     "--yes", "--allow-destructive", "--execute", "--dangerous",
                     "--review-hops"]) == 0
    assert captured["review_hops"] is True


def test_cli_reviewed_mode_requires_an_interactive_terminal(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    with pytest.raises(SystemExit, match="2"):
        cli.main(["autopwn", "--domain", "lab.example", "--dc-ip", DC,
                  "--scope", f"{DC},{HOST}", "--output", str(tmp_path),
                  "--yes", "--allow-destructive", "--execute", "--dangerous",
                  "--review-hops"])


@pytest.mark.parametrize("protocol", ["smb", "nfs"])
@pytest.mark.parametrize("depth", [2, 4])
def test_real_share_secret_pivots_across_scan_rounds(
        tmp_path, monkeypatch, protocol, depth):
    """Exercise the actual SHARE-LOOT parser and store on both transports.

    The fake readers replace network I/O only. ASREP and DCSYNC execute their
    production recipes through the injected command runner. A distinct third
    producer proves that the loop is agnostic to the preceding technique.
    """
    share_password = "neutral-share-secret-91"
    next_password = "neutral-third-identity-secret-92"
    content = f"AD_USERNAME=share_user\nAD_PASSWORD={share_password}\n".encode()
    if protocol == "smb":
        from .test_share_loot import _FakeReader
        from purplesploit.validation.executors.share_loot import _Entry, ShareLootExecutor
        reader = _FakeReader(["public"],
                             {("public", ""): [_Entry(".env", False, len(content))]},
                             contents={("public", ".env"): content})
        monkeypatch.setattr(ShareLootExecutor, "reader_factory",
                            staticmethod(lambda cfg, host, timeout: reader))
    else:
        from .test_nfs_reader import _dir, _file, _reader
        from purplesploit.validation.executors import nfs_reader
        reader, backend = _reader({"/export": _dir("root", {
            ".env": _file("file", content)})})
        monkeypatch.setattr(nfs_reader, "nfs_reader_factory",
                            lambda cfg, host, timeout: reader)

    third = _CredentialHop(3, "svc", "third_user", CRACKED, next_password)
    real_get = autopwn.get_executor
    monkeypatch.setattr(autopwn, "get_executor",
                        lambda technique: third if technique == third.technique
                        else real_get(technique))
    scanned = []

    def discover(ctx, hosts):
        principal = ctx.config.username
        scanned.append(principal)
        assert set(hosts) == {DC, HOST}
        if principal == "operator":
            assert ctx.config.password == EXEC_SECRET
            return [Verdict("SHARE-LOOT", HOST)]
        if principal == "share_user":
            assert ctx.config.password == share_password
            return [Verdict("DCSYNC" if depth == 2 else "ASREP", DC)]
        if principal == "svc":
            assert ctx.config.password == CRACKED
            return [Verdict(third.technique, HOST)]
        if principal == "third_user":
            assert ctx.config.password == next_password
            return [Verdict("DCSYNC", DC)]
        raise AssertionError(f"unexpected identity: {principal}")

    def hook(argv):
        if argv[0] == "impacket-secretsdump":
            target = "share_user" if depth == 2 else "third_user"
            assert argv[-1].split(":", 1)[0].endswith("/" + target)
        return _asrep_hook(argv)

    cfg = exec_cfg(tmp_path, share_protocol=protocol)
    report = autopwn.execute(cfg, scope=[f"{DC},{HOST}"],
                             runner=ExecRunner(hook), discover=discover,
                             dangerous=True, warn_fn=lambda message: None,
                             max_hops=depth,
                             params={"ASREP": {"principal": "svc"}})
    expected = (["SHARE-LOOT", "DCSYNC"] if depth == 2 else
                ["SHARE-LOOT", "ASREP", third.technique, "DCSYNC"])
    assert report["status"] == "goal_reached"
    assert [hop["technique"] for hop in report["executed_path"]] == expected
    for hop in report["executed_path"]:
        if hop["technique"] == third.technique:
            continue  # synthetic hop returns no proof.v1 receipt
        receipt_path = tmp_path / hop["receipt"]
        assert receipt_path.is_file()
        assert json.loads(receipt_path.read_text())["schema"] == "adlab.plan003.proof.v1"
    assert scanned == (["operator", "share_user"] if depth == 2 else
                       ["operator", "share_user", "svc", "third_user"])
    if protocol == "smb":
        assert ("read_file", "public", ".env") in reader.calls
    else:
        assert "read" in backend.method_names()
    stored = CredentialStore.from_config(cfg).list()
    assert "share_user" in [entry["principal"] for entry in stored]
    public = json.dumps(report) + "".join(
        path.read_text() for path in tmp_path.glob("autopwn-*.jsonl"))
    assert all(secret not in public for secret in
               (EXEC_SECRET, share_password, CRACKED, next_password))


def test_onhost_search_credential_rescans_and_reaches_da(
        tmp_path, monkeypatch):
    """The real WinRM search executor feeds a second real executor after a rescan."""
    from purplesploit.validation.executors import onhost_search

    pivot_password = "neutral-onhost-pivot-secret"
    nonce = "abcdef0123456789abcdef01"
    monkeypatch.setattr(onhost_search.secrets, "token_hex", lambda length: nonce)
    path = r"C:\Users\Public\.env"
    data = f"USER=lab.example\\pivot\nPASS={pivot_password}\n".encode()
    file_row = (f"WINRM {HOST} {nonce}|F|"
                + base64.b64encode(path.encode()).decode() + "|"
                + base64.b64encode(data).decode())
    scanned = []

    def discover(ctx, hosts):
        scanned.append(ctx.config.username)
        if ctx.config.username == "operator":
            assert ctx.config.password == EXEC_SECRET
            return [Verdict("HOST-FILE-SEARCH", HOST)]
        if ctx.config.username == "pivot":
            assert ctx.config.password == pivot_password
            return [Verdict("DCSYNC", DC)]
        raise AssertionError(ctx.config.username)

    def hook(argv):
        if argv[:2] == ["nxc", "winrm"]:
            return RunResult(0, stdout=file_row + f"\nWINRM {HOST} {nonce}|D|1|1|false")
        if argv[:2] == ["nxc", "smb"]:
            return RunResult(0, stdout=f"SMB {DC} [+] lab.example\\pivot")
        if argv[0] == "impacket-secretsdump":
            assert "pivot" in argv[-1]
            return RunResult(0, stdout=(
                "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                "0123456789abcdef0123456789abcdef:::"))
        return RunResult(0)

    cfg = exec_cfg(tmp_path)
    report = autopwn.execute(
        cfg, scope=[f"{DC},{HOST}"], runner=ExecRunner(hook),
        discover=discover, dangerous=True, warn_fn=lambda message: None,
        params={"HOST-FILE-SEARCH": {"root": r"C:\Users\Public"}}, max_hops=2)
    assert report["status"] == "goal_reached"
    assert scanned == ["operator", "pivot"]
    assert [hop["technique"] for hop in report["executed_path"]] == [
        "HOST-FILE-SEARCH", "DCSYNC"]
    public = json.dumps(report) + "".join(
        p.read_text() for p in tmp_path.glob("autopwn-*.jsonl"))
    assert pivot_password not in public and path not in public


@pytest.mark.parametrize("protocol", ["smb", "nfs"])
@pytest.mark.parametrize("producer_order", list(permutations(
    ("SHARE-LOOT", "ASREP", "SYNTHETIC-HOP-3"))))
def test_compatible_credential_producers_are_order_independent(
        tmp_path, monkeypatch, protocol, producer_order):
    """All six permutations of three distinct producers work on both transports.

    Producer order is a property of discovered opportunities. The engine must
    consume each actual credential and rescan under it, not key off a recipe
    name or a prescribed sequence. DCSYNC is the real terminal executor.
    """
    from purplesploit.validation.executors.share_loot import _Entry, ShareLootExecutor

    share_password = "neutral-share-secret-permutation"
    third_password = "neutral-third-secret-permutation"
    credentials = {
        "operator": EXEC_SECRET, "share_user": share_password,
        "svc": CRACKED, "third_user": third_password,
    }
    output_of = {"SHARE-LOOT": "share_user", "ASREP": "svc",
                 "SYNTHETIC-HOP-3": "third_user"}
    content = f"AD_USERNAME=share_user\nAD_PASSWORD={share_password}\n".encode()
    if protocol == "smb":
        from .test_share_loot import _FakeReader
        reader = _FakeReader(["public"],
                             {("public", ""): [_Entry(".env", False, len(content))]},
                             contents={("public", ".env"): content})
        monkeypatch.setattr(ShareLootExecutor, "reader_factory",
                            staticmethod(lambda cfg, host, timeout: reader))
    else:
        from .test_nfs_reader import _dir, _file, _reader
        from purplesploit.validation.executors import nfs_reader
        reader, _ = _reader({"/export": _dir("root", {
            ".env": _file("file", content)})})
        monkeypatch.setattr(nfs_reader, "nfs_reader_factory",
                            lambda cfg, host, timeout: reader)

    identities = ["operator", *(output_of[tech] for tech in producer_order)]
    synthetic_index = producer_order.index("SYNTHETIC-HOP-3")
    synthetic_source = identities[synthetic_index]
    third = _CredentialHop(3, synthetic_source, "third_user",
                           credentials[synthetic_source], third_password)
    real_get = autopwn.get_executor
    monkeypatch.setattr(autopwn, "get_executor",
                        lambda technique: third if technique == third.technique
                        else real_get(technique))
    scanned = []

    def discover(ctx, hosts):
        principal = ctx.config.username
        assert set(hosts) == {DC, HOST}
        assert ctx.config.password == credentials[principal]
        scanned.append(principal)
        index = identities.index(principal)
        technique = producer_order[index] if index < len(producer_order) else "DCSYNC"
        return [Verdict(technique, DC if technique in ("ASREP", "DCSYNC") else HOST)]

    def hook(argv):
        if argv[0] == "impacket-secretsdump":
            assert argv[-1].split(":", 1)[0].endswith("/" + identities[-1])
        return _asrep_hook(argv)

    cfg = exec_cfg(tmp_path, share_protocol=protocol)
    report = autopwn.execute(cfg, scope=[f"{DC},{HOST}"],
                             runner=ExecRunner(hook), discover=discover,
                             dangerous=True, warn_fn=lambda message: None,
                             max_hops=4, params={"ASREP": {"principal": "svc"}})
    assert report["status"] == "goal_reached"
    assert scanned == identities
    assert [step["technique"] for step in report["executed_path"]] == [
        *producer_order, "DCSYNC"]
    assert [step["principal"] for step in report["executed_path"]] == identities
    public = json.dumps(report) + "".join(
        path.read_text() for path in tmp_path.glob("autopwn-*.jsonl"))
    assert all(secret not in public for secret in credentials.values())


def test_retained_esc13_ticket_rescans_same_principal_and_feeds_share_search(
        tmp_path, monkeypatch):
    """A real retained executor hands its ticket to a different real executor."""
    from purplesploit.validation.executors.share_loot import ShareLootExecutor
    from .test_share_loot import _FakeReader
    from .test_t2a4_esc13 import _ESC13Runner

    ca = "ca.example.test"
    share = "files.example.test"
    runner = _ESC13Runner()
    share_reader = _FakeReader(["public"], {("public", ""): []})
    scanned = []
    share_auth = []

    def reader_factory(cfg, host, timeout):
        share_auth.append((cfg.username, cfg.use_kerberos_cache,
                           bool(os.environ.get("KRB5CCNAME")),
                           cfg.password is None, host))
        return share_reader

    monkeypatch.setattr(ShareLootExecutor, "reader_factory", staticmethod(reader_factory))

    def discover(ctx, hosts):
        runner.ctx = ctx
        ctx._a1_technique = "ADCS-ESC13"
        scanned.append((ctx.config.username, ctx.config.use_kerberos_cache))
        assert set(hosts) == {"192.0.2.1", ca, share}
        return [Verdict("SHARE-LOOT", share)] if ctx.config.use_kerberos_cache else [
            Verdict("ADCS-ESC13", ca)]

    cfg = exec_cfg(tmp_path, domain="example.test", dc_ip="192.0.2.1",
                   password="private-operator-password", extra_targets=[ca, share],
                   retain_access=True)
    report = autopwn.execute(
        cfg, scope=["192.0.2.1,ca.example.test,files.example.test"],
        runner=runner, discover=discover, dangerous=True,
        warn_fn=lambda message: None, max_hops=2,
        params={"ADCS-ESC13": {"ca": "EXAMPLE-CA", "ca_host": ca,
                               "template": "ESC13-Template", "target_host": ca}},
    )
    first_receipt = json.loads((tmp_path / report["executed_path"][0]["receipt"]).read_text())
    assert [step["technique"] for step in report["executed_path"]] == [
        "ADCS-ESC13", "SHARE-LOOT"]
    assert scanned == [("operator", False), ("operator", True)]
    assert share in {entry[4] for entry in share_auth}
    assert all(entry[:4] == ("operator", True, True, True) for entry in share_auth)
    assert report["executed_path"][0]["rollback"] == "retained"
    assert report["executed_path"][1]["complete"] is True
    assert first_receipt["complete"] is True
    assert first_receipt["mutation"]["retained"] is True


def test_retained_esc1_ticket_rescans_target_identity_and_feeds_dcsync(tmp_path):
    """The real ESC1 and DCSYNC executors share the generic stored-ticket handoff."""
    ca = "ca.example.test"
    scans = []
    dump_auth = []

    class Runner:
        def run(self, argv, *, env=None, timeout=None, cwd=None):
            if argv[:2] == ["certipy-ad", "req"]:
                (Path(cwd) / "admin.pfx").write_bytes(b"private-certificate")
                return RunResult(0, stdout="Successfully requested certificate\n"
                                 "Saved certificate and private key to 'admin.pfx'\n")
            if argv[:2] == ["certipy-ad", "auth"]:
                (Path(cwd) / "admin.ccache").write_bytes(b"private-ticket")
                return RunResult(0, stdout="Got TGT\n"
                                 "Saved credential cache to 'admin.ccache'\n")
            if argv[:2] == ["nxc", "smb"]:
                return RunResult(0, stdout="SMB [+] example\\admin")
            if argv[0] == "impacket-secretsdump":
                dump_auth.append((list(argv), os.environ.get("KRB5CCNAME")))
                return RunResult(0, stdout="krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                                 "0123456789abcdef0123456789abcdef:::")
            return RunResult(0, stdout="")

    def discover(ctx, hosts):
        scans.append((ctx.config.username, ctx.config.use_kerberos_cache))
        return ([Verdict("ADCS-ESC1", ca)] if ctx.config.username == "operator"
                else [Verdict("DCSYNC", DC)])

    cfg = exec_cfg(tmp_path, domain="example.test", dc_ip=DC,
                   extra_targets=[ca], retain_access=True)
    report = autopwn.execute(
        cfg, scope=[f"{DC},{ca}"], runner=Runner(), discover=discover,
        dangerous=True, warn_fn=lambda message: None, max_hops=2,
        params={"ADCS-ESC1": {"ca": "EXAMPLE-CA", "ca_host": ca,
                              "template": "EngagementTemplate", "impersonate": "admin",
                              "target_host": ca}})
    assert report["goal_reached"] is True
    assert [step["technique"] for step in report["executed_path"]] == [
        "ADCS-ESC1", "DCSYNC"]
    assert report["executed_path"][0]["rollback"] == "retained"
    assert scans == [("operator", False), ("admin", True)]
    assert len(dump_auth) == 1 and "-k" in dump_auth[0][0]
    assert dump_auth[0][1]


def test_retained_self_membership_rescans_same_identity_once_for_next_hop(tmp_path):
    """A proved group write can unlock a fresh scan without a new secret."""
    group = "ops-admins.lab.example"
    scanned = []

    def discover(ctx, hosts):
        scanned.append((ctx.config.username, ctx.config.use_kerberos_cache))
        return ([Verdict("ADD-MEMBER", group)] if len(scanned) == 1
                else [Verdict("ADD-MEMBER", group), Verdict("DCSYNC", DC)])

    def hook(argv):
        tool = Path(argv[0]).name
        if tool == "impacket-dacledit":
            return RunResult(0, stdout=_PRECONDITION_SELFMEMBER.replace(
                "jon.snow", "operator"))
        if tool == "bloodyAD":
            return RunResult(0, stdout=f"[*] operator successfully added to {group}")
        if tool == "nxc" and "--query" in argv:
            return RunResult(0, stdout="sAMAccountName: operator\n"
                             f"memberOf: CN={group},OU=Groups,DC=lab,DC=example")
        if tool == "impacket-secretsdump":
            return RunResult(0, stdout="krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                             "0123456789abcdef0123456789abcdef:::")
        return RunResult(0, stdout="")

    runner = ExecRunner(hook)
    cfg = exec_cfg(tmp_path, retain_access=True, extra_targets=[group])
    report = autopwn.execute(
        cfg, scope=[f"{DC},{group}"], runner=runner, discover=discover,
        dangerous=True, warn_fn=lambda message: None, max_hops=2,
        params={"ADD-MEMBER": {"group": group, "member": "operator"}},
    )
    assert scanned == [("operator", False), ("operator", False)]
    assert [step["technique"] for step in report["executed_path"]] == [
        "ADD-MEMBER", "DCSYNC"]
    assert report["executed_path"][0]["rollback"] == "retained"
    assert report["goal_reached"] is True
    assert sum(e["outcome"] == "retained_identity_rescan" for e in report["events"]) == 1
    assert not any("remove" in call for call in runner.calls)


def test_retained_esc5_control_rescans_current_trustee_for_next_hop(tmp_path):
    """A proved PKI ACL grant can refresh discovery via the operator CLI loop."""
    dn = ("CN=AIA,CN=Public Key Services,CN=Services,"
          "CN=Configuration,DC=lab,DC=example")
    scanned = []
    grant = {"present": False}

    def discover(ctx, hosts):
        scanned.append((ctx.config.username, ctx.config.use_kerberos_cache))
        return ([Verdict("ADCS-ESC5", DC)] if len(scanned) == 1
                else [Verdict("ADCS-ESC5", DC), Verdict("DCSYNC", DC)])

    def hook(argv):
        tool = Path(argv[0]).name
        if tool == "bloodyAD" and "get" in argv:
            rows = [f"distinguishedName: {dn}",
                    "nTSecurityDescriptor.ACL.0.Trustee: operator",
                    "nTSecurityDescriptor.ACL.0.Right: WRITE_DACL"]
            if grant["present"]:
                rows += ["nTSecurityDescriptor.ACL.1.Trustee: operator",
                         "nTSecurityDescriptor.ACL.1.Right: GENERIC_ALL"]
            return RunResult(0, stdout="\n".join(rows))
        if tool == "bloodyAD" and "add" in argv:
            grant["present"] = True
            return RunResult(0, stdout="GenericAll granted")
        if tool == "impacket-secretsdump":
            return RunResult(0, stdout="krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                             "0123456789abcdef0123456789abcdef:::")
        return RunResult(0, stdout="")

    runner = ExecRunner(hook)
    cfg = exec_cfg(tmp_path, retain_access=True)
    report = autopwn.execute(
        cfg, scope=[DC], runner=runner, discover=discover,
        dangerous=True, warn_fn=lambda message: None, max_hops=2,
        params={"ADCS-ESC5": {"pki_object_dn": dn, "trustee": "operator"}},
    )
    assert scanned == [("operator", False), ("operator", False)]
    assert [step["technique"] for step in report["executed_path"]] == [
        "ADCS-ESC5", "DCSYNC"]
    assert report["executed_path"][0]["rollback"] == "retained"
    assert report["goal_reached"] is True
    assert grant["present"]
    assert not any("remove" in call for call in runner.calls)

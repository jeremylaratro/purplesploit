"""Cross-command review requires the same identity and live probe evidence."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from types import SimpleNamespace

import pytest

from purplesploit.validation import proposals
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore

from .test_credential_store import _credential


def _ctx(tmp_path):
    cfg = ValidationConfig(
        domain="example.test", dc_ip="192.0.2.10", username="analyst", output_dir=tmp_path
    )
    return SimpleNamespace(config=cfg)


def _verdict(**kw):
    base = dict(
        viable=True,
        unknown=False,
        implemented=True,
        verified_recipe=True,
        missing_params=[],
        evidence={"acl": "readable"},
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _patch_scan(monkeypatch, evidence=None):
    from purplesploit.validation.findings import NormalizedFinding

    finding = NormalizedFinding(
        source={},
        finding_id="scan-SHARE-LOOT",
        host="192.0.2.20",
        technique="SHARE-LOOT",
        technique_class="share",
        entity={},
    )
    monkeypatch.setattr(proposals.discovery, "candidate_findings", lambda *a, **kw: [finding])
    monkeypatch.setattr(proposals.discovery, "_probe_ctx", lambda ctx, *_: ctx)
    monkeypatch.setattr(proposals, "get_executor", lambda *_: SimpleNamespace(
        _params=lambda *a: {}, verified_recipe_for=lambda *_: True))
    monkeypatch.setattr(proposals.discovery, "_missing_required", lambda *a: [])
    monkeypatch.setattr(
        proposals,
        "probe_finding",
        lambda *a: SimpleNamespace(
            viable=True, unknown=False, evidence=evidence or {"acl": "readable"}
        ),
    )
    return finding


def test_offer_is_private_and_exact_command_accepts_fresh_probe(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    offered = proposals.offer(
        ctx, [_verdict()], selector="analyst@example.test", hosts=["192.0.2.20"]
    )
    assert len(offered) == 1
    assert "run SHARE-LOOT" in offered[0]["command"]
    assert "--proposal " + offered[0]["id"] in offered[0]["command"]
    path = tmp_path / "proposals" / (offered[0]["id"] + ".json")
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.stat(path.parent).st_mode & 0o777 == 0o700
    assert "readable" not in path.read_text()
    assert (
        proposals.accept(
            ctx,
            proposal_id=offered[0]["id"],
            selector="analyst@example.test",
            technique="SHARE-LOOT",
        ).host
        == "192.0.2.20"
    )


def test_rbcd_proposal_binds_cleanup_identity_and_prints_exact_selector(tmp_path, monkeypatch):
    finding = _patch_scan(monkeypatch)
    finding.technique = "RBCD"
    finding.host = "member.example.test"
    finding._overrides = {"delegate_to": finding.host,
                          "target_spn": "cifs/member.example.test"}
    ctx = _ctx(tmp_path)
    assert proposals.offer(ctx, [_verdict()], selector="0", hosts=[finding.host]) == []
    ctx.config = replace(ctx.config, cleanup_username="reviewer",
                         cleanup_domain="example.test", cleanup_password="private")
    offered = proposals.offer(ctx, [_verdict()], selector="0", hosts=[finding.host],
                              cleanup_selector="2")
    assert len(offered) == 1
    assert "--cleanup-as-cred 2" in offered[0]["command"]
    assert proposals.accept(ctx, proposal_id=offered[0]["id"],
                            selector="0", technique="RBCD").host == finding.host
    ctx.config = replace(ctx.config, cleanup_username="other")
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=offered[0]["id"], selector="0", technique="RBCD")


def test_relay_proposal_requires_mode_and_binds_ldap_cleanup(tmp_path, monkeypatch):
    finding = _patch_scan(monkeypatch)
    finding.technique = "NTLM-RELAY"
    finding.host = "relay.example.test"
    ctx = _ctx(tmp_path)
    assert proposals.offer(ctx, [_verdict()], selector="0", hosts=[finding.host]) == []
    finding._overrides = {"relay_target": finding.host, "mode": "smb_sam",
                          "victim_dc": "victim.example.test"}
    assert proposals.offer(ctx, [_verdict()], selector="0", hosts=[finding.host]) == []
    scope = [finding.host, "victim.example.test"]
    smb = proposals.offer(ctx, [_verdict()], selector="0", hosts=scope)
    assert len(smb) == 1 and "--cleanup-as-cred" not in smb[0]["command"]
    finding._overrides["mode"] = "ldap_rbcd"
    assert proposals.offer(ctx, [_verdict()], selector="0", hosts=scope) == []
    ctx.config = replace(ctx.config, cleanup_username="reviewer",
                         cleanup_domain="example.test", cleanup_password="private")
    ldap = proposals.offer(ctx, [_verdict()], selector="0", hosts=scope,
                           cleanup_selector="2")
    assert len(ldap) == 1 and "--cleanup-as-cred 2" in ldap[0]["command"]
    assert proposals.accept(ctx, proposal_id=ldap[0]["id"],
                            selector="0", technique="NTLM-RELAY").host == finding.host
    ctx.config = replace(ctx.config, cleanup_username="changed")
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=ldap[0]["id"],
                         selector="0", technique="NTLM-RELAY")


def test_proposal_rejects_stale_evidence_and_identity_change(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    offer = proposals.offer(
        ctx, [_verdict()], selector="analyst@example.test", hosts=["192.0.2.20"]
    )[0]
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(
            ctx, proposal_id=offer["id"], selector="other@example.test", technique="SHARE-LOOT"
        )
    _patch_scan(monkeypatch, {"acl": "changed"})
    with pytest.raises(proposals.ProposalError, match="proposal_stale"):
        proposals.accept(
            ctx, proposal_id=offer["id"], selector="analyst@example.test", technique="SHARE-LOOT"
        )


def test_offer_excludes_unknown_incomplete_and_unverified(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    for variant in (
        {"unknown": True},
        {"missing_params": ["victim"]},
        {"verified_recipe": False},
        {"viable": False},
    ):
        assert (
            proposals.offer(
                ctx, [_verdict(**variant)], selector="analyst@example.test", hosts=["192.0.2.20"]
            )
            == []
        )


def test_proposal_rejects_tampering_and_symlink(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    offer = proposals.offer(
        ctx, [_verdict()], selector="analyst@example.test", hosts=["192.0.2.20"]
    )[0]
    path = tmp_path / "proposals" / (offer["id"] + ".json")
    body = json.loads(path.read_text())
    body["host"] = "192.0.2.99"
    path.write_text(json.dumps(body))
    with pytest.raises(proposals.ProposalError, match="proposal_invalid"):
        proposals.load(tmp_path, offer["id"])
    path.unlink()
    path.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(proposals.ProposalError, match="proposal_unavailable"):
        proposals.load(tmp_path, offer["id"])


def test_public_target_binding_and_share_transport_survive_separate_commands(tmp_path, monkeypatch):
    from purplesploit.validation.findings import NormalizedFinding

    ctx = _ctx(tmp_path)
    ctx.config.share_protocol = "nfs"
    ctx.config.share_access_mode = "mount"
    ctx.config.share_max_shares = 2
    ctx.config.share_max_depth = 0
    ctx.config.share_max_entries = 12
    ctx.config.share_max_files = 3
    ctx.config.share_crawl_deadline_s = 20
    ctx.config.loot_enabled = False
    ctx.config.loot_store_dir = str(tmp_path / "private-loot")

    def candidates(_cfg, hosts, *, params=None):
        return [NormalizedFinding(
            source={}, finding_id="scan-SHARE-LOOT", host=hosts[0],
            technique="SHARE-LOOT", technique_class="share", entity={},
            _overrides=(params or {}).get("SHARE-LOOT", {}),
        )]

    monkeypatch.setattr(proposals.discovery, "candidate_findings", candidates)
    monkeypatch.setattr(proposals.discovery, "_probe_ctx", lambda context, *_: context)
    monkeypatch.setattr(proposals, "get_executor", lambda *_: SimpleNamespace(
        _params=lambda *_: {}, verified_recipe_for=lambda *_: True))
    monkeypatch.setattr(proposals.discovery, "_missing_required", lambda *_: [])
    monkeypatch.setattr(proposals, "probe_finding", lambda *_: SimpleNamespace(
        viable=True, unknown=False, evidence={"acl": "readable"}))

    bound = {"SHARE-LOOT": {"hosts": "192.0.2.20"}}
    offered = proposals.offer(ctx, [_verdict()], selector="analyst@example.test",
                              hosts=["192.0.2.20"], params=bound)[0]
    assert "--share-protocol nfs" in offered["command"]
    for option in ("--share-access-mode mount", "--share-max-shares 2",
                   "--share-max-depth 0", "--share-max-entries 12",
                   "--share-max-files 3", "--share-crawl-deadline 20",
                   "--no-loot", "--loot-store-dir " + str(tmp_path / "private-loot")):
        assert option in offered["command"]
    finding = proposals.accept(ctx, proposal_id=offered["id"],
                               selector="analyst@example.test", technique="SHARE-LOOT")
    assert finding._overrides == bound["SHARE-LOOT"]

    ctx.config.share_protocol = "smb"
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=offered["id"],
                         selector="analyst@example.test", technique="SHARE-LOOT")
    ctx.config.share_protocol = "nfs"
    for key, changed in (("share_access_mode", "crawl"), ("share_max_shares", 3),
                         ("share_max_depth", 1), ("share_max_entries", 13),
                         ("share_max_files", 4), ("share_crawl_deadline_s", 21),
                         ("loot_enabled", True), ("loot_store_dir", None)):
        original = getattr(ctx.config, key)
        setattr(ctx.config, key, changed)
        with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
            proposals.accept(ctx, proposal_id=offered["id"],
                             selector="analyst@example.test", technique="SHARE-LOOT")
        setattr(ctx.config, key, original)


def test_proposal_refuses_secret_or_unclassified_parameter(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    with pytest.raises(proposals.ProposalError, match="proposal_requires_public_selectors"):
        proposals.offer(_ctx(tmp_path), [_verdict()], selector="analyst@example.test",
                        hosts=["192.0.2.20"], params={"SHARE-LOOT": {"password": "secret"}})


def test_copyable_command_preserves_external_credential_store(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    ctx.config.cred_store_dir = tmp_path / "other-store"
    offered = proposals.offer(ctx, [_verdict()], selector="analyst@example.test",
                              hosts=["192.0.2.20"])[0]
    assert "--cred-store-dir " + str(ctx.config.cred_store_dir) in offered["command"]


def test_proposal_binds_stable_store_index_before_new_auth_types_are_appended(
        tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    ctx.config.cred_store_file = tmp_path / "creds.json"
    store = CredentialStore(ctx.config.cred_store_file)
    store.upsert([_credential(principal="analyst", domain="example.test",
                              secret_type="password")])

    offered = proposals.offer(
        ctx, [_verdict()], selector="analyst@example.test", hosts=["192.0.2.20"]
    )[0]
    body = proposals.load(tmp_path, offered["id"])
    assert body["selector"] == "0"
    assert "--as-cred 0" in offered["command"]

    # An earlier run can collect another auth type for the same principal. The
    # reviewed command remains unambiguous because the original slot is stable.
    store.upsert([_credential(principal="analyst", domain="example.test",
                              secret_type="nthash")])
    assert proposals.accept(ctx, proposal_id=offered["id"], selector="0",
                            technique="SHARE-LOOT").host == "192.0.2.20"


def test_retention_choice_is_bound_in_proposal(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    ctx.config.retain_access = True
    offered = proposals.offer(ctx, [_verdict()], selector="analyst@example.test",
                              hosts=["192.0.2.20"])[0]
    assert "--retain-access" in offered["command"]
    assert proposals.accept(ctx, proposal_id=offered["id"],
                            selector="analyst@example.test",
                            technique="SHARE-LOOT").host == "192.0.2.20"
    ctx.config.retain_access = False
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=offered["id"],
                         selector="analyst@example.test", technique="SHARE-LOOT")


def test_network_context_is_copied_and_rechecked(tmp_path, monkeypatch):
    _patch_scan(monkeypatch)
    ctx = _ctx(tmp_path)
    ctx.config.kdc_host = "192.0.2.10"
    ctx.config.dns_server = "192.0.2.11"
    ctx.config.host_aliases = {"192.0.2.20": {"host_id": "member-1"}}
    offered = proposals.offer(ctx, [_verdict()], selector="analyst@example.test",
                              hosts=["192.0.2.20"])[0]
    assert "--kdc-host 192.0.2.10" in offered["command"]
    assert "--dns-server 192.0.2.11" in offered["command"]
    assert "--host-alias 192.0.2.20=member-1" in offered["command"]
    assert proposals.accept(ctx, proposal_id=offered["id"],
                            selector="analyst@example.test",
                            technique="SHARE-LOOT").host == "192.0.2.20"
    ctx.config.host_aliases = {}
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=offered["id"],
                         selector="analyst@example.test", technique="SHARE-LOOT")


def test_spray_files_stay_private_and_run_hydrates_them(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from purplesploit.validation import cli
    from purplesploit.validation.findings import NormalizedFinding

    def candidates(_cfg, hosts, **_kwargs):
        return [NormalizedFinding(source={}, finding_id="scan-spray", host=hosts[0],
                                  technique="PASSWORD-SPRAY", technique_class="credential_access")]

    monkeypatch.setattr(proposals.discovery, "candidate_findings", candidates)
    ctx = _ctx(tmp_path)
    ctx.config.spray_users_file = tmp_path / "users.private"
    ctx.config.spray_password_file = tmp_path / "candidate.private"
    ctx.config.spray_users_file.write_text("reader\n")
    ctx.config.spray_password_file.write_text("candidate\n")
    ctx.config.spray_users_file.chmod(0o600)
    ctx.config.spray_password_file.chmod(0o600)
    offered = proposals.offer(ctx, [_verdict()], selector="analyst@example.test",
                              hosts=["192.0.2.20"])[0]
    assert str(ctx.config.spray_password_file) not in offered["command"]
    assert str(ctx.config.spray_users_file) not in offered["command"]
    body = proposals.load(tmp_path, offered["id"])
    assert body["private_inputs"]["spray_password_file"]["path"] == str(ctx.config.spray_password_file)

    @contextmanager
    def scope(config, _selector):
        yield config, {"source_technique": "START"}

    seen = {}
    monkeypatch.setattr(cli, "credential_scope", scope)
    monkeypatch.setattr(cli, "_dispatch", lambda _args, config: seen.update(
        users=config.spray_users_file, password=config.spray_password_file) or 0)
    assert cli.main(["run", "PASSWORD-SPRAY", "--domain", "example.test",
                     "--dc-ip", "192.0.2.10", "--output", str(tmp_path),
                     "--as-cred", "analyst@example.test", "--proposal", offered["id"]]) == 0
    assert seen == {"users": ctx.config.spray_users_file,
                    "password": ctx.config.spray_password_file}

    ctx.config.spray_password_file.write_text("different\n")
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=offered["id"],
                         selector="analyst@example.test", technique="PASSWORD-SPRAY")


def test_distinct_observed_targets_get_distinct_reviewable_proposals(tmp_path):
    from purplesploit.validation.findings import NormalizedFinding

    findings = [NormalizedFinding(
        source={}, finding_id=f"observed-{name}", host="ca.example.test",
        technique="ADCS-ESC1", technique_class="adcs", entity={},
        _overrides={"template": name, "ca": "Example-CA", "ca_host": "ca.example.test"})
        for name in ("TemplateA", "TemplateB")]
    offered = proposals.offer(_ctx(tmp_path), [_verdict(), _verdict()],
                              selector="analyst@example.test", hosts=["ca.example.test"],
                              findings=findings)
    assert len({item["id"] for item in offered}) == 2
    assert {item["selectors"]["template"] for item in offered} == {
        "TemplateA", "TemplateB"}

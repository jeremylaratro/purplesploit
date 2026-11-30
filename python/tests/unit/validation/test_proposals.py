"""Cross-command review requires the same identity and live probe evidence."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from purplesploit.validation import proposals
from purplesploit.validation.config import ValidationConfig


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
    finding = proposals.accept(ctx, proposal_id=offered["id"],
                               selector="analyst@example.test", technique="SHARE-LOOT")
    assert finding._overrides == bound["SHARE-LOOT"]

    ctx.config.share_protocol = "smb"
    with pytest.raises(proposals.ProposalError, match="proposal_context_changed"):
        proposals.accept(ctx, proposal_id=offered["id"],
                         selector="analyst@example.test", technique="SHARE-LOOT")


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

"""A TGS stays bound to its SPN through storage, scanning, and execution."""
from __future__ import annotations

import json
import os
import socket
import sys
import types
from pathlib import Path

import pytest

from purplesploit.validation import autopwn, discovery, states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors._credential_common import credentials_from_reveals
from purplesploit.validation.executors._reveal_common import service_ticket_material
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, Capability, ComposableResult, Credential, ExecutorContext,
    ValidationExecutor, ServiceCapability, CAP_CCACHE, CAP_PASSWORD,
)
from purplesploit.validation.executors.share_loot import _impacket_reader
from purplesploit.validation.identity import CredentialScopeError, credential_scope, resolve_credential
from purplesploit.validation.engine.chain_engine import ChainEngine, _StateEntry
from purplesploit.validation.probes import ProbeResult

from .test_autopwn import ExecRunner, forbid
from .test_share_loot import _FakeReader, _Entry, _finding


HOST = "member.example.test"
OTHER = "other.example.test"
MATERIAL = b"private-cache-bytes"


def _cfg(tmp_path, **kwargs):
    fields = dict(domain="example.test", dc_ip="dc.example.test", username="operator",
                  password="operator-secret", output_dir=tmp_path,
                  extra_targets=[HOST, OTHER], share_protocol="smb")
    fields.update(kwargs)
    return ValidationConfig(**fields)


def _stored_ticket(tmp_path, spn="cifs/member.example.test"):
    base = _cfg(tmp_path)
    original = tmp_path / "original.ccache"
    original.write_bytes(MATERIAL)
    reveals = service_ticket_material("RBCD", "admin", original, spn)
    ctx = ExecutorContext(base, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    caps = credentials_from_reveals(ctx, {"_reveal": reveals},
                                    finding=_finding(HOST), params={})
    store = CredentialStore.from_config(base)
    store.upsert(caps)
    original.unlink()
    return base, store


def test_service_ticket_storage_and_command_scope(tmp_path):
    base, store = _stored_ticket(tmp_path)
    assert not (tmp_path / "original.ccache").exists()
    public, = store.list()
    assert public["auth_scope"] == "service"
    assert (public["auth_host"], public["auth_service"]) == (HOST, "cifs")
    assert MATERIAL.decode() not in json.dumps(public)
    with credential_scope(base, "0") as (active, entry):
        assert entry["auth_scope"] == "service"
        assert active.service_auth_host == HOST
        assert active.service_auth_class == "cifs"
        assert active.extra_targets == [HOST]
        assert active.password is None and active.use_kerberos_cache
        assert Path(os.environ["KRB5CCNAME"]).read_bytes() == MATERIAL
    assert not Path(os.environ.get("KRB5CCNAME", "/nonexistent")).exists()


@pytest.mark.parametrize("spn", ["http/member.example.test", "cifs/other.example.test"])
def test_other_service_or_host_cannot_be_offered_to_smb(tmp_path, spn, monkeypatch):
    base, _ = _stored_ticket(tmp_path, spn)
    with credential_scope(base, "0") as (active, _):
        ctx = ExecutorContext(active, runner=None, authorizer=AuthorizedLabProvider(True),
                              output_dir=tmp_path)
        monkeypatch.setattr(discovery, "recon", forbid)
        seen = []

        def probe(_ctx, findings, max_workers=8):
            seen.extend((f.technique, f.host) for f in findings)
            return [ProbeResult(viable=True, reason="applicable") for _ in findings]

        monkeypatch.setattr(discovery.probes_mod, "run_probes", probe)
        verdicts = discovery.build_verdicts(ctx, [HOST, OTHER])
        assert seen == ([] if spn.startswith("http/") else [("SHARE-LOOT", OTHER)])
        assert not any(v.eligible_for_autoexploit for v in verdicts if v.host == HOST)


@pytest.mark.parametrize("protocol,host,service,allowed", [
    ("smb", HOST, "cifs", True),
    ("smb", OTHER, "cifs", False),
    ("smb", HOST, "http", False),
    ("nfs", HOST, "cifs", False),
])
def test_share_execution_accepts_only_same_host_cifs(tmp_path, protocol, host, service, allowed):
    cfg = _cfg(tmp_path, password=None, use_kerberos_cache=True,
               service_auth_host=HOST, service_auth_class=service,
               share_protocol=protocol, extra_targets=[])
    reader = _FakeReader(["Public"], {("Public", ""): [_Entry("readme.txt", False, 4)]})
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    ctx.share_reader_factory = lambda *_: reader
    receipt = get_executor("SHARE-LOOT").run(ctx, _finding(host))
    assert receipt["complete"] is allowed
    assert bool(reader.calls) is allowed
    if not allowed:
        assert "service_ticket_target_unsupported" in receipt["errors"]


def test_service_start_autopwn_scans_only_issuing_host_without_graph(tmp_path, monkeypatch):
    base, _ = _stored_ticket(tmp_path)
    monkeypatch.setattr(autopwn, "collect_identity_graph", forbid)
    scanned = []

    def scan(ctx, hosts):
        scanned.append((ctx.config.service_auth_host, ctx.config.service_auth_class,
                        tuple(hosts)))
        return []

    runner = ExecRunner()
    report = autopwn.execute(base, scope=["dc.example.test", HOST, OTHER],
                             start_selector="0", discover=scan, runner=runner,
                             bloodhound_rescan=True, dangerous=True,
                             warn_fn=lambda _: None)
    assert report["status"] == "empty_frontier"
    assert scanned == [(HOST, "cifs", (HOST,))]
    assert runner.calls == []


def test_invalid_service_entries_fail_before_dispatch(tmp_path):
    base, store = _stored_ticket(tmp_path)
    entry, = store.load()
    for bad in ({"auth_service": ""}, {"auth_host": ""},
                {"secret_type": "password"}, {"auth_service": "http/host"}):
        store._save([{**entry, **bad}])
        with pytest.raises(CredentialScopeError, match="as_cred_invalid_scope"):
            resolve_credential(store, "0")


def test_malformed_spn_never_becomes_domain_credential(tmp_path):
    path = tmp_path / "ticket.ccache"
    path.write_bytes(MATERIAL)
    assert service_ticket_material("RBCD", "admin", path, "bad-spn") == []


def test_distinct_service_classes_get_distinct_automatic_frontiers(tmp_path):
    base = _cfg(tmp_path)
    store = CredentialStore.from_config(base)
    caps = []
    for service in ("cifs", "http"):
        path = tmp_path / (service + ".ccache")
        path.write_bytes(MATERIAL)
        caps.append(Credential(
            state=states.cred_for("admin"), channel=CAP_CCACHE,
            value=str(path), principal="admin", domain="example.test",
            secret_type="ccache", source_technique="RBCD",
            auth_scope="service", auth_host=HOST, auth_service=service))
    frontier = []
    autopwn._extend_frontier(caps, base, store, frontier, set())
    assert len(frontier) == 2
    assert len({identity.key for identity in frontier}) == 2
    assert {store.load()[int(identity.selector)]["auth_service"] for identity in frontier} == {
        "cifs", "http"}


def test_explicit_dns_resolves_transport_without_changing_ticket_spn(tmp_path, monkeypatch):
    calls = []

    class Connection:
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))

        def kerberosLogin(self, *args, **kwargs):
            calls.append((args, kwargs))

    class Resolver:
        def __init__(self, configure):
            assert configure is False

        def resolve(self, host, kind):
            assert (host, kind) == (HOST, "A")
            return ["192.0.2.27"]

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: (_ for _ in ()).throw(
        socket.gaierror("not in system resolver")))
    dns = types.ModuleType("dns")
    dns.resolver = types.SimpleNamespace(Resolver=Resolver)
    monkeypatch.setitem(sys.modules, "dns", dns)
    impacket = types.ModuleType("impacket")
    impacket.__path__ = []
    smb = types.ModuleType("impacket.smbconnection")
    smb.SMBConnection = Connection
    monkeypatch.setitem(sys.modules, "impacket", impacket)
    monkeypatch.setitem(sys.modules, "impacket.smbconnection", smb)
    cfg = _cfg(tmp_path, password=None, use_kerberos_cache=True,
               service_auth_host=HOST, service_auth_class="cifs",
               dns_server="192.0.2.53")
    _impacket_reader(cfg, HOST, 10)
    assert calls[0][0] == (HOST, "192.0.2.27")
    assert calls[1][1]["useCache"] is True


def test_chain_engine_consumes_service_ticket_only_for_exact_smb_service(tmp_path):
    cfg = _cfg(tmp_path, extra_targets=[HOST])
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    state = states.local_admin_for(HOST)
    finding = _finding(HOST)
    share = get_executor("SHARE-LOOT")
    assert state in share.chain_pre(ctx, finding)
    paths = ChainEngine([get_executor("S4U2SELF"), share],
                        goal=states.S_LOOTED_CREDS).search(
                            ctx, lambda edge: finding)
    assert [edge.technique for edge in paths[-1]] == ["S4U2SELF", "SHARE-LOOT"]

    def accepted(service="cifs", host=HOST, protocol="smb", targets=None):
        cap = Credential(state=state, channel=CAP_CCACHE, value="/private/ticket.ccache",
                         principal="admin", domain="example.test", secret_type="ccache",
                         auth_scope="service", auth_host=host, auth_service=service)
        active = ExecutorContext(_cfg(tmp_path, share_protocol=protocol,
                                      extra_targets=targets if targets is not None else [HOST]),
                                 runner=None, authorizer=AuthorizedLabProvider(True),
                                 output_dir=tmp_path)
        return ChainEngine._consume(share, frozenset({state}),
                                    {state: _StateEntry(cap, "S4U2SELF")}, active, finding)

    assert accepted()
    assert not accepted(host=OTHER)
    assert not accepted(service="http")
    assert not accepted(protocol="nfs")
    assert not accepted(targets=[HOST, OTHER])
    cap = Credential(state=state, channel=CAP_CCACHE, value="/private/ticket.ccache",
                     principal="admin", domain="example.test", secret_type="ccache",
                     auth_scope="service", auth_host=HOST, auth_service="cifs")
    assert not ChainEngine._consume(get_executor("DCSYNC"), frozenset({state}),
                                    {state: _StateEntry(cap, "S4U2SELF")}, ctx, finding)


def test_chain_engine_scopes_python_client_cache_and_restores_ambient(tmp_path, monkeypatch):
    ticket = tmp_path / "service.ccache"
    ticket.write_bytes(MATERIAL)
    monkeypatch.setenv("KRB5CCNAME", "/ambient/cache")
    local_state = states.local_admin_for(HOST)

    class Front(ValidationExecutor):
        technique = "TEST-FRONT"
        pre = frozenset({states.S0_USER_CREDS})
        eff = frozenset({local_state})

        def param_specs(self, ctx, finding):
            return []

        def execute(self, ctx, finding, params):
            raise AssertionError("synthetic front uses run_composable")

        def run_composable(self, ctx, finding, overrides=None):
            credential = ServiceCapability(state=local_state, channel=CAP_CCACHE,
                                           value=str(ticket), principal="admin",
                                           domain="example.test", auth_host=HOST,
                                           auth_service="cifs")
            return ComposableResult(receipt={"mutation": {"applied": False}},
                                    complete=True, capabilities=[credential],
                                    teardown_obligation=None, executor=self)

    class Terminal(ValidationExecutor):
        technique = "TEST-TERMINAL"
        pre = frozenset({local_state})
        eff = frozenset({states.S_LOOTED_CREDS})
        accepts_service_auth = True

        def param_specs(self, ctx, finding):
            return []

        def execute(self, ctx, finding, params):
            raise AssertionError("synthetic terminal uses run_composable")

        def accepts_service_credential(self, ctx, finding, credential):
            return (credential.auth_host == finding.host and
                    credential.auth_service == "cifs")

        def run_composable(self, ctx, finding, overrides=None):
            assert ctx.config.username == "admin"
            assert ctx.config.password is None
            assert ctx.config.service_auth_host == HOST
            assert ctx.config.service_auth_class == "cifs"
            assert ctx.input_caps["ccache"] == str(ticket)
            assert ctx.env["KRB5CCNAME"] == str(ticket)
            assert os.environ["KRB5CCNAME"] == str(ticket)
            return ComposableResult(
                receipt={"mutation": {"applied": False}}, complete=True,
                capabilities=[Capability(states.S_LOOTED_CREDS, CAP_PASSWORD,
                                         "found-secret", "another-user")],
                teardown_obligation=None, executor=self)

    cfg = _cfg(tmp_path, extra_targets=[HOST])
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    report = ChainEngine([Front(), Terminal()], goal=states.S_LOOTED_CREDS).run(
        ctx, lambda edge: _finding(HOST))
    assert report.reached and report.path == ["TEST-FRONT", "TEST-TERMINAL"]
    assert os.environ["KRB5CCNAME"] == "/ambient/cache"
    assert str(ticket) not in json.dumps(report.to_dict())

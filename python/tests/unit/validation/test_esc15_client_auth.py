"""ESC15 direct policy injection must prove the mapped Schannel identity."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.inputs import finding_from_inputs
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import get_probe


def _pfx(policy):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "victim")])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(days=1)))
    if policy:
        builder = builder.add_extension(x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.4.1.311.21.10"),
            bytes.fromhex("300c300a06082b06010505070302")), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return pkcs12.serialize_key_and_certificates(
        b"test", key, cert, None, serialization.NoEncryption())


class _Runner:
    def __init__(self, material, *, mapped="victim", fail_request=False):
        self.material, self.mapped, self.fail_request = material, mapped, fail_request
        self.calls = []
        self.ctx = None

    def run(self, argv, *, timeout=None, cwd=None, input_data=None):
        self.calls.append(list(argv))
        if argv[:2] == ["certipy-ad", "req"]:
            assert self.ctx._pending_teardown is not None
            Path(cwd, "issued.pfx").write_bytes(self.material)
            if self.fail_request:
                return RunResult(1, stdout="Successfully requested certificate")
            return RunResult(0, stdout=(
                "Successfully requested certificate\nRequest ID is 42\n"
                "Saved certificate and private key to 'issued.pfx'\n"))
        if argv[:2] == ["certipy-ad", "auth"]:
            assert input_data == "exit\n"
            return RunResult(0, stdout=(
                "SAN UPN: victim@example.test\n"
                f"Authenticated to ldaps://dc.example.test as: u:EXAMPLE\\{self.mapped}\n"))
        raise AssertionError("unexpected command")


def _setup(tmp_path, runner):
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.10",
                           username="operator", password="private-operator-password",
                           output_dir=tmp_path)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    runner.ctx = ctx
    edge = get_executor("ADCS-ESC15-CLIENT-AUTH")
    finding = finding_from_inputs(ctx, edge, target="ca.example.test", params={
        "ca": "EXAMPLE-CA", "template": "V1Template", "impersonate": "victim"})
    return edge, ctx, finding


def test_operator_binding_and_policy_request(tmp_path):
    runner = _Runner(_pfx(True))
    edge, ctx, finding = _setup(tmp_path, runner)
    assert get_probe(edge.technique).technique == edge.technique
    plan = edge.plan(ctx, finding)
    assert plan.params["template"].value == "V1Template"
    assert "target_host" not in plan.params
    receipt = edge.run(ctx, finding)
    assert receipt["complete"] is True
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert [step["name"] for step in receipt["steps"]] == [
        "cert_request", "client_auth_policy_check", "schannel_auth",
        "destroy_key_material"]
    assert runner.calls[0][runner.calls[0].index("-application-policies") + 1] == (
        "1.3.6.1.5.5.7.3.2")
    assert not list(tmp_path.glob("*.pfx"))
    assert "private-operator-password" not in json.dumps(receipt)


@pytest.mark.parametrize("policy,mapped,fail_request,expected_calls", [
    (False, "victim", False, 1),
    (True, "another", False, 2),
    (True, "victim", True, 1),
])
def test_absent_policy_wrong_mapping_or_failed_request_never_completes(
        tmp_path, policy, mapped, fail_request, expected_calls):
    runner = _Runner(_pfx(policy), mapped=mapped, fail_request=fail_request)
    edge, ctx, finding = _setup(tmp_path, runner)
    receipt = edge.run(ctx, finding)
    assert receipt["complete"] is False
    assert not (receipt["terminal_fact"] or {}).get("ok")
    assert len(runner.calls) == expected_calls
    assert not list(tmp_path.glob("*.pfx"))


def test_template_is_required_without_finding_selector(tmp_path):
    runner = _Runner(_pfx(True))
    edge, ctx, _ = _setup(tmp_path, runner)
    finding = NormalizedFinding(source={}, finding_id="unbound",
                                host="ca.example.test", technique=edge.technique,
                                technique_class="adcs", entity={"ca": "EXAMPLE-CA"})
    with pytest.raises(ValueError, match="template: a value is required"):
        edge.plan(ctx, finding)


def test_interrupted_request_recovers_issued_key_material(tmp_path):
    class Interrupted(_Runner):
        def run(self, argv, **kwargs):
            if argv[:2] == ["certipy-ad", "req"]:
                super().run(argv, **kwargs)
                raise KeyboardInterrupt
            return super().run(argv, **kwargs)

    runner = Interrupted(_pfx(True))
    edge, ctx, finding = _setup(tmp_path, runner)
    with pytest.raises(KeyboardInterrupt):
        edge.run(ctx, finding)
    assert ctx._last_artifact["mutation"]["rollback"]["verified"] is True
    assert not list(tmp_path.glob("*.pfx"))


def test_successful_mapping_with_unverified_cleanup_is_incomplete(tmp_path, monkeypatch):
    runner = _Runner(_pfx(True))
    edge, ctx, finding = _setup(tmp_path, runner)
    monkeypatch.setattr(edge, "_destroy_key_material", lambda paths, steps: False)
    receipt = edge.run(ctx, finding)
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["complete"] is False
    assert receipt["mutation"]["dirty"] is True
    Path(tmp_path, "issued.pfx").unlink(missing_ok=True)

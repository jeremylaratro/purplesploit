"""ESC15 binds independently and verifies the issued agent certificate policy."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import AuthorizedLabProvider, ExecutorContext
from purplesploit.validation.inputs import finding_from_inputs
from purplesploit.validation.probes import get_probe
from .test_t2a1_adcs import _Runner, _setup


def test_esc15_dispatch_and_two_stage_plan(tmp_path):
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.1",
                           username="operator", password="test-only")
    ctx = ExecutorContext(cfg, None, AuthorizedLabProvider(True), tmp_path)
    executor = get_executor("ADCS-ESC15")
    finding = finding_from_inputs(
        ctx, executor, target="ca.example.test",
        params={"ca": "EXAMPLE-CA", "impersonate": "victim"})
    plan = executor.plan(ctx, finding)
    requests = executor._requests(cfg, {k: p.value for k, p in plan.params.items()})
    assert plan.params["template"].value == "WebServer"
    assert plan.params["on_behalf_template"].value == "User"
    assert len(requests) == 2
    assert requests[0][2][-2:] == ["-application-policies", "1.3.6.1.4.1.311.20.2.1"]
    assert requests[1][2][:2] == ["-on-behalf-of", "EXAMPLE\\victim"]
    assert get_probe("ADCS-ESC15").technique == "ADCS-ESC15"


@pytest.mark.parametrize("agent_policy", [True, False])
def test_esc15_requires_agent_policy_in_issued_certificate(tmp_path, agent_policy):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(days=1)))
    if agent_policy:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("1.3.6.1.4.1.311.21.10"),
                bytes.fromhex("300e300c060a2b060104018237140201")),
            critical=False)
    cert = builder.sign(key, hashes.SHA256())
    pfx = pkcs12.serialize_key_and_certificates(
        b"test", key, cert, None, serialization.NoEncryption())
    path = tmp_path / "test.pfx"
    path.write_bytes(pfx)
    executor = get_executor("ADCS-ESC15")
    assert executor._certificate_check("agent_request", str(path)) == (
        "agent_policy_check", agent_policy)
    assert executor._certificate_check("cert_request", str(path)) is None


def test_esc15_missing_policy_stops_before_victim_request_and_cleans_key(tmp_path):
    executor, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC15", _Runner())
    receipt = executor.run(ctx, finding, {"impersonate": "victim"})
    assert receipt["complete"] is False
    assert receipt["terminal_fact"] is None
    assert "agent_policy_check_failed" in receipt["errors"]
    assert [step["name"] for step in receipt["steps"]] == [
        "agent_request", "agent_policy_check"]
    assert runner.requests == 1
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert not list(tmp_path.glob("*.pfx"))

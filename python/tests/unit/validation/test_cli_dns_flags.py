"""Operator CLI exposes the existing Kerberos resolver settings."""

from purplesploit.validation.cli import build_config, build_parser
from purplesploit.validation.netresolve import nxc_kerberos_flags


def test_run_cli_passes_dns_and_kdc_to_kerberos_tools():
    args = build_parser().parse_args([
        "run", "GENERIC-ALL", "--domain", "example.test",
        "--dc-ip", "198.51.100.10", "--target", "ca.example.test",
        "--dns-server", "198.51.100.53", "--kdc-host", "dc.example.test",
    ])
    config = build_config(args)
    assert config.dns_server == "198.51.100.53"
    assert config.kdc_host == "dc.example.test"
    assert nxc_kerberos_flags(config) == [
        "--kdcHost", "dc.example.test", "--dns-server", "198.51.100.53"]

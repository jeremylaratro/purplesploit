"""Operator CLI exposes the existing Kerberos resolver settings."""

from purplesploit.validation.cli import build_config, build_parser
from purplesploit.validation.credential_store import FrameworkCredentialStore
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


def test_validate_cli_defaults_to_canonical_framework_store(monkeypatch, tmp_path):
    monkeypatch.setenv("PURPLESPLOIT_DATA_DIR", str(tmp_path))
    args = build_parser().parse_args([
        "run", "LAPS", "--domain", "example.test", "--dc-ip", "192.0.2.10",
        "--target", "192.0.2.20",
    ])
    config = build_config(args)
    assert isinstance(config._credential_store, FrameworkCredentialStore)
    assert config._credential_store.database.db_path == str(tmp_path / "framework.db")


def test_validate_cli_explicit_legacy_store_remains_opt_in(monkeypatch, tmp_path):
    monkeypatch.setenv("PURPLESPLOIT_DATA_DIR", str(tmp_path / "shared"))
    args = build_parser().parse_args([
        "run", "LAPS", "--domain", "example.test", "--dc-ip", "192.0.2.10",
        "--target", "192.0.2.20", "--cred-store-dir", str(tmp_path / "legacy"),
    ])
    assert build_config(args)._credential_store is None

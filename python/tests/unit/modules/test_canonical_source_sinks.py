"""Regression coverage for module discoveries entering canonical stores."""

from purplesploit.core.database import Database
from purplesploit.core.framework import Framework
from purplesploit.modules.ad.kerbrute import KerbruteModule
from purplesploit.modules.osint.crtsh import CrtshModule
from purplesploit.modules.osint.dnsdumpster import DNSDumpsterModule
from purplesploit.modules.web.wpscan import WPScanModule


def _framework(tmp_path):
    return Framework(
        db_path=str(tmp_path / "framework.db"),
        plugins_dir=tmp_path / "plugins",
        plugin_config_dir=tmp_path / "plugin-config",
    )


def test_kerbrute_discovery_survives_framework_refresh(tmp_path):
    framework = _framework(tmp_path)
    module = KerbruteModule(framework)
    module.set_option("DOMAIN", "corp.example")
    module._add_credential("alice", "Recovered-Password")
    framework.database.close()

    refreshed = Database(str(tmp_path / "framework.db"))
    try:
        records = refreshed.get_credentials()
        assert [(item["username"], item["domain"], item["scope"])
                for item in records] == [("alice", "corp.example", "domain")]
    finally:
        refreshed.close()


def test_wpscan_discovery_survives_framework_refresh(tmp_path):
    framework = _framework(tmp_path)
    module = WPScanModule(framework)
    module.set_option("URL", "https://wordpress.example/login")
    module._add_credential("editor", "Recovered-Password")
    framework.database.close()

    refreshed = Database(str(tmp_path / "framework.db"))
    try:
        record = refreshed.get_credentials()[0]
        assert record["username"] == "editor"
        assert record["scope"] == "local"
        assert record["local_host"] == "wordpress.example"
    finally:
        refreshed.close()


def test_crtsh_export_survives_framework_refresh(tmp_path, monkeypatch):
    framework = _framework(tmp_path)
    module = CrtshModule(framework)
    monkeypatch.setattr(module, "op_subdomains", lambda: {
        "success": True,
        "data": {"subdomains": ["api.example", "www.example"]},
    })
    result = module.op_export_targets()
    framework.database.close()

    refreshed = Database(str(tmp_path / "framework.db"))
    try:
        assert result["data"]["added"] == 2
        assert {item["identifier"] for item in refreshed.get_targets()} == {
            "https://api.example", "https://www.example",
        }
    finally:
        refreshed.close()


def test_dnsdumpster_export_writes_network_and_web_targets(tmp_path, monkeypatch):
    framework = _framework(tmp_path)
    module = DNSDumpsterModule(framework)
    monkeypatch.setattr(module, "op_subdomains", lambda: {
        "success": True,
        "data": {"subdomains": [{"hostname": "api.example", "ip": "192.0.2.8"}]},
    })
    result = module.op_export_targets()
    framework.database.close()

    refreshed = Database(str(tmp_path / "framework.db"))
    try:
        assert result["data"]["added"] == 2
        assert {(item["type"], item["identifier"])
                for item in refreshed.get_targets()} == {
            ("network", "192.0.2.8"),
            ("web", "https://api.example"),
        }
    finally:
        refreshed.close()

"""Default web, CLI, TUI, and validation inventory must be one physical store."""

from argparse import Namespace

from fastapi.testclient import TestClient

from purplesploit.core.database import canonical_database_path
from purplesploit.core.framework import Framework
from purplesploit.main import _database_path
from purplesploit.services.server import build_application
from purplesploit.validation.cli import _bind_canonical_store
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import FrameworkCredentialStore


def test_default_surfaces_share_created_inventory(monkeypatch, tmp_path):
    """Create in web, then read the same rows through every default surface."""
    monkeypatch.delenv("PURPLESPLOIT_DATA_DIR", raising=False)
    monkeypatch.delenv("PURPLESPLOIT_DB", raising=False)
    monkeypatch.setenv(
        "PURPLESPLOIT_HOME", str(tmp_path / "home" / ".purplesploit")
    )
    expected = tmp_path / "home" / ".purplesploit" / "framework.db"
    assert canonical_database_path() == expected

    app = build_application(insecure=True)
    client = TestClient(app)
    target = client.post("/api/v1/targets", json={
        "name": "shared-dc", "ip": "192.0.2.10", "domain": "example.test",
        "dc_ip": "192.0.2.10", "role": "domain_controller",
    })
    assert target.status_code == 201
    credential = client.post("/api/v1/credentials", json={
        "name": "shared-operator", "username": "alice", "password": "secret",
        "domain": "example.test", "dcip": "192.0.2.10",
    })
    assert credential.status_code == 201
    assert app.state.registry_surface.framework.database.db_path == str(expected)

    from purplesploit import registry_cli

    _broker, cli_framework = registry_cli._build()
    tui_framework = Framework(db_path=_database_path())
    try:
        for framework in (cli_framework, tui_framework):
            assert framework.database.db_path == str(expected)
            assert {row["identifier"] for row in framework.database.get_targets()} == {
                "192.0.2.10"
            }
            assert {row["username"] for row in framework.database.get_credentials()} == {
                "alice"
            }

        validation = _bind_canonical_store(
            ValidationConfig(domain="example.test", dc_ip="192.0.2.10"),
            Namespace(cred_store_dir=None, cred_store_file=None),
        )
        assert isinstance(validation._credential_store, FrameworkCredentialStore)
        assert validation._credential_store.database.db_path == str(expected)
        assert {row["principal"] for row in validation._credential_store.list()} == {
            "alice"
        }
    finally:
        cli_framework.cleanup()
        tui_framework.cleanup()
        app.state.registry_surface.framework.cleanup()


def test_explicit_data_directory_still_wins(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "PURPLESPLOIT_HOME", str(tmp_path / "home" / ".purplesploit")
    )
    monkeypatch.setenv("PURPLESPLOIT_DATA_DIR", str(tmp_path / "engagement"))
    assert canonical_database_path() == tmp_path / "engagement" / "framework.db"

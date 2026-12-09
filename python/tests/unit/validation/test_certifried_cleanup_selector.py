"""An operator may select a distinct stored identity for CERTIFRIED cleanup."""
import json
import secrets

from purplesploit.validation.cli import build_config, build_parser
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors.base import Credential, CAP_PASSWORD
from purplesploit.validation import states


def test_cleanup_selector_resolves_privately_without_changing_attack_identity(tmp_path):
    secret = secrets.token_hex(12)
    store = CredentialStore(tmp_path / "cred-store" / "creds.json")
    store.upsert([Credential(state=states.S0_USER_CREDS, channel=CAP_PASSWORD,
                             value=secret, principal="admin@essos.local",
                             domain="essos.local", secret_type="password",
                             source_technique="OPERATOR")])
    args = build_parser().parse_args([
        "run", "CERTIFRIED", "--domain", "essos.local", "--dc-ip", "192.0.2.10",
        "--user", "ordinary", "--output", str(tmp_path),
        "--cred-store-file", str(store.path),
        "--cleanup-as-cred", "admin@essos.local",
    ])
    cfg = build_config(args)
    assert cfg.username == "ordinary"
    assert cfg.cleanup_username == "admin"
    assert cfg.cleanup_password == secret
    assert secret not in json.dumps(cfg.redacted())
    assert not any(key.startswith("cleanup_") for key in cfg.redacted())

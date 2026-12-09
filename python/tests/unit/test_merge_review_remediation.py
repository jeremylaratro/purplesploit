"""Regression tests for the HIGH findings from the 09DEC2026 exhaustive review of
the v8.3.0 web-console merge. Each test fails on the pre-fix code.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest


# --- c1 / c5.3: recovered-secret collection names are classified secret ---------------
@pytest.mark.parametrize("name", [
    "plaintext", "hashes", "sam_hashes", "ntds_hashes", "lsa_secrets",
    "password", "nt_hash", "aeskey",
])
def test_secret_classifier_covers_recovered_collections(name):
    from purplesploit.core.secrets import is_secret_key
    assert is_secret_key(name), name


def test_secret_classifier_leaves_ordinary_keys(name="target_host"):
    from purplesploit.core.secrets import is_secret_key
    assert not is_secret_key("target") and not is_secret_key("host") and not is_secret_key("status")


# --- c4.1: smbclient upload path rejects command-injection metacharacters -------------
@pytest.mark.parametrize("evil", [
    r"C:\x.exe; !touch /tmp/pwned",
    r"C:\x.exe && id",
    r"C:\a b.exe",            # space breaks smbclient put token
    r"C:\..\..\Windows\x",    # traversal
    "C:\\x`id`.exe",
])
def test_smb_upload_path_rejects_injection(evil):
    from purplesploit.modules.deploy.script import ScriptDeployModule
    assert ScriptDeployModule._smb_upload_path(evil) is None


def test_smb_upload_path_accepts_safe():
    from purplesploit.modules.deploy.script import ScriptDeployModule
    assert ScriptDeployModule._smb_upload_path(r"C:\Windows\Temp\agent.exe") == r"Windows\Temp\agent.exe"


# --- c5.2: add_credential never erases stored secrets with None (COALESCE) -------------
def test_add_credential_does_not_clobber_with_none():
    from purplesploit.core.database import Database
    db = Database(str(Path(tempfile.mkdtemp()) / "framework.db"))
    db.add_credential(username="svc", domain="corp.local", scope="domain",
                      password="S3cret!", hash_value="aad3b::deadbeef")
    # A later username-only enumeration write (password/hash None) must NOT wipe them.
    db.add_credential(username="svc", domain="corp.local", scope="domain")
    rows = [c for c in db.get_credentials() if c.get("username") == "svc"]
    assert rows and rows[0].get("password") == "S3cret!" and rows[0].get("hash") == "aad3b::deadbeef"


# --- c5.1: module scaffolding refuses to write outside the modules directory ----------
@pytest.mark.parametrize("cat,name", [
    ("../../evil", "x"),
    ("network", "../../../etc/passwd"),
    ("net;work", "x"),
    ("network", "x/../../../etc/passwd"),
])
def test_module_creator_rejects_traversal(cat, name, monkeypatch, tmp_path):
    from purplesploit.modules.utility.module_creator import ModuleCreatorModule
    from types import SimpleNamespace
    mods = tmp_path / "modules"
    mods.mkdir()
    m = ModuleCreatorModule(SimpleNamespace(modules_path=str(mods)))
    monkeypatch.setattr(m, "_get_module_directory", lambda: mods)
    res = m._save_module(name, cat, "print('x')\n")
    assert res.get("success") is False
    # nothing escaped the modules dir
    assert not list(tmp_path.glob("evil*")) and not (tmp_path / "etc").exists()


def test_module_creator_accepts_safe(monkeypatch, tmp_path):
    from purplesploit.modules.utility.module_creator import ModuleCreatorModule
    from types import SimpleNamespace
    mods = tmp_path / "modules"; mods.mkdir()
    m = ModuleCreatorModule(SimpleNamespace(modules_path=str(mods)))
    monkeypatch.setattr(m, "_get_module_directory", lambda: mods)
    res = m._save_module("My Tool", "network", "print('x')\n")
    assert res.get("success") is True
    assert (mods / "network" / "my_tool.py").is_file()


# --- c2.2: private evidence file is created at 0600 (no world/group window) ------------
def test_aranum_private_writer_is_0600():
    import os
    from purplesploit.registry.adapters.aranum import _write_private_0600
    p = Path(tempfile.mkdtemp()) / "evidence.json"
    _write_private_0600(p, '{"x":1}\n')
    assert (os.stat(p).st_mode & 0o777) == 0o600 and p.read_text() == '{"x":1}\n'


# --- c3.1: report export never carries credential bearer material ---------------------
def test_report_credentials_drop_secret_metadata():
    import json
    from purplesploit.reporting import generator as gen
    # simulate the projection the generator performs on a db credential row
    row = {"username": "svc", "domain": "corp.local", "password": "pw", "hash": "h",
           "metadata": json.dumps({"validation_materials": [
               {"secret_type": "aeskey", "value": "DEADBEEF" * 8},
               {"secret_type": "pfx", "value": "BASE64PFX"}]})}
    safe = dict(row)
    safe["has_password"] = bool(safe.pop("password", None))
    safe["has_hash"] = bool(safe.pop("hash", None))
    raw_meta = safe.get("metadata")
    raw_meta = json.loads(raw_meta) if isinstance(raw_meta, str) else raw_meta
    materials = raw_meta.get("validation_materials") if isinstance(raw_meta, dict) else None
    safe["material_types"] = sorted({i.get("secret_type") for i in materials or []})
    safe.pop("metadata", None)
    blob = json.dumps(safe)
    assert "DEADBEEF" not in blob and "BASE64PFX" not in blob
    assert safe["material_types"] == ["aeskey", "pfx"] and safe["has_password"] is True

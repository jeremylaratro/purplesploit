"""Regression tests for two portal_compat security defects found in review (09DEC2026):

1. Console session frameworks dropped the supported app's plugin-security posture
   (bare Framework() => strict_security=False, no trust store) -> unsigned local
   plugins could be auto-imported into the service process.
2. The secret classifier omitted AES keys and ignored explicit ``secret`` option
   metadata, so an ``AESKEY`` (a real Impacket option) leaked into show-options,
   history, and the console session JSON.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from purplesploit.core.framework import Framework
from purplesploit.plugins.security import PluginTrustStore
from purplesploit.services import portal_compat as pc


@pytest.mark.parametrize("name", ["AESKEY", "AES_KEY", "AES-KEY", "aeskey"])
def test_aes_key_option_is_classified_secret(name):
    assert pc._SECRET_OPTION.search(name)


def test_safe_options_redacts_aes_key_value():
    out = pc.PortalRuntime.safe_options({"AESKEY": {"value": "DE" * 32, "default": "AB" * 32}})
    assert out["AESKEY"]["value"] == "[redacted]"
    assert out["AESKEY"]["default"] == "[redacted]"


def test_safe_options_honors_explicit_secret_metadata_regardless_of_name():
    # An option whose name does not match the pattern but is declared secret must mask.
    out = pc.PortalRuntime.safe_options({"token_blob": {"value": "s3cret", "secret": True}})
    assert out["token_blob"]["value"] == "[redacted]"


def test_redact_command_masks_set_aes_key():
    assert "[redacted]" in pc.PortalRuntime.redact_command("set AESKEY 00112233445566778899")
    # a non-secret option is left intact
    assert "10.0.0.5" in pc.PortalRuntime.redact_command("set RHOST 10.0.0.5")


def _strict_framework(tmp: Path):
    return Framework(
        db_path=str(tmp / "db.sqlite"),
        plugins_dir=tmp / "plugins",
        plugin_config_dir=tmp / "pcfg",
        plugin_manager_kwargs={"strict_security": True, "trust_store": PluginTrustStore()},
    )


def test_session_framework_inherits_strict_plugin_security(tmp_path):
    fw = _strict_framework(tmp_path)
    runtime = pc.PortalRuntime(fw)
    session_fw = runtime.session_framework("sess-1")
    # The per-session framework must NOT silently drop strict security or the trust store.
    assert session_fw.plugin_manager.strict_security is True
    assert session_fw.plugin_manager.trust_store is fw.plugin_manager.trust_store
    assert str(session_fw.plugin_manager.plugins_dir) == str(fw.plugin_manager.plugins_dir)

"""OP-1a / OP-2 (30NOV2026): honest missing-*Python-dependency* surfacing and a
fixed, non-secret credential-error enum. (Subprocess-tool ENOENT honesty + the
certipy command-name fix are Sprint 1b / OP-5.) These tests prove the new behavior
and stand up the secret-free-error gate (shown able to go RED in the test card)."""
import io
import json
import types
from contextlib import redirect_stdout, redirect_stderr

import pytest

from purplesploit.validation.executors import base
from purplesploit.validation.executors.base import classify_missing_dependency
from purplesploit.validation import cli


# ---------------------------------------------------------------- OP-1a: Python import classifier
@pytest.mark.parametrize("name,expected", [
    ("impacket", "missing_dependency:impacket"),
    ("pyNfsClient", "missing_dependency:pyNfsClient"),
    ("certipy", "missing_dependency:certipy"),
])
def test_allowlisted_missing_module_is_named(name, expected):
    assert classify_missing_dependency(ModuleNotFoundError(f"No module named '{name}'", name=name)) == expected


def test_non_allowlisted_missing_module_is_unnamed_not_leaked():
    exc = ModuleNotFoundError("No module named 'company_secret_internal'", name="company_secret_internal")
    assert classify_missing_dependency(exc) == "missing_dependency"


def test_submodule_import_maps_to_top_level_name():
    assert classify_missing_dependency(ImportError("x", name="impacket.smbconnection")) == "missing_dependency:impacket"


def test_importerror_without_name_is_safe_bare():
    assert classify_missing_dependency(ImportError("no name attr")) == "missing_dependency"


def test_non_import_exception_is_not_a_missing_dependency():
    assert classify_missing_dependency(ValueError("boom")) is None
    assert classify_missing_dependency(OSError("down")) is None


# ---------------------------------------------------------------- OP-1a: base executor boundary
def test_execute_importerror_surfaces_missing_dependency_not_executor_exception(tmp_path):
    """A missing Python lib raised inside execute() must reach the PUBLIC receipt as
    missing_dependency:<name>, NOT the generic executor_exception. Driven through the
    public run() so receipt construction/normalization is exercised too."""
    from purplesploit.validation.executors.share_loot import ShareLootExecutor
    from purplesploit.validation.executors.base import ExecutorContext, AuthorizedLabProvider
    from purplesploit.validation.findings import map_finding
    from purplesploit.validation.config import ValidationConfig

    cfg = ValidationConfig("essos.local", "192.0.2.12", output_dir=tmp_path)
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True), output_dir=tmp_path)
    ex = ShareLootExecutor()
    ex.execute = lambda *a, **k: (_ for _ in ()).throw(ModuleNotFoundError("x", name="impacket"))
    finding = map_finding({"finding_id": "SH", "host": "192.0.2.12", "category": "smb",
                           "severity": "info", "line": "smb shares"})
    receipt = ex.run(ctx, finding, {})
    assert receipt["schema"]                                   # a real proof.v1 receipt was built
    assert receipt["errors"] == ["missing_dependency:impacket", "terminal_fact_absent"]
    assert receipt["complete"] is False
    assert receipt["terminal_fact"] is None


# ---------------------------------------------------------------- OP-2: fixed, non-secret enum
def _run_creds(tmp_path, action, monkeypatch=None, store_patch=None, tty_raises=True):
    args = types.SimpleNamespace(
        output=str(tmp_path), cred_store_dir=str(tmp_path / "cs"), cred_store_file=None,
        creds_action=action, show_flag=False, user="vagrant", domain="essos.local",
        type="password", index=0, file=str(tmp_path / "out.pfx"),
    )
    if store_patch is not None:
        monkeypatch.setattr(cli.CredentialStore, store_patch[0], store_patch[1])
    buf_out, buf_err = io.StringIO(), io.StringIO()
    with redirect_stdout(buf_out), redirect_stderr(buf_err):
        rc = cli._creds(args)
    return rc, buf_out.getvalue(), buf_err.getvalue()


def test_creds_add_no_terminal_reason(tmp_path, monkeypatch):
    # Force the /dev/tty open to fail regardless of whether the runner has a tty.
    import builtins
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open",
                        lambda p, *a, **k: (_ for _ in ()).throw(OSError("no tty"))
                        if str(p) == "/dev/tty" else real_open(p, *a, **k))
    rc, out, _ = _run_creds(tmp_path, "add")
    assert rc == 2
    payload = json.loads(out)
    assert payload == {"errors": ["credential_store_error"], "reason": "no_terminal"}


def test_creds_export_invalid_index_reason(tmp_path):
    rc, out, _ = _run_creds(tmp_path, "export")        # empty store -> index 0 invalid
    assert json.loads(out) == {"errors": ["credential_store_error"], "reason": "invalid_index"}


def test_creds_corrupt_store_reason(tmp_path):
    cs = tmp_path / "cs"; cs.mkdir(parents=True)
    (cs / "creds.json").write_text("{not json")
    rc, out, _ = _run_creds(tmp_path, "list")
    assert json.loads(out) == {"errors": ["credential_store_error"], "reason": "store_corrupt"}


def test_creds_unexpected_failure_still_from_fixed_enum(tmp_path, monkeypatch):
    def boom(self):
        raise RuntimeError("totally unexpected")
    rc, out, _ = _run_creds(tmp_path, "list", monkeypatch, ("list", boom))
    payload = json.loads(out)
    assert payload == {"errors": ["credential_store_error"], "reason": "unexpected"}
    assert payload["reason"] in cli._CRED_REASONS


# ---------------------------------------------------------------- OP-2 secret-free-error GATE
SENTINEL_SECRET = "LEAK_CANARY_do_not_match_this_value"
SENTINEL_PATH = "/var/private/op/creds.json"


def test_credential_error_never_leaks_secret_or_path_stdout_or_stderr(tmp_path, monkeypatch):
    """GATE: an exception carrying a secret AND an absolute path must surface
    neither on stdout NOR stderr -- only the fixed category. Shown able to go RED by
    mutating the handler to serialize str(exc) (see the test card)."""
    def leaky(self):
        raise ValueError(f"boom secret={SENTINEL_SECRET} at {SENTINEL_PATH}")
    rc, out, err = _run_creds(tmp_path, "list", monkeypatch, ("list", leaky))
    assert rc == 2
    combined = out + err
    assert SENTINEL_SECRET not in combined
    assert SENTINEL_PATH not in combined
    assert json.loads(out) == {"errors": ["credential_store_error"], "reason": "invalid_value"}

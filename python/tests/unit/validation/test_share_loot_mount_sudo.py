"""SHARE-LOOT S2 BUG-0 (sudo-wrapped mount/umount) + BUG-1 (SMB mount hardening).

A venv operator cannot run the whole crawl process as root (`sudo <venv-cli>` runs
root's interpreter, not the venv's), so mount mode elevates ONLY the mount/umount
syscall via `sudo -n`, keeping the Python/crawl process unprivileged. The classification
must stay honest (finding #6-style): a `sudo -n` refusal or NT-hash-only SMB auth are
distinct fail-closed signals, never a false success and never a misleading "unreachable".
"""
from __future__ import annotations

import os

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.cli import build_parser, build_config
from purplesploit.validation.findings import map_finding
from purplesploit.validation.executors import get_executor, mount_reader
from purplesploit.validation.executors.base import ExecutorContext, AuthorizedLabProvider, RunResult
from purplesploit.validation.executors.mount_reader import MountReader


HOST = "fs01.north.sevenkingdoms.local"


class _FakeDiscovery:
    def __init__(self, shares):
        self.shares = list(shares)
        self.closed = False
    def list_shares(self):
        return list(self.shares)
    def close(self):
        self.closed = True


class _RecordRunner:
    """Records argv; returns a fixed RunResult (so a sudo refusal can be simulated with
    NO real mount)."""
    def __init__(self, result=None):
        self.calls = []
        self._result = result if result is not None else RunResult(returncode=0)
    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(list(argv))
        return self._result


def _cfg(**kw):
    base = dict(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                username="jon.snow", password="pw", share_access_mode="mount")
    base.update(kw)
    return ValidationConfig(**base)


def _finding(host=HOST):
    return map_finding({"finding_id": "SH", "host": host, "category": "smb",
                        "severity": "info", "line": f"shares on {host}"})


def _ctx(cfg, tmp_path, reader):
    ctx = ExecutorContext(cfg, runner=_RecordRunner(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    ctx.share_reader_factory = lambda c, host, timeout: reader
    return ctx


# ===================================================== _priv_wrap by euid and by flag
def test_priv_wrap_auto_wraps_when_nonroot(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 1000)
    mr = MountReader(_cfg(), "fs01", "smb", _FakeDiscovery([]), _RecordRunner())
    assert mr._priv_wrap(["umount", "/mnt/x"])[:2] == ["sudo", "-n"]
    assert mr._priv_wrap(["umount", "/mnt/x"])[2:] == ["umount", "/mnt/x"]


def test_priv_wrap_auto_omits_when_root(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)
    mr = MountReader(_cfg(), "fs01", "smb", _FakeDiscovery([]), _RecordRunner())
    assert mr._priv_wrap(["umount", "/mnt/x"]) == ["umount", "/mnt/x"]   # root needs no sudo


def test_priv_wrap_always_wraps_even_as_root(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)
    mr = MountReader(_cfg(share_mount_sudo="always"), "fs01", "smb", _FakeDiscovery([]), _RecordRunner())
    assert mr._priv_wrap(["mount.cifs"])[:2] == ["sudo", "-n"]


def test_priv_wrap_never_omits_even_nonroot(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 1000)
    mr = MountReader(_cfg(share_mount_sudo="never"), "fs01", "smb", _FakeDiscovery([]), _RecordRunner())
    assert mr._priv_wrap(["mount.cifs"]) == ["mount.cifs"]


# ===================================================== CIFS opts hardening (BUG-1)
def test_cifs_opts_carry_uid_gid_sec_ntlmssp_when_wrapping(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 4242)
    monkeypatch.setattr(mount_reader.os, "getegid", lambda: 4243)
    mr = MountReader(_cfg(share_smb_vers="3.1.1"), "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner())
    argv, cred = mr._mount_argv("DATA", "/mnt/x")
    opts = argv[argv.index("-o") + 1].split(",")
    assert "sec=ntlmssp" in opts                       # explicit auth mech (no implicit downgrade)
    assert "vers=3.1.1" in opts                         # dialect configurable
    assert "uid=4242" in opts and "gid=4243" in opts    # root-performed mount readable by crawl
    assert "forceuid" in opts and "forcegid" in opts
    if cred:
        os.unlink(cred)


def test_cifs_opts_no_uid_remap_when_not_wrapping(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)   # root, auto -> no sudo, no remap
    mr = MountReader(_cfg(), "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner())
    argv, cred = mr._mount_argv("DATA", "/mnt/x")
    opts = argv[argv.index("-o") + 1]
    assert "uid=" not in opts and "forceuid" not in opts
    assert "sec=ntlmssp" in opts and "vers=3.0" in opts     # hardening still applied, default dialect
    if cred:
        os.unlink(cred)


def test_share_mount_opts_passthrough_smb(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)
    mr = MountReader(_cfg(share_mount_opts="rsize=1048576,nobrl"), "fs01", "smb",
                     _FakeDiscovery(["DATA"]), _RecordRunner())
    argv, cred = mr._mount_argv("DATA", "/mnt/x")
    opts = argv[argv.index("-o") + 1]
    assert "rsize=1048576" in opts and "nobrl" in opts
    if cred:
        os.unlink(cred)


def test_share_mount_opts_passthrough_nfs():
    mr = MountReader(_cfg(share_protocol="nfs", share_mount_opts="nconnect=4"),
                     "nfs01", "nfs", _FakeDiscovery(["/export"]), _RecordRunner())
    argv, cred = mr._mount_argv("/export", "/mnt/x")
    opts = argv[argv.index("-o") + 1]
    assert "nconnect=4" in opts and cred is None


def test_mandatory_safety_opts_are_last_smb(monkeypatch):
    # HIGH-1: the operator passthrough is emitted BEFORE the mandatory safety opts so the
    # tool-controlled invariants always win (CIFS resolves duplicates last-wins).
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)
    mr = MountReader(_cfg(share_mount_opts="rsize=1048576,nobrl"), "fs01", "smb",
                     _FakeDiscovery(["DATA"]), _RecordRunner())
    argv, cred = mr._mount_argv("DATA", "/mnt/x")
    toks = argv[argv.index("-o") + 1].split(",")
    for mandatory in ("ro", "nosuid", "nodev", "noexec", "sec=ntlmssp"):
        assert toks.index("rsize=1048576") < toks.index(mandatory)   # operator first, safety last
    if cred:
        os.unlink(cred)


def test_mandatory_safety_opts_are_last_nfs():
    mr = MountReader(_cfg(share_protocol="nfs", share_mount_opts="nconnect=4"),
                     "nfs01", "nfs", _FakeDiscovery(["/export"]), _RecordRunner())
    argv, cred = mr._mount_argv("/export", "/mnt/x")
    toks = argv[argv.index("-o") + 1].split(",")
    for mandatory in ("ro", "nosuid", "nodev", "noexec"):
        assert toks.index("nconnect=4") < toks.index(mandatory)


@pytest.mark.parametrize("hostile", [
    # safety flags / explicit auth / identity / dialect (round-2 set) ...
    "rw", "suid", "dev", "exec", "ro", "guest", "forceuid",
    "sec=none", "sec=ntlmssp", "username=admin", "user=admin",
    "password=p", "pass=p", "passwd=p", "cred=/etc/shadow", "credentials=/x",
    "uid=0", "gid=0", "vers=1.0", "domain=evil", "rsize=1 nobrl",
    # ... PLUS the aliases a denylist missed, now closed by the positive allowlist
    # (final round): second-credential slots, domain aliases, multiuser, and destination
    # overrides.
    "password2=p", "pass2=p", "dom=evil", "workgroup=evil", "domainauto",
    "multiuser", "unc=//evil/x", "ip=1.2.3.4", "addr=1.2.3.4", "cruid=0",
    "noperm", "actimeo=0,password2=p",
])
def test_hostile_mount_opts_rejected_at_config(hostile):
    # HIGH (final round): the positive allowlist rejects every non-safe-tuning key by
    # construction -- credential/auth/domain/destination/identity/dialect aliases, known
    # and future -- before any mount runs.
    with pytest.raises(ValueError):
        ValidationConfig(domain="d", dc_ip="1.2.3.4", share_mount_opts=hostile)


@pytest.mark.parametrize("secret_opt", [
    "password2=SENT1NEL", "pass2=SENT1NEL", "cred=/tmp/SENT1NEL",
    "credentials=/tmp/SENT1NEL", "password=SENT1NEL",
])
def test_secret_mount_opt_never_reaches_argv(secret_opt):
    # A sentinel secret carried by any credential-ish option must NEVER appear in the mount
    # argv. Normal path: config rejects it outright (no argv is ever produced). Forced path:
    # even if a cfg is shoved past validation, _mount_argv re-filters through the allowlist
    # and drops it -- so the sentinel is absent from argv either way (HIGH-2 + HIGH).
    with pytest.raises(ValueError):
        ValidationConfig(domain="d", dc_ip="1.2.3.4", share_mount_opts=secret_opt)
    forced = _cfg()
    object.__setattr__(forced, "share_mount_opts", secret_opt)     # bypass config validation
    mr = MountReader(forced, "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner())
    argv, cred = mr._mount_argv("DATA", "/mnt/x")
    assert not any("SENT1NEL" in tok for tok in argv)              # scrubbed by the re-filter
    if cred:
        os.unlink(cred)


def test_benign_mount_opts_accepted_at_config():
    cfg = ValidationConfig(domain="d", dc_ip="1.2.3.4", share_mount_opts="rsize=1048576,nobrl,noserverino")
    assert cfg.share_mount_opts == "rsize=1048576,nobrl,noserverino"


@pytest.mark.parametrize("bad_vers", ["9.9", "3.0,sec=none", "", "3.0 ", "smb3"])
def test_bad_smb_vers_rejected_at_config(bad_vers):
    with pytest.raises(ValueError):
        ValidationConfig(domain="d", dc_ip="1.2.3.4", share_smb_vers=bad_vers)


def test_good_smb_vers_accepted_at_config():
    for v in ("1.0", "2.0", "2.1", "3.0", "3.02", "3.1.1", "default"):
        assert ValidationConfig(domain="d", dc_ip="1.2.3.4", share_smb_vers=v).share_smb_vers == v


def test_sudo_mount_forces_c_locale(monkeypatch):
    # MEDIUM-1: the sudo-wrapped mount runs under LC_ALL/LANG=C so denial detection matches
    # a stable, non-localized message set.
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(mount_reader, "_is_mounted", lambda p: True)
    captured = {}
    class _EnvRunner:
        def run(self, argv, *, env=None, timeout=None, cwd=None):
            captured["env"] = env
            return RunResult(returncode=0)
    mr = MountReader(_cfg(), "fs01", "smb", _FakeDiscovery(["DATA"]), _EnvRunner())
    mr._mounts["DATA"] = {"mp": "/mnt/x", "fs": None, "mounted": False, "cred": None}
    mr._do_mount("DATA", "/mnt/x")
    assert captured["env"]["LC_ALL"] == "C" and captured["env"]["LANG"] == "C"


@pytest.mark.parametrize("denial", [
    "sudo: a password is required", "sudo: a terminal is required",
    "user jon is not in the sudoers file", "sudo: no tty present and no askpass program specified",
    "sorry, user jon may not run sudo", "requiretty",
    # stable C-locale sudo configuration/binary failures (MEDIUM-2, final round):
    "sudo: The \"no new privileges\" flag is set, which prevents sudo from running as root",
    "sudo: effective uid is not 0, is /usr/bin/sudo on a file system with the 'nosuid' option set",
    "sudo must be owned by uid 0 and have the setuid bit set",
    "sudo: no valid sudoers sources found, quitting",
])
def test_broadened_sudo_denial_markers(denial):
    # MEDIUM-2: a stable, non-localized set of sudo refusal/misconfiguration messages is
    # recognized as a privilege problem (not misclassified as a generic mount failure).
    mr = MountReader(_cfg(share_mount_sudo="always"), "fs01", "smb",
                     _FakeDiscovery(["DATA"]), _RecordRunner(RunResult(returncode=1, stderr=denial)))
    assert mr._sudo_denied(RunResult(returncode=1, stderr=denial)) is True


def test_executor_sudo_nnp_is_privilege_not_mount_unavailable(tmp_path):
    # Executor-level: the "no new privileges" refusal is classified as a PRIVILEGE problem
    # (mount_privilege_unavailable), never the generic mount_unavailable (MEDIUM-2).
    nnp = RunResult(returncode=1, stderr="sudo: The \"no new privileges\" flag is set")
    cfg = _cfg(share_mount_sudo="always", output_dir=tmp_path)
    mr = MountReader(cfg, "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner(nnp))
    res = get_executor("SHARE-LOOT").run(_ctx(cfg, tmp_path, mr), _finding())
    assert "inconclusive:mount_privilege_unavailable" in res["errors"]
    assert "inconclusive:mount_unavailable" not in res["errors"]


def test_redacted_drops_mount_knobs():
    # HIGH-2: operator-local mount inputs never appear in a reported/preview config.
    cfg = ValidationConfig(domain="d", dc_ip="1.2.3.4",
                           share_local_paths=["/mnt/x"], share_mount_opts="nobrl",
                           share_smb_vers="2.1")
    red = cfg.redacted()
    assert "share_local_paths" not in red
    assert "share_mount_opts" not in red
    assert "share_smb_vers" not in red


def test_do_mount_wraps_mount_with_sudo(monkeypatch):
    # The syscall is elevated; the surrounding process is not (argv[0]==sudo, not the helper).
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(mount_reader, "_is_mounted", lambda p: True)
    runner = _RecordRunner(RunResult(returncode=0))
    mr = MountReader(_cfg(), "fs01", "smb", _FakeDiscovery(["DATA"]), runner)
    mr._mounts["DATA"] = {"mp": "/mnt/x", "fs": None, "mounted": False, "cred": None}
    assert mr._do_mount("DATA", "/mnt/x") is True
    assert runner.calls[0][:3] == ["sudo", "-n", "mount.cifs"]


# ===================================================== NT-hash-only SMB auth refused (BUG-1)
def _hash_cfg(**kw):
    base = dict(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11", username="u",
                nt_hash="aad3b435b51404eeaad3b435b51404ee:" + "1" * 32,
                share_access_mode="mount")
    base.update(kw)
    return ValidationConfig(**base)


def test_smb_hash_only_refused_no_guest_fallback(monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)
    runner = _RecordRunner()
    mr = MountReader(_hash_cfg(), "fs01", "smb", _FakeDiscovery(["DATA"]), runner)
    assert mr._smb_hash_only() is True
    assert mr._do_mount("DATA", "/mnt/x") is False        # refused, NOT a silent guest mount
    assert mr.smb_hash_mount_unsupported is True
    assert runner.calls == []                             # no mount attempted at all


def test_executor_smb_hash_only_is_inconclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(mount_reader.os, "geteuid", lambda: 0)
    cfg = _hash_cfg(output_dir=tmp_path)
    mr = MountReader(cfg, "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner())
    res = get_executor("SHARE-LOOT").run(_ctx(cfg, tmp_path, mr), _finding())
    assert "inconclusive:smb_hash_mount_unsupported" in res["errors"]
    assert res["terminal_fact"]["ok"] is False
    assert "inconclusive:mount_unavailable" not in res["errors"]   # attributed to the hash, not generic
    assert "unreachable" not in res["errors"]


# ===================================================== sudo-denied classification (BUG-0 D6)
_DENIAL = RunResult(returncode=1, stderr="sudo: a password is required")


def test_do_mount_sudo_denied_sets_flag():
    mr = MountReader(_cfg(share_mount_sudo="always"), "fs01", "smb",
                     _FakeDiscovery(["DATA"]), _RecordRunner(_DENIAL))
    mr._mounts["DATA"] = {"mp": "/mnt/x", "fs": None, "mounted": False, "cred": None}
    assert mr._do_mount("DATA", "/mnt/x") is False
    assert mr.mount_privilege_unavailable is True


def test_sudo_absent_is_privilege_unavailable():
    mr = MountReader(_cfg(share_mount_sudo="always"), "fs01", "smb",
                     _FakeDiscovery(["DATA"]), _RecordRunner(RunResult(returncode=None, missing_tool="sudo")))
    mr._mounts["DATA"] = {"mp": "/mnt/x", "fs": None, "mounted": False, "cred": None}
    assert mr._do_mount("DATA", "/mnt/x") is False
    assert mr.mount_privilege_unavailable is True


def test_executor_sudo_denied_is_inconclusive_not_unreachable(tmp_path):
    cfg = _cfg(share_mount_sudo="always", output_dir=tmp_path)
    mr = MountReader(cfg, "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner(_DENIAL))
    res = get_executor("SHARE-LOOT").run(_ctx(cfg, tmp_path, mr), _finding())
    assert "inconclusive:mount_privilege_unavailable" in res["errors"]   # honest, actionable
    assert res["terminal_fact"]["ok"] is False                           # never a (false) pass
    assert "unreachable" not in res["errors"]
    outcomes = {p["outcome"] for p in res["terminal_fact"]["per_share"]}
    assert "unreachable" not in outcomes                                 # per-share not misattributed


def test_executor_genuine_mount_failure_is_not_privilege(tmp_path):
    # sudo ran (no denial markers) but mount.cifs failed -> generic mount_unavailable, NOT privilege.
    failure = RunResult(returncode=32, stderr="mount error(13): Permission denied")
    cfg = _cfg(share_mount_sudo="always", output_dir=tmp_path)
    mr = MountReader(cfg, "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner(failure))
    res = get_executor("SHARE-LOOT").run(_ctx(cfg, tmp_path, mr), _finding())
    assert "inconclusive:mount_unavailable" in res["errors"]
    assert "inconclusive:mount_privilege_unavailable" not in res["errors"]


def test_sudo_denied_gate_is_red_under_mutation(tmp_path, monkeypatch):
    # Falsifying mutation: _sudo_denied always False (a denial is misread as a plain mount
    # failure). The privilege classification then DISAPPEARS -> proves the gate genuinely
    # depends on denial detection (not vacuously true). Restored by monkeypatch teardown.
    cfg = _cfg(share_mount_sudo="always", output_dir=tmp_path)
    mr = MountReader(cfg, "fs01", "smb", _FakeDiscovery(["DATA"]), _RecordRunner(_DENIAL))
    monkeypatch.setattr(MountReader, "_sudo_denied", lambda self, result: False)   # MUTATION
    res = get_executor("SHARE-LOOT").run(_ctx(cfg, tmp_path, mr), _finding())
    assert "inconclusive:mount_privilege_unavailable" not in res["errors"]         # gate silenced
    assert "inconclusive:mount_unavailable" in res["errors"]                       # falls back to generic


# ===================================================== config + CLI wiring
def test_config_share_mount_defaults_and_validation():
    cfg = ValidationConfig(domain="d", dc_ip="1.2.3.4")
    assert cfg.share_mount_sudo == "auto" and cfg.share_smb_vers == "3.0"
    assert cfg.share_mount_opts is None and cfg.share_local_paths == []
    with pytest.raises(ValueError):
        ValidationConfig(domain="d", dc_ip="1.2.3.4", share_mount_sudo="sometimes")


def test_cli_share_mount_flags_map_to_config():
    from pathlib import Path
    argv = ["run", "SHARE-LOOT", "--domain", "d", "--dc-ip", "1.2.3.4",
            "--share-access-mode", "mount", "--share-mount-sudo", "always",
            "--share-smb-vers", "3.1.1", "--share-mount-opts", "nobrl",
            "--share-local-path", "/mnt/ops"]
    cfg = build_config(build_parser().parse_args(argv))
    assert cfg.share_mount_sudo == "always" and cfg.share_smb_vers == "3.1.1"
    assert cfg.share_mount_opts == "nobrl" and cfg.share_local_paths == [Path("/mnt/ops")]


def test_cli_share_local_path_is_repeatable():
    from pathlib import Path
    argv = ["run", "SHARE-LOOT", "--domain", "d", "--dc-ip", "1.2.3.4",
            "--share-local-path", "/mnt/a", "--share-local-path", "/mnt/b"]
    cfg = build_config(build_parser().parse_args(argv))
    assert cfg.share_local_paths == [Path("/mnt/a"), Path("/mnt/b")]


def test_cli_share_mount_defaults_untouched():
    cfg = build_config(build_parser().parse_args(
        ["run", "SHARE-LOOT", "--domain", "d", "--dc-ip", "1.2.3.4"]))
    assert cfg.share_mount_sudo == "auto" and cfg.share_smb_vers == "3.0"
    assert cfg.share_mount_opts is None and cfg.share_local_paths == []


def test_cli_rejects_bad_mount_sudo():
    with pytest.raises(SystemExit):
        build_parser().parse_args(
            ["run", "SHARE-LOOT", "--domain", "d", "--dc-ip", "1.2.3.4", "--share-mount-sudo", "maybe"])

"""SHARE-LOOT S2 GAP-2 -- crawl an already-mounted share via --share-local-path.

The operator mounts the share themselves (any dialect / Kerberos / NT-hash the kernel
supports); the tool crawls it IN PLACE with the SAME descriptor-anchored containment as
mount mode and NEVER mounts or unmounts anything.

Containment runs over LOCAL fixtures (no privilege needed): the openat walk treats the
tree as an ordinary directory, so the FS-level escape properties are identical to a real
mount. The mountpoint identity (mnt_id via /proc/self/mountinfo) is simulated by patching
the mountinfo-reading helpers, exactly as the sibling containment tests patch `_mnt_id`.
"""
from __future__ import annotations

import json
import os

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.findings import map_finding
from purplesploit.validation.executors import get_executor, mount_reader
from purplesploit.validation.executors.base import ExecutorContext, AuthorizedLabProvider, RunResult
from purplesploit.validation.executors.mount_reader import LocalMountReader, _Contained


IDRSA = b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"


def _plant(root):
    (root / "home").mkdir()
    (root / "home/id_rsa").write_bytes(IDRSA)
    (root / "readme.txt").write_text("hello")


class _FailIfUmountRunner:
    """Proves close() never unmounts: any umount argv is a test failure."""
    def __init__(self):
        self.calls = []
    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(list(argv))
        if any("umount" in str(a) for a in argv):
            raise AssertionError(f"umount must never be called for a local-path crawl: {argv}")
        return RunResult(returncode=0)


def _finding(host="fs01"):
    return map_finding({"finding_id": "SH", "host": host, "category": "smb",
                        "severity": "info", "line": "local-path crawl"})


def _accept_mountpoint(monkeypatch):
    monkeypatch.setattr(mount_reader, "_is_mounted", lambda p: True)
    monkeypatch.setattr(mount_reader, "_fd_is_mountpoint", lambda fd, p: True)


# =================================================== LocalMountReader (unit)
def test_local_mount_reader_crawls_and_close_never_umounts(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"; mnt.mkdir(); _plant(mnt)
    _accept_mountpoint(monkeypatch)
    reader = LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"),
                              str(mnt), runner=_FailIfUmountRunner())
    names = {e.name for e in reader.list_dir(mount_reader.LOCAL_SHARE, "", 1000)}
    assert "home" in names and "readme.txt" in names
    assert reader.read_file(mount_reader.LOCAL_SHARE, "home/id_rsa", 10_000) == IDRSA
    reader.close()                          # finding #7: releases fds, NEVER umount/rmdir
    assert mnt.exists()                     # the operator's mount is left intact


def test_local_mount_reader_symlink_escape_refused(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"; mnt.mkdir()
    (mnt / "ok.txt").write_text("in-bounds")
    os.symlink("/etc/passwd", str(mnt / "escape"))          # symlink -> host file OUTSIDE the tree
    _accept_mountpoint(monkeypatch)
    reader = LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(mnt))
    names = {e.name for e in reader.list_dir(mount_reader.LOCAL_SHARE, "", 1000)}
    assert "escape" not in names and "ok.txt" in names      # symlink never surfaces
    assert reader.read_file(mount_reader.LOCAL_SHARE, "escape", 10_000) == b""
    reader.close()


def test_local_mount_reader_close_releases_fds(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"; mnt.mkdir(); _plant(mnt)
    _accept_mountpoint(monkeypatch)
    before = len(os.listdir("/proc/self/fd"))
    reader = LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(mnt))
    reader.list_dir(mount_reader.LOCAL_SHARE, "home", 1000)   # opens a child dir fd
    reader.close()
    assert len(os.listdir("/proc/self/fd")) <= before         # all dir fds released


def test_local_mount_reader_rejects_non_mountpoint_fd(tmp_path, monkeypatch):
    # TOCTOU defense (finding #8): path-level _is_mounted lies (True), but the OPEN-fd
    # validation says the fd is not on a mounted fs -> fail closed, never crawl the tree.
    plain = tmp_path / "plain"; plain.mkdir()
    monkeypatch.setattr(mount_reader, "_is_mounted", lambda p: True)
    monkeypatch.setattr(mount_reader, "_fd_is_mountpoint", lambda fd, p: False)
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(plain))


# =================================================== executor integration
def test_executor_local_path_crawls_and_keeps_paths_opaque(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"; mnt.mkdir(); _plant(mnt)
    os.symlink("/etc/passwd", str(mnt / "pwned"))           # planted escape
    _accept_mountpoint(monkeypatch)
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_path=str(mnt), output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    tf = res["terminal_fact"]
    assert tf["ok"] is True                                 # a real listing happened
    assert tf["mount"]["local_path"] is True and tf["mount"]["mounted_any"] is True
    blob = json.dumps(res)
    assert "root:" not in blob                              # escape bytes never read
    assert "id_rsa" not in blob and str(mnt) not in blob    # raw paths opaque in the receipt


def test_executor_local_path_not_a_mountpoint_inconclusive(tmp_path):
    plain = tmp_path / "plain"; plain.mkdir(); (plain / "f").write_text("x")
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_path=str(plain), output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    assert "inconclusive:not_a_mountpoint" in res["errors"]   # typed, fail closed
    assert res["terminal_fact"]["ok"] is False                # never a pass
    assert "unreachable" not in res["errors"]
    assert "inconclusive:mount_unavailable" not in res["errors"]


def test_not_a_mountpoint_gate_red_under_mutation(tmp_path, monkeypatch):
    # Correct code: a plain dir is not a mountpoint -> inconclusive:not_a_mountpoint.
    plain = tmp_path / "plain"; plain.mkdir(); (plain / "f").write_text("x")
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_path=str(plain), output_dir=tmp_path / "out1")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out1")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    assert "inconclusive:not_a_mountpoint" in res["errors"]
    # Falsifying mutation: accept any dir as a mountpoint -> the gate no longer fires and a
    # NON-mount would be crawled. Proves the gate depends on the mountpoint check.
    monkeypatch.setattr(mount_reader, "_is_mounted", lambda p: True)
    monkeypatch.setattr(mount_reader, "_fd_is_mountpoint", lambda fd, p: True)
    cfg2 = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                            share_local_path=str(plain), output_dir=tmp_path / "out2")
    ctx2 = ExecutorContext(cfg2, runner=_FailIfUmountRunner(),
                           authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out2")
    res2 = get_executor("SHARE-LOOT").run(ctx2, _finding())
    assert "inconclusive:not_a_mountpoint" not in res2["errors"]   # gate silenced -> non-vacuous


def test_config_local_path_coerced_to_path():
    from pathlib import Path
    cfg = ValidationConfig(domain="d", dc_ip="1.2.3.4", share_local_path="/mnt/x")
    assert isinstance(cfg.share_local_path, Path) and str(cfg.share_local_path) == "/mnt/x"

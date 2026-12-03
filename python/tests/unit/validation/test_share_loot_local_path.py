"""SHARE-LOOT S2 GAP-2 -- crawl an already-mounted share via --share-local-path.

The operator mounts the share themselves (any dialect / Kerberos / NT-hash the kernel
supports); the tool crawls it IN PLACE with the SAME descriptor-anchored containment as
mount mode and NEVER mounts or unmounts anything.

Containment runs over LOCAL fixtures (no privilege needed): the openat walk treats the
tree as an ordinary directory, so the FS-level escape properties are identical to a real
mount. The mountpoint identity (mount id + fstype from /proc/self/mountinfo, and the fd's
own mnt_id) is simulated by patching the mountinfo-reading helpers, exactly as the sibling
containment tests patch `_mnt_id`. The HIGH-3 review fix is exercised directly: a symlinked
root, a non-mountpoint, an fd-identity mismatch, and an A->B TOCTOU swap are all rejected.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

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
    """Proves no umount: any umount argv is a test failure."""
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


def _accept_mountpoint(monkeypatch, mount_id="42", fstype="cifs"):
    """Make any path look like a stable, consistent mountpoint (so the containment crawl
    can run over a plain fixture dir): mountinfo reports (mount_id, fstype) and every fd's
    mnt_id matches. Patches ONLY the mountinfo helpers -- the component-wise O_NOFOLLOW
    open and the crawl run for real."""
    monkeypatch.setattr(mount_reader, "_mountinfo_entry", lambda p: (mount_id, fstype))
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: mount_id)


def _boom_rmdir(p):
    raise AssertionError("rmdir must never be called for a local-path crawl")


def _boom_umount(self, mp):
    raise AssertionError("_umount must never be called for a local-path crawl")


# =================================================== LocalMountReader (unit)
def test_local_mount_reader_crawls_and_close_never_umounts(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"; mnt.mkdir(); _plant(mnt)
    _accept_mountpoint(monkeypatch)
    runner = _FailIfUmountRunner()
    reader = LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(mnt), runner=runner)
    names = {e.name for e in reader.list_dir(mount_reader.LOCAL_SHARE, "", 1000)}
    assert "home" in names and "readme.txt" in names
    assert reader.read_file(mount_reader.LOCAL_SHARE, "home/id_rsa", 10_000) == IDRSA
    # MEDIUM-2: close() must release fds but NEVER umount or rmdir -- make both explode.
    monkeypatch.setattr(mount_reader.os, "rmdir", _boom_rmdir)
    monkeypatch.setattr(mount_reader.MountReader, "_umount", _boom_umount)
    reader.close()                          # finding #7: no umount, no rmdir
    assert mnt.exists()                     # the operator's mount is left intact
    assert not any("umount" in c for c in runner.calls)   # runner never asked to umount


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


# ------------------------------- HIGH-3: containment cannot be bypassed
def test_local_root_symlink_refused(tmp_path, monkeypatch):
    # A hostile `link -> target` passed as the mountpoint: realpath would resolve it to
    # target BEFORE the open and neutralize O_NOFOLLOW. We open component-by-component, so
    # the symlink root fails ELOOP even if mountinfo is (here) fooled into claiming a mount.
    real = tmp_path / "realdir"; real.mkdir(); (real / "x").write_text("x")
    link = tmp_path / "link"; os.symlink(str(real), str(link))
    _accept_mountpoint(monkeypatch)                           # mountinfo lies: "it's a mount"
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(link))


def test_local_non_mountpoint_refused(tmp_path):
    # A real plain directory (genuinely not in mountinfo) -> fail closed. No monkeypatch:
    # this is the real, un-simulated negative that keeps "never pass" honest.
    plain = tmp_path / "plain"; plain.mkdir()
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(plain))


def test_local_relative_path_refused(tmp_path):
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), "relative/not/abs")


def test_local_fd_identity_mismatch_refused(tmp_path, monkeypatch):
    # The opened fd lands on a DIFFERENT mount than the one mountinfo named -> reject
    # (a swap completed between the initial lookup and our open).
    mnt = tmp_path / "mnt"; mnt.mkdir()
    monkeypatch.setattr(mount_reader, "_mountinfo_entry", lambda p: ("A", "cifs"))
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: "B")      # fd not on mount A
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(mnt))


def test_local_toctou_bind_swap_refused(tmp_path, monkeypatch):
    # A->B bind-swap AFTER the open: fd matches the first lookup (A), but the post-open
    # re-lookup shows a different mount id (B) -> reject. Each mount has a unique id, so a
    # bind of the same source is caught too.
    mnt = tmp_path / "mnt"; mnt.mkdir()
    seq = {"n": 0}
    def _swapping_entry(p):
        seq["n"] += 1
        return ("A", "cifs") if seq["n"] == 1 else ("B", "cifs")
    monkeypatch.setattr(mount_reader, "_mountinfo_entry", _swapping_entry)
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: "A")      # fd still on A
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(mnt))


def test_local_intermediate_symlink_component_refused(tmp_path, monkeypatch):
    # MEDIUM-3(a): a symlink in an INTERMEDIATE component (not just the leaf) is rejected
    # by the component-by-component O_NOFOLLOW open -- even when mountinfo is fooled into
    # claiming the path is a mount (so we actually reach the open).
    real = tmp_path / "real"; real.mkdir(); (real / "sub").mkdir()
    slink = tmp_path / "slink"; os.symlink(str(real), str(slink))
    path = str(slink / "sub")                                # slink is the intermediate comp
    monkeypatch.setattr(mount_reader, "_mountinfo_entry", lambda p: ("55", "cifs"))
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: "55")
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), path)


def test_local_fstype_only_swap_refused(tmp_path, monkeypatch):
    # MEDIUM-3(c): same mount id but a different fstype on the post-open re-lookup -> reject
    # (fstype is part of the pinned identity, not just the id).
    mnt = tmp_path / "mnt"; mnt.mkdir()
    seq = {"n": 0}
    def _entry(p):
        seq["n"] += 1
        return ("55", "cifs") if seq["n"] == 1 else ("55", "ext4")
    monkeypatch.setattr(mount_reader, "_mountinfo_entry", _entry)
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: "55")
    with pytest.raises(_Contained):
        LocalMountReader(ValidationConfig(domain="d", dc_ip="1.2.3.4"), str(mnt))


def test_contained_dir_consumes_verified_fd_without_reopen(tmp_path, monkeypatch):
    # MEDIUM-3(b): _ContainedDir uses the handed-over verified fd and does NOT re-open the
    # root path (no second open to race). open-spy proves the root path is never reopened.
    mnt = tmp_path / "mnt"; mnt.mkdir(); (mnt / "f.txt").write_text("x")
    _accept_mountpoint(monkeypatch)
    fd = mount_reader._open_and_verify_mountpoint(str(mnt))
    opened = []
    real_open = os.open
    def _spy_open(path, *a, **k):
        opened.append(path)
        return real_open(path, *a, **k)
    monkeypatch.setattr(mount_reader.os, "open", _spy_open)
    cd = mount_reader._ContainedDir(str(mnt), root_fd=fd)
    assert cd._dirfds[""] == fd                      # the verified fd is adopted as the root
    assert str(mnt) not in opened                    # the root path is never reopened
    cd.close()


# =================================================== executor integration
def test_executor_local_path_crawls_and_keeps_paths_opaque(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"; mnt.mkdir(); _plant(mnt)
    os.symlink("/etc/passwd", str(mnt / "pwned"))           # planted escape
    _accept_mountpoint(monkeypatch)
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(mnt)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    tf = res["terminal_fact"]
    assert tf["ok"] is True                                 # a real listing happened
    assert tf["mount"]["local_path"] is True and tf["mount"]["mounted_any"] is True
    assert tf["mount"]["local_path_count"] == 1
    blob = json.dumps(res)
    assert "root:" not in blob                              # escape bytes never read
    assert "id_rsa" not in blob and str(mnt) not in blob    # raw paths opaque in the receipt


def test_executor_local_path_not_a_mountpoint_inconclusive(tmp_path):
    plain = tmp_path / "plain"; plain.mkdir(); (plain / "f").write_text("x")
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(plain)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    assert "inconclusive:not_a_mountpoint" in res["errors"]   # typed, fail closed
    assert res["terminal_fact"]["ok"] is False                # never a pass
    assert "unreachable" not in res["errors"]
    assert "inconclusive:mount_unavailable" not in res["errors"]


# ------------------------------- ITEM E: multiple mounted paths
def test_executor_multiple_local_paths_all_crawled(tmp_path, monkeypatch):
    a = tmp_path / "a"; a.mkdir(); (a / "afile.txt").write_text("A")
    b = tmp_path / "b"; b.mkdir(); (b / "bfile.txt").write_text("B")
    _accept_mountpoint(monkeypatch)
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(a), str(b)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    tf = res["terminal_fact"]
    assert tf["ok"] is True and tf["mount"]["local_path_count"] == 2
    # both trees produced a per-share entry and both files were inventoried
    assert len([p for p in tf["per_share"] if p.get("files")]) == 2
    assert tf["coverage"]["files"] >= 2


def test_executor_mixed_valid_and_invalid_local_paths(tmp_path, monkeypatch):
    good = tmp_path / "good"; good.mkdir(); (good / "g.txt").write_text("G")
    bad = tmp_path / "bad"; bad.mkdir()                     # a real dir, NOT a mountpoint
    # Only the good path is a (simulated) mountpoint; the bad path uses real mountinfo (None).
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: "77")
    monkeypatch.setattr(mount_reader, "_mountinfo_entry",
                        lambda p: ("77", "cifs") if p == str(good) else (None, None))
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(good), str(bad)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    tf = res["terminal_fact"]
    assert tf["ok"] is True                                 # the good path still crawled
    assert "inconclusive:not_a_mountpoint" in res["errors"]  # the bad path, per-path fail-closed
    outcomes = [p["outcome"] for p in tf["per_share"]]
    assert "not_crawled" in outcomes                        # bad path recorded, not silently skipped
    assert any(p.get("files") for p in tf["per_share"])     # good path produced loot/files


def _good_bad_mountinfo(monkeypatch, good_paths):
    good = {str(p) for p in good_paths}
    monkeypatch.setattr(mount_reader, "_mnt_id", lambda fd: "55")
    monkeypatch.setattr(mount_reader, "_mountinfo_entry",
                        lambda p: ("55", "cifs") if p in good else (None, None))


def test_executor_mixed_bad_first_then_good(tmp_path, monkeypatch):
    # MEDIUM-1 ordering: the BAD path is first, so a continue->break bug would skip the good
    # one. Proves the loop CONTINUES past a bad path.
    bad = tmp_path / "bad"; bad.mkdir()
    good = tmp_path / "good"; good.mkdir(); (good / "g.txt").write_text("G")
    _good_bad_mountinfo(monkeypatch, [good])
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(bad), str(good)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    assert "inconclusive:not_a_mountpoint" in res["errors"]
    assert res["terminal_fact"]["ok"] is True               # the LATER good path still crawled
    assert any(p.get("files") for p in res["terminal_fact"]["per_share"])


def test_executor_mixed_good_bad_good(tmp_path, monkeypatch):
    g1 = tmp_path / "g1"; g1.mkdir(); (g1 / "a.txt").write_text("A")
    bad = tmp_path / "bad"; bad.mkdir()
    g2 = tmp_path / "g2"; g2.mkdir(); (g2 / "b.txt").write_text("B")
    _good_bad_mountinfo(monkeypatch, [g1, g2])
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(g1), str(bad), str(g2)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    tf = res["terminal_fact"]
    assert "inconclusive:not_a_mountpoint" in res["errors"]
    assert len([p for p in tf["per_share"] if p.get("files")]) == 2   # BOTH goods crawled
    assert [p["outcome"] for p in tf["per_share"]].count("not_crawled") == 1   # the one bad path


class _StubReader:
    """Stand-in LocalMountReader: raises a PLAIN OSError (not _Contained) for a 'bad' path,
    crawls a single planted file otherwise. Proves the executor loop catches a plain OSError
    per path (MEDIUM-1) -- e.g. a stale first mount raising in os.fstat during construction."""
    def __init__(self, cfg, path, runner=None):
        if "bad" in os.path.basename(path):
            raise OSError("ESTALE: stale file handle during mount verification")
        self.mount_succeeded = True
        self.symlinks_skipped = 0
        self.special_skipped = 0
        self.mount_privilege_unavailable = False
        self.smb_hash_mount_unsupported = False
    def list_shares(self):
        return [mount_reader.LOCAL_SHARE]
    def list_dir(self, share, p, limit):
        from purplesploit.validation.executors.share_loot import _Entry
        return [_Entry("f.txt", False, 1)] if p == "" else []
    def read_file(self, share, p, n):
        return b"x"
    def close(self):
        pass


def test_executor_plain_oserror_per_path_does_not_abort_run(tmp_path, monkeypatch):
    # MEDIUM-1: a PLAIN OSError (not _Contained) from LocalMountReader construction on the
    # FIRST path must be caught per path -- it must not escape as executor_exception and
    # stop the later good path from crawling.
    bad = tmp_path / "bad"; bad.mkdir()
    good = tmp_path / "good"; good.mkdir()
    monkeypatch.setattr(mount_reader, "LocalMountReader", _StubReader)
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(bad), str(good)], output_dir=tmp_path / "out")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    assert "inconclusive:not_a_mountpoint" in res["errors"]   # bad path recorded
    assert res["errors"] != ["executor_exception"]
    assert res["terminal_fact"]["ok"] is True                 # the good path still crawled


def test_not_a_mountpoint_gate_red_under_mutation(tmp_path, monkeypatch):
    # Correct code: a plain dir is not a mountpoint -> inconclusive:not_a_mountpoint.
    plain = tmp_path / "plain"; plain.mkdir(); (plain / "f").write_text("x")
    cfg = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                           share_local_paths=[str(plain)], output_dir=tmp_path / "out1")
    ctx = ExecutorContext(cfg, runner=_FailIfUmountRunner(),
                          authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out1")
    res = get_executor("SHARE-LOOT").run(ctx, _finding())
    assert "inconclusive:not_a_mountpoint" in res["errors"]
    # Falsifying mutation: accept any dir as a mountpoint -> the gate no longer fires and a
    # NON-mount would be crawled. Proves the gate depends on the mountpoint validation.
    _accept_mountpoint(monkeypatch)
    cfg2 = ValidationConfig(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                            share_local_paths=[str(plain)], output_dir=tmp_path / "out2")
    ctx2 = ExecutorContext(cfg2, runner=_FailIfUmountRunner(),
                           authorizer=AuthorizedLabProvider(True), output_dir=tmp_path / "out2")
    res2 = get_executor("SHARE-LOOT").run(ctx2, _finding())
    assert "inconclusive:not_a_mountpoint" not in res2["errors"]   # gate silenced -> non-vacuous


def test_config_local_paths_coerced_to_path():
    cfg = ValidationConfig(domain="d", dc_ip="1.2.3.4", share_local_paths=["/mnt/x", "/mnt/y"])
    assert cfg.share_local_paths == [Path("/mnt/x"), Path("/mnt/y")]
    assert all(isinstance(p, Path) for p in cfg.share_local_paths)

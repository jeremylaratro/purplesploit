"""SHARE-LOOT S1b -- mount-mode access with descriptor-anchored containment.

Mount mode uses the KERNEL SMB/NFS client (handles dialects, SMB3 encryption,
Kerberos-auth mounts, NFSv4, DFS that the Python libraries cannot), then crawls the
mounted, ATTACKER-CONTROLLED share for loot. Reading such a mount naively
(``os.walk``/``open``) risks symlink-escape, ``..``-escape, cross-mount escape, and
blocking/device-handler traps. :class:`_ContainedDir` prevents all of these with a
descriptor-anchored walk (equivalent to ``RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV`` --
CPython does not expose ``os.openat2``), validated by an adversarial plan review:

- **Directories** are opened READABLE + anchored: ``os.open(name, O_RDONLY|O_DIRECTORY
  |O_NOFOLLOW|O_CLOEXEC, dir_fd=parent)`` -- ``O_DIRECTORY`` makes a FIFO/file/device
  named as a path component fail ``ENOTDIR`` (no block, no device open-handler);
  ``O_NOFOLLOW`` makes a symlink component fail ``ELOOP``. The readable fd is used for
  ``scandir`` AND as the ``openat`` anchor (an ``O_PATH`` dir fd cannot be scanned --
  ``fdopendir`` needs a readable fd).
- **Files** are PINNED first (``O_PATH|O_NOFOLLOW`` -- no block, no handler, no
  follow), ``fstat``-verified ``S_ISREG`` + identity, then reopened for reading via
  ``/proc/self/fd/<pin>`` (the SAME inode -- no name re-resolution race).
- **Mount identity** is pinned at the root via ``mnt_id`` (``/proc/self/fdinfo/<fd>``);
  every opened dir/file fd must match it (plus ``st_dev``). Unverifiable identity ->
  **fail closed**. Symlink + non-regular/non-dir entries are SKIPPED (and counted);
  ``..`` is never passed to any ``openat``.

:class:`MountReader` adds the per-share lifecycle: a hardened read-only mount
(``ro,nosuid,nodev,noexec``; SMB creds via a ``0600`` file unlinked right after the
mount, never argv), fail-closed handling (a mount failure -> that share
``unreachable``; NO share mountable -> the executor emits
``inconclusive:mount_unavailable``, never a false success), and guaranteed teardown
(close ALL fds first so the mount is not busy, then a bounded ``umount`` with a lazy
fallback, then ``rmdir`` only if confirmed unmounted).
"""
from __future__ import annotations

import os
import stat
import tempfile
from typing import Optional

from ..config import _split_safe_mount_opts   # one-way import (config has no executors dep)


class _Contained(OSError):
    """Raised when a traversal step would cross the pinned mount boundary."""


def _mnt_id(fd: int) -> Optional[str]:
    """The mount id of an open fd (``/proc/self/fdinfo/<fd>``) -- the robust mount
    boundary (``st_dev`` is shared by two mounts of one filesystem). ``None`` if it
    cannot be read, which the caller treats as a fail-closed boundary violation."""
    try:
        with open(f"/proc/self/fdinfo/{fd}") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return line.split("\t", 1)[-1].strip()
    except OSError:
        return None
    return None


def _is_mounted(mp: str) -> bool:
    """Whether ``mp`` is a mount point, read from ``/proc/self/mountinfo`` -- robust to a
    stale/erroring backing fs (``os.path.ismount`` ``lstat``s the mountpoint and returns a
    false ``False`` on ``ESTALE``/``EIO``, which would skip teardown of a real mount)."""
    try:
        with open("/proc/self/mountinfo") as fh:
            for line in fh:
                f = line.split(" ")
                if len(f) > 4 and f[4] == mp:          # field 5 (0-based 4) = mount point
                    return True
    except OSError:
        return False
    return False


def _mountinfo_entry(mp: str):
    """``(mount_id, fstype)`` for the ``/proc/self/mountinfo`` entry whose mount point is
    EXACTLY ``mp`` (no realpath, no prefix match), else ``(None, None)``. Line layout:
    ``id parent major:minor root mountpoint opts [optional...] - fstype source superopts``
    -- the mount point is pre-``-`` field 5 (0-based 4); the fstype is the first post-``-``
    token. Both the mount id (unique per mount, so a bind of the same source still differs)
    and the fstype are captured so a later swap to a different mount is detectable."""
    try:
        with open("/proc/self/mountinfo") as fh:
            for line in fh:
                pre, sep, post = line.partition(" - ")
                if not sep:
                    continue
                f = pre.split(" ")
                if len(f) > 4 and f[4] == mp:
                    fstype = post.split(" ", 1)[0] if post else ""
                    return (f[0], fstype)
    except OSError:
        return (None, None)
    return (None, None)


def _open_dir_nofollow(path: str) -> int:
    """Open an ABSOLUTE directory ``path`` COMPONENT-BY-COMPONENT with ``O_NOFOLLOW`` so
    ANY symlink component (including the final one) fails ``ELOOP`` -- never ``realpath``
    (which would resolve a hostile ``link -> /`` BEFORE the open and neutralize
    ``O_NOFOLLOW``). ``..`` is refused. Returns a readable dir fd (caller closes it)."""
    if not path.startswith("/"):
        raise _Contained("local path must be absolute (fail closed)")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        for comp in path.split("/"):
            if comp in ("", "."):
                continue
            if comp == "..":
                raise _Contained("'..' not allowed in a local mountpoint path")
            nxt = os.open(comp, _DIR_FLAGS, dir_fd=fd)   # O_RDONLY|O_DIRECTORY|O_NOFOLLOW
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_and_verify_mountpoint(path: str) -> int:
    """Open ``path`` as a verified mountpoint and return the readable root fd (caller /
    _ContainedDir owns it). Closes the whole TOCTOU window the split
    ``_is_mounted(path)`` -> ``open(path)`` left open (finding #8, HIGH-3):

    1. capture the INTENDED mount identity ``(id0, fstype0)`` from mountinfo BEFORE opening;
    2. open component-by-component with ``O_NOFOLLOW`` (no symlink, no realpath);
    3. require the OPENED fd to live on that same mount (``_mnt_id(fd) == id0``) -- a swap
       between (1) and (2) makes the fd land on a different mount id -> reject;
    4. re-read mountinfo AFTER the open and require the SAME ``(id, fstype)`` -- a swap
       between (2) and (4), including an A->B bind-swap of the same source (distinct mount
       id), is caught here.
    Any mismatch / non-mountpoint / symlink -> ``_Contained`` (the executor maps this to
    ``inconclusive:not_a_mountpoint``, never a generic ``unreachable`` and never a pass)."""
    if not os.path.isabs(path):
        raise _Contained("local path must be absolute (fail closed)")
    id0, fstype0 = _mountinfo_entry(path)
    if id0 is None:
        raise _Contained(f"{path!r} is not a mountpoint (fail closed)")
    try:
        fd = _open_dir_nofollow(path)
    except OSError as exc:                              # ELOOP (symlink), ENOTDIR, ENOENT ...
        raise _Contained(f"cannot open {path!r} without following a symlink: {exc}")
    try:
        if _mnt_id(fd) != id0:                          # opened fd not on the intended mount
            raise _Contained("mount identity changed during open (TOCTOU, fail closed)")
        id1, fstype1 = _mountinfo_entry(path)           # post-open re-lookup
        if id1 != id0 or fstype1 != fstype0:            # swapped after open (incl. bind-swap)
            raise _Contained("mountpoint swapped during open (TOCTOU, fail closed)")
        return fd
    except BaseException:
        os.close(fd)
        raise


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_PIN_FLAGS = os.O_PATH | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

# Bound on entries SCANNED per directory (not just retained): a hostile network fs can
# stream an endless directory of skip-able entries (symlinks/specials) that never grow
# the retained cap, so the per-dir cap alone does not bound the work. Generous vs any
# real directory; skipped entries beyond this truncate the listing instead of hanging.
_SCAN_SLACK = 8192


class _ContainedDir:
    """Descriptor-anchored read-only walker pinned beneath ``root_path``. Usable over
    any directory tree (a real mount in production; a local fixture in tests)."""

    def __init__(self, root_path: str, root_fd: Optional[int] = None):
        # root_fd (set by LocalMountReader via _open_and_verify_mountpoint) hands over an
        # ALREADY-opened, mountpoint-verified root fd -- ownership transfers here, so there
        # is no second open to race (finding #8). Otherwise the root is opened O_NOFOLLOW so
        # a symlinked root component can never be followed before we pin identity.
        if root_fd is None:
            root_fd = os.open(root_path,
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        try:
            self._root_mnt = _mnt_id(root_fd)
            if self._root_mnt is None:                 # cannot pin identity -> fail closed
                raise _Contained(f"cannot read mnt_id for {root_path!r} (fail closed)")
            self._root_dev = os.fstat(root_fd).st_dev
        except BaseException:                          # any construction failure must not leak the fd
            os.close(root_fd)
            raise
        self._dirfds: dict[str, int] = {"": root_fd}   # relpath -> readable dir fd (anchor + scandir)
        self.symlinks_skipped = 0
        self.special_skipped = 0
        self.scan_truncated = False

    def _verify(self, fd: int) -> None:
        """Every opened fd must stay on the pinned mount (mnt_id + st_dev)."""
        if _mnt_id(fd) != self._root_mnt or os.fstat(fd).st_dev != self._root_dev:
            raise _Contained("mount boundary crossed")

    def _opendir(self, parent_fd: int, name: str) -> int:
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)   # readable, nofollow, O_DIRECTORY
        try:
            self._verify(fd)
        except Exception:
            os.close(fd)
            raise
        return fd

    def _resolve_dir(self, relpath: str) -> int:
        rel = relpath.strip("/")
        cached = self._dirfds.get(rel)
        if cached is not None:
            return cached
        fd = self._dirfds[""]
        acc = ""
        for comp in rel.split("/"):
            if comp in ("", ".", ".."):                # never traverse '..'/'.' (stay beneath root)
                continue
            acc = (acc + "/" + comp) if acc else comp
            nxt = self._dirfds.get(acc)
            if nxt is None:
                nxt = self._opendir(fd, comp)
                self._dirfds[acc] = nxt
            fd = nxt
        return fd

    def list_dir(self, relpath: str, limit: int) -> list:
        dfd = self._resolve_dir(relpath)
        cap = max(0, int(limit))
        out: list = []
        scanned = 0
        with os.scandir(dfd) as it:                    # readable dir fd (O_PATH would EBADF)
            for e in it:
                scanned += 1
                if scanned > cap + _SCAN_SLACK:        # hostile endless/huge dir -> bound total work
                    self.scan_truncated = True
                    break
                if e.name in (".", ".."):
                    continue
                if e.is_symlink():                     # never follow a symlink -> skip + count
                    self.symlinks_skipped += 1
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    out.append((e.name, True, 0))
                elif stat.S_ISREG(st.st_mode):
                    out.append((e.name, False, int(st.st_size)))
                else:
                    self.special_skipped += 1          # FIFO/socket/device -> skip (no block/handler)
                    continue
                if len(out) > cap:                     # retain cap+1 (overflow detectable)
                    break
        return out

    def read_file(self, relpath: str, max_bytes: int) -> bytes:
        rel = relpath.strip("/")
        parent, _, name = rel.rpartition("/")
        if not name:
            return b""
        dfd = self._resolve_dir(parent)
        try:
            pfd = os.open(name, _PIN_FLAGS, dir_fd=dfd)    # O_PATH pin: no block, no handler, no follow
        except OSError:
            return b""
        try:
            st = os.fstat(pfd)
            if not stat.S_ISREG(st.st_mode):               # FIFO/dir/device/socket/symlink -> not a file
                return b""
            if _mnt_id(pfd) != self._root_mnt or st.st_dev != self._root_dev:
                return b""                                 # boundary crossed (TOCTOU swap) -> no leak
            try:
                rfd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            except OSError:
                return b""
        finally:
            os.close(pfd)
        try:
            cap = max(0, int(max_bytes))
            buf = bytearray()
            while len(buf) < cap:
                chunk = os.read(rfd, min(1 << 16, cap - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf[:cap])
        finally:
            os.close(rfd)

    def close(self) -> None:
        for fd in self._dirfds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        self._dirfds.clear()


# ------------------------------------------------------------------- creds handling
def _write_cred(cfg) -> str:
    """A ``0600`` ``mount.cifs`` credentials file (``mkstemp`` is ``O_EXCL`` + ``0600``).
    Keeps the password OUT of argv (the process list); unlinked right after the mount."""
    fd, path = tempfile.mkstemp(prefix="sl-cred-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(f"username={cfg.username or ''}\n")
            fh.write(f"password={cfg.password or ''}\n")
            if cfg.domain:
                fh.write(f"domain={cfg.domain}\n")
    except BaseException:                              # a partial write still wrote the secret -> shred
        _shred_unlink(path)
        raise
    return path


def _shred_unlink(path: str) -> None:
    try:
        n = os.path.getsize(path)
        with open(path, "r+b") as fh:
            fh.write(b"\x00" * n)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


# --------------------------------------------------------------------- mount reader
class MountReader:
    """``ShareReader`` that mounts each discovered share READ-ONLY and crawls it with
    :class:`_ContainedDir`. Discovery is delegated to a programmatic reader (unchanged
    from crawl mode); only ACCESS differs."""

    def __init__(self, cfg, host: str, protocol: str, discovery, runner):
        self._cfg = cfg
        self._host = host
        self._protocol = protocol
        self._discovery = discovery
        self._runner = runner
        self._mounts: dict[str, dict] = {}     # share -> {mp, fs, mounted, cred}
        self.mount_succeeded = False
        self.symlinks_skipped = 0
        self.special_skipped = 0
        # Fail-closed classification signals (finding #6-style discipline): a mount that
        # never installed is honestly attributed, never a false success and never a
        # (misleading) "unreachable". Aggregated by the executor after close().
        self.mount_privilege_unavailable = False   # `sudo -n` rejected / sudo absent (BUG-0 D6)
        self.smb_hash_mount_unsupported = False    # NT-hash-only SMB auth (mount.cifs can't) (BUG-1)

    # -- discovery (delegated) -------------------------------------------------
    def list_shares(self) -> list[str]:
        return self._discovery.list_shares()

    # -- privilege wrapping (BUG-0) --------------------------------------------
    def _should_sudo(self) -> bool:
        """Whether to elevate just the mount/umount syscall via ``sudo -n``. ``auto`` =
        wrap iff the process is non-root (the normal venv-operator case), so the Python/
        crawl process stays unprivileged while root performs only the mount."""
        mode = getattr(self._cfg, "share_mount_sudo", "auto")
        if mode == "always":
            return True
        if mode == "never":
            return False
        return os.geteuid() != 0                     # auto

    def _priv_wrap(self, argv: list[str]) -> list[str]:
        """Prepend ``sudo -n`` to a mount/umount argv unless root or disabled. ``-n`` is
        NON-INTERACTIVE: sudo never prompts and no password is ever passed to it (SMB
        creds travel only via the 0600 cred file, read by root at mount time)."""
        return (["sudo", "-n", *argv]) if self._should_sudo() else list(argv)

    # Force C locale on the sudo invocation so denial detection matches a stable,
    # non-localized message set (MEDIUM-1).
    _SUDO_ENV = {"LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"}

    # sudo's OWN refusal markers (distinct from a genuine mount-tool failure): a missing
    # NOPASSWD rule, no tty for a password prompt, requiretty, or the user not in sudoers.
    # Broadened past the single "a password is required" string (MEDIUM-1).
    _SUDO_DENIAL_MARKERS = (
        "a password is required", "a terminal is required", "no tty present",
        "is not allowed to run", "not allowed to execute", "may not run",
        "sorry, user", "no passwd entry", "is not in the sudoers",
        "not in the sudoers file", "requiretty", "not allowed to run sudo",
        "unknown user", "may not execute",
        # stable C-locale sudo configuration/binary failures (MEDIUM-2, final round):
        "no new privileges", "effective uid is not 0",
        "must be owned by uid 0 and have the setuid bit set",
        "no valid sudoers sources found",
    )

    def _sudo_denied(self, result) -> bool:
        """Did ``sudo -n`` itself refuse (vs. the mount tool failing)? Keys off sudo being
        absent (ENOENT -> ``missing_tool``) or sudo-specific stderr markers only, so a
        genuine ``mount.cifs`` failure is NOT misread as a privilege problem."""
        if not self._should_sudo():
            return False
        if getattr(result, "missing_tool", None) == "sudo":
            return True
        text = ((getattr(result, "stderr", "") or "") + " "
                + (getattr(result, "error", "") or "")).casefold()
        return any(marker in text for marker in self._SUDO_DENIAL_MARKERS)

    # -- mount lifecycle -------------------------------------------------------
    def _smb_hash_only(self) -> bool:
        """SMB auth that relies on an NT hash with NO password. The kernel CIFS client
        cannot do pass-the-hash the way impacket (crawl mode) can, and silently mounting
        ``guest`` instead would be an unauthenticated mount masquerading as the operator's
        session -- so this is refused honestly (BUG-1) rather than downgraded."""
        return (self._protocol != "nfs"
                and bool(getattr(self._cfg, "nt_hash", None))
                and not getattr(self._cfg, "password", None))

    def _mount_argv(self, share: str, mp: str) -> tuple[list[str], Optional[str]]:
        # argv[0] stays the bare mount helper; `sudo -n` wrapping is applied in _do_mount /
        # _umount (keeps _mount_argv a pure opts builder and the cred file off argv).
        #
        # Option ORDER is a safety invariant (HIGH-1): CIFS/NFS resolve duplicate options
        # last-wins, so the operator `--share-mount-opts` passthrough is emitted FIRST and
        # the tool-controlled safety/auth/identity options are appended AFTER it -- an
        # operator string can never override `ro,nosuid,nodev,noexec,sec=ntlmssp`.
        # The passthrough is a POSITIVE ALLOWLIST at config time (only safe tuning keys);
        # here we re-filter through the SAME allowlist (defense in depth) so a
        # secret/auth/destination option can never reach the mount argv even if a cfg were
        # forced past validation. Ordering + allowlist together close the injection class.
        raw_extra = getattr(self._cfg, "share_mount_opts", None)
        safe_extra = _split_safe_mount_opts(raw_extra, self._protocol)[0] if raw_extra else []
        if self._protocol == "nfs":
            src = f"{self._host}:{share}"           # share == export path, e.g. /export
            parts = list(safe_extra) + ["soft", "timeo=100", "retrans=2"]
            parts += ["ro", "nosuid", "nodev", "noexec"]       # MANDATORY last
            return (["mount.nfs", src, mp, "-o", ",".join(parts)], None)
        # SMB (BUG-1 hardening): explicit sec=ntlmssp, allowlisted dialect. When root
        # performs the mount on behalf of a non-root crawl (sudo wrap), remap ownership so
        # the mounted tree is readable by the unprivileged crawl process.
        vers = getattr(self._cfg, "share_smb_vers", None) or "3.0"
        parts = list(safe_extra)
        if self._should_sudo():
            parts += [f"uid={os.geteuid()}", f"gid={os.getegid()}", "forceuid", "forcegid"]
        cred = None
        if self._cfg.username and self._cfg.password:
            # NOTE: the password is NEVER in argv -- it lives in a 0600 cred file that
            # `sudo mount.cifs` (root) reads and we unlink immediately. Only the short-lived
            # cred-file PATH (not the secret) transits argv; passing it via env would need
            # sudo env_keep (widening sudoers), so the unlinked-0600-path is the accepted
            # low-risk route (HIGH-2).
            cred = _write_cred(self._cfg)
            parts.append(f"cred={cred}")
        else:
            parts.append("guest")                   # no secret -> anonymous/null-session share
        parts += ["ro", "nosuid", "nodev", "noexec", "sec=ntlmssp", f"vers={vers}"]  # MANDATORY last
        return (["mount.cifs", f"//{self._host}/{share}", mp, "-o", ",".join(parts)], cred)

    def _do_mount(self, share: str, mp: str) -> bool:
        """Run the hardened RO mount; return whether a mount is actually installed
        (:func:`_is_mounted`, reconciled from the real state, NOT the helper's rc).
        Overridable test seam. The creds file is unlinked right after the call. Three
        non-success outcomes are told apart (D6): NT-hash-only SMB auth, a `sudo -n`
        refusal, and a genuine mount failure -- each a distinct fail-closed signal."""
        if self._smb_hash_only():                    # refuse before mounting (no silent guest)
            self.smb_hash_mount_unsupported = True
            return False
        argv, cred = self._mount_argv(share, mp)
        self._mounts[share]["cred"] = cred           # register BEFORE running (cleanup covers partial)
        env = self._SUDO_ENV if self._should_sudo() else None   # C locale -> stable denial text
        try:
            result = self._runner.run(self._priv_wrap(argv), env=env,
                                      timeout=getattr(self._cfg, "tool_timeout_s", 60))
        finally:
            if cred:
                _shred_unlink(cred)                  # consumed at mount time -> shrink leak window
                self._mounts[share]["cred"] = None
        if self._sudo_denied(result):                # privilege, not reachability (BUG-0 D6)
            self.mount_privilege_unavailable = True
            return False
        return _is_mounted(mp)

    def _ensure_mounted(self, share: str) -> dict:
        entry = self._mounts.get(share)
        if entry is not None:
            if entry["fs"] is None:                  # a prior mount attempt failed
                raise OSError(f"mount {share!r} previously failed")
            return entry
        mp = tempfile.mkdtemp(prefix="sl-mnt-")       # 0700
        entry = {"mp": mp, "fs": None, "mounted": False, "cred": None}
        self._mounts[share] = entry                   # REGISTER before mount (crash/partial cleanup)
        try:
            mounted = self._do_mount(share, mp)
        except BaseException:                         # incl. KeyboardInterrupt: reconcile then re-raise
            entry["mounted"] = _is_mounted(mp)         # a late/partial mount still needs teardown
            raise
        entry["mounted"] = mounted
        if not mounted:
            raise OSError(f"mount {share!r} failed")
        self.mount_succeeded = True
        entry["fs"] = _ContainedDir(mp)
        return entry

    # -- read-only access (contained) -----------------------------------------
    def list_dir(self, share: str, path: str, limit: int) -> list:
        from .share_loot import _Entry
        entry = self._ensure_mounted(share)
        return [_Entry(n, d, s) for (n, d, s) in entry["fs"].list_dir(path, limit)]

    def read_file(self, share: str, path: str, max_bytes: int) -> bytes:
        entry = self._ensure_mounted(share)
        return entry["fs"].read_file(path, max_bytes)

    # -- teardown (guaranteed, independent per resource) -----------------------
    def _umount(self, mp: str) -> None:
        env = self._SUDO_ENV if self._should_sudo() else None
        self._runner.run(self._priv_wrap(["umount", mp]), env=env,
                         timeout=getattr(self._cfg, "tool_timeout_s", 60))
        if _is_mounted(mp):                           # still busy/failed -> lazy detach fallback
            self._runner.run(self._priv_wrap(["umount", "-l", mp]), env=env,
                             timeout=getattr(self._cfg, "tool_timeout_s", 60))

    def close(self) -> None:
        for entry in self._mounts.values():
            fs = entry.get("fs")
            if fs is not None:
                self.symlinks_skipped += fs.symlinks_skipped
                self.special_skipped += fs.special_skipped
                try:
                    fs.close()                        # close ALL fds FIRST (unbusy the mount)
                except Exception:
                    pass
            # Source of truth = the REAL mount state from /proc/self/mountinfo (robust to
            # a stale backing fs, where os.path.ismount lstat's the mountpoint and lies).
            if entry.get("mounted") or _is_mounted(entry["mp"]):
                try:
                    self._umount(entry["mp"])
                except Exception:
                    pass
            if entry.get("cred"):
                _shred_unlink(entry["cred"])
            try:
                if not _is_mounted(entry["mp"]):      # rmdir only if confirmed unmounted
                    os.rmdir(entry["mp"])
            except OSError:
                pass
        self._mounts.clear()
        try:
            self._discovery.close()
        except Exception:
            pass


# ------------------------------------------------------ already-mounted local path
# Synthetic host/share labels for a local-path crawl: the raw operator mountpoint never
# enters a receipt (paths can contain secrets), exactly like the network-crawl `loc:`
# opacity. These safe labels stand in for the host/share dimensions.
LOCAL_HOST = "local"
LOCAL_SHARE = "local-mount"


class LocalMountReader(MountReader):
    """Crawl a share the OPERATOR already mounted (GAP-2). Reuses :class:`_ContainedDir`
    unchanged, so a local-path crawl has the SAME containment guarantees as mount mode
    (mnt_id-pinned, ``O_NOFOLLOW``/``O_PATH``, symlink/``..``/xdev contained). It performs
    NO mount and NO umount: the operator owns the mount lifecycle.

    TOCTOU (finding #8 / HIGH-3): :func:`_open_and_verify_mountpoint` opens the operator
    path component-by-component with ``O_NOFOLLOW`` (NO ``realpath``) and ties the OPEN fd
    to a stable mount id + fstype across a pre- and post-open mountinfo lookup, then hands
    the verified fd straight to ``_ContainedDir`` (no second open to race).
    Close (finding #7): ``close()`` releases the contained dir's raw fds (else the operator
    mount stays busy) but NEVER ``umount``/``rmdir``/discovery-teardown."""

    def __init__(self, cfg, local_path: str, runner=None):
        self._cfg = cfg
        self._host = LOCAL_HOST
        self._protocol = "local"
        self._discovery = None
        self._runner = runner                        # retained only so a test can prove it is unused
        self._mounts = {}
        self.mount_succeeded = True                  # the operator's mount is the "success"
        self.symlinks_skipped = 0
        self.special_skipped = 0
        self.mount_privilege_unavailable = False
        self.smb_hash_mount_unsupported = False
        # Open + verify the mountpoint BEFORE any crawl. A non-mountpoint / symlink
        # component / TOCTOU swap / unverifiable identity raises _Contained -> the executor
        # classifies it inconclusive:not_a_mountpoint (never unreachable, never a pass).
        root_fd = _open_and_verify_mountpoint(str(local_path))
        # _ContainedDir takes ownership of root_fd and closes it itself on any construction
        # failure, so there is no separate close here (that would double-close).
        self._fs = _ContainedDir(str(local_path), root_fd=root_fd)

    def list_shares(self) -> list[str]:
        return [LOCAL_SHARE]

    def list_dir(self, share: str, path: str, limit: int) -> list:
        from .share_loot import _Entry
        return [_Entry(n, d, s) for (n, d, s) in self._fs.list_dir(path, limit)]

    def read_file(self, share: str, path: str, max_bytes: int) -> bytes:
        return self._fs.read_file(path, max_bytes)

    def close(self) -> None:
        # finding #7: aggregate + release the contained dir's fds ONLY. The operator owns
        # the mount, so no _umount / rmdir / discovery.close() here.
        self.symlinks_skipped += self._fs.symlinks_skipped
        self.special_skipped += self._fs.special_skipped
        try:
            self._fs.close()
        except Exception:
            pass

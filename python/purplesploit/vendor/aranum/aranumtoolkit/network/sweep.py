#!/usr/bin/env python3
"""Gated, lockout-aware recursion engine for :command:`aranum sweep`.

The module is deliberately independent of the single-pass front door.  It
drives one credential, one host, and one transport per isolated cell; journals
the reservation before dispatch; ingests the resulting ``_meta.json``; and
repeats waves until the owned-host and eligible-credential sets reach a fixed
point.
"""

from __future__ import annotations

import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional, Sequence


HERE = Path(__file__).resolve().parent
LOCAL_ENUM = HERE / "local-enum.py"
LOCKOUT_MODULE = HERE / "lockout.py"
# sweep-state-2 narrowed ownership to a clean OK (REVIEW-020). A v0.35.0
# "sweep-state-1" journal could persist a REMOTE_ERR attempt carrying an
# owned_wave, which the current validator would otherwise reject as corrupt,
# forcing a history-destroying --reset. _load migrates such a journal in place
# (ownership recomputed from OK; attempts/reservations/lockout preserved).
STATE_SCHEMA = "sweep-state-2"
_MIGRATABLE_STATE_SCHEMAS = {"sweep-state-1"}
SUMMARY_SCHEMA = "sweep-summary-1"
# Ownership requires a POSITIVELY established authenticated enumeration: a clean
# OK (the enum script ran to completion, which cannot happen without auth + code
# execution). Every error status is ambiguous about whether we gained control —
# an unclassified transport exception, a TLS/DNS error, or a pre-connection
# payload refuse all surface as REMOTE_ERR, and counting any of those as owned
# lets a propagation wave claim hosts it never authenticated to (false ownership,
# premature fixed point, credentials sprayed onward on a false premise). For a
# credential-propagation engine, under-claiming an authenticated-but-enum-errored
# host is a tolerable recall cost; false ownership is not. See REVIEW-020.
OWNED_OUTCOMES = {"OK"}
# Positive non-Windows product evidence: a host advertising one of these stacks
# is not Windows even when it exposes an SMB/445 (`exec`) port, so the port signal
# must not relabel it Windows (and seed a synthetic WinRM endpoint). Mirrors
# local-enum's NOT_WINDOWS_PRODUCT. See REVIEW-020.
_NOT_WINDOWS_PRODUCT = re.compile(
    r"samba|xrdp|linux|ubuntu|debian|red ?hat|centos|fedora|freebsd|openbsd|"
    r"alpine|suse", re.I)
TRANSPORT_ORDER = ("winrm", "ssh")
EXEC_METHODS = ("wmiexec", "smbexec", "psexec")
JOURNAL_TRANSPORTS = TRANSPORT_ORDER + EXEC_METHODS
NT_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def _load_lockout_module():
    spec = importlib.util.spec_from_file_location("aranum_sweep_lockout", LOCKOUT_MODULE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load lockout accountant: {LOCKOUT_MODULE}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["aranum_sweep_lockout"] = module
    spec.loader.exec_module(module)
    return module


LOCKOUT = _load_lockout_module()


class SweepError(RuntimeError):
    """An operator-facing recursion error."""


class CorruptStateError(SweepError):
    """A state file cannot be trusted for fail-closed resume."""


def _normalize(value: object) -> str:
    if not isinstance(value, str):
        return ""
    try:
        value = unicodedata.normalize("NFKC", value).strip()
    except (TypeError, UnicodeError):
        return ""
    if any(unicodedata.category(char).startswith("C") for char in value):
        return ""
    return value


def _atomic_json(path: Path, value: object) -> None:
    """Atomically replace *path* with a private JSON document."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    token = uuid.uuid4().hex
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{token}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        payload = (json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)
                   + "\n").encode("utf-8", "strict")
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short journal write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


class SweepRunLock:
    """Exclusive advisory lock for one output tree's complete sweep run."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: Optional[int] = None

    @property
    def acquired(self) -> bool:
        return self._fd is not None

    def acquire(self) -> "SweepRunLock":
        if self._fd is not None:
            return self
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise SweepError(
                f"another sweep propagation run is already active for "
                f"{self.path.parent}"
            ) from exc
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def release(self) -> None:
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> "SweepRunLock":
        return self.acquire()

    def __exit__(self, _exc_type, _exc, _traceback) -> None:
        self.release()


@dataclass(frozen=True)
class Credential:
    cred_id: str
    account: str
    user: str
    auth_scope: str
    kind: str
    secret: str = field(repr=False)
    domain: str = ""
    key_path: str = ""
    source: str = "operator"
    source_host: str = ""

    @property
    def account_key(self) -> tuple[str, str]:
        return self.auth_scope, self.account

    def supports(self, transport: str) -> bool:
        if transport == "winrm":
            return self.kind == "password"
        if transport == "ssh":
            return self.kind in {"password", "key"}
        if transport in EXEC_METHODS:
            return self.kind == "nthash"
        return False


@dataclass
class Host:
    name: str
    os_name: str = "unknown"
    ports: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Cell:
    wave: int
    credential: Credential
    host: Host
    transport: str
    artifact_dir: Path


def _credential_id(auth_scope: str, account: str, kind: str, secret: str) -> str:
    secret_digest = hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()
    identity = json.dumps(
        [auth_scope.casefold(), account.casefold(), kind, secret_digest],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8", "strict")
    return "cred-" + hashlib.sha256(identity).hexdigest()[:24]


def _declared_account(user: str, auth_scope: str, domain: str) -> str:
    user = _normalize(user)
    domain = _normalize(domain)
    if auth_scope == "domain" and domain and "\\" not in user and "@" not in user:
        return f"{domain}\\{user}"
    return user


def _make_credential(*, user: str, auth_scope: str, kind: str, secret: str,
                     domain: str = "", key_path: str = "", source: str = "operator",
                     source_host: str = "", account: str = "") -> Optional[Credential]:
    scope = _normalize(auth_scope).casefold()
    normalized_user = _normalize(user)
    normalized_account = _normalize(account) or _declared_account(
        normalized_user, scope, domain)
    if not normalized_user or not normalized_account or not secret:
        return None
    cred_id = _credential_id(scope, normalized_account, kind, secret)
    return Credential(
        cred_id=cred_id,
        account=normalized_account,
        user=normalized_user,
        auth_scope=scope,
        kind=kind,
        secret=secret,
        domain=_normalize(domain),
        key_path=key_path,
        source=source,
        source_host=_normalize(source_host),
    )


def operator_credentials(*, user: str = "", password: Optional[str] = None,
                         key: Optional[str] = None, nthash: Optional[str] = None,
                         domain: str = "", auth_scope: Optional[str] = None,
                         local_auth: bool = False,
                         creds_path: Optional[str] = None) -> list[Credential]:
    """Expand CLI and creds-file secrets without merging same-user rows."""
    scope = (auth_scope or ("local" if local_auth else "")).casefold()
    credentials: dict[str, Credential] = {}

    def add(candidate: Optional[Credential]) -> None:
        if candidate is not None:
            credentials.setdefault(candidate.cred_id, candidate)

    if password:
        add(_make_credential(user=user, auth_scope=scope, kind="password",
                             secret=password, domain=domain))
    if key:
        key_path = Path(key).expanduser()
        try:
            key_secret = key_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise SweepError(f"cannot read operator key {key_path}: {exc}") from exc
        add(_make_credential(user=user, auth_scope=scope, kind="key",
                             secret=key_secret, key_path=str(key_path), domain=domain))
    if nthash:
        if NT_RE.fullmatch(nthash) is None:
            raise SweepError("-H/--hash must be a 32-hex NT hash")
        add(_make_credential(user=user, auth_scope=scope, kind="nthash",
                             secret=nthash.lower(), domain=domain))

    if creds_path:
        path = Path(creds_path)
        if not path.is_file():
            raise SweepError(f"creds file not found: {path}")
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise SweepError(f"cannot read creds file {path}: {exc}") from exc
        for lineno, raw in enumerate(lines, 1):
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            parts = raw.strip().split(None, 2)
            if len(parts) != 3:
                raise SweepError(
                    f"creds line {lineno}: expected '<host|*> <user> <secret>'"
                )
            _selector, row_user, row_secret = parts
            if row_secret.startswith("nt:"):
                value = row_secret[3:]
                if NT_RE.fullmatch(value) is None:
                    raise SweepError(
                        f"creds line {lineno}: nt: secret must be 32 hex characters"
                    )
                add(_make_credential(user=row_user, auth_scope=scope, kind="nthash",
                                     secret=value.lower(), domain=domain))
                continue
            key_path = Path(row_secret).expanduser()
            if key_path.is_file():
                try:
                    key_secret = key_path.read_text(encoding="utf-8")
                except (OSError, UnicodeError) as exc:
                    raise SweepError(f"cannot read operator key {key_path}: {exc}") from exc
                add(_make_credential(user=row_user, auth_scope=scope, kind="key",
                                     secret=key_secret, key_path=str(key_path), domain=domain))
            else:
                add(_make_credential(user=row_user, auth_scope=scope, kind="password",
                                     secret=row_secret, domain=domain))
    return list(credentials.values())


def harvested_credentials(records: Iterable[dict], out_dir: Path) -> list[Credential]:
    """Adapt structurally shaped, still-untrusted evidence for the explicit gate."""
    credentials: dict[str, Credential] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        kind = str(record.get("kind", ""))
        scope = str(record.get("auth_scope", "")).casefold()
        account = _normalize(record.get("account"))
        source_host = _normalize(record.get("source_host"))
        # Unknown/unbound records and non-OS secret shapes stay evidence-only.
        if kind not in {"password", "key", "nthash"} or scope not in {
                "local", "domain", "machine"} or not account or not source_host:
            continue
        secret = record.get("secret")
        if not isinstance(secret, str) or not secret:
            continue
        key_path = ""
        if kind == "key":
            ref = record.get("secret_ref")
            if not isinstance(ref, str) or not ref.startswith("keys/"):
                continue
            candidate = (out_dir / "harvested" / ref).resolve()
            harvested_root = (out_dir / "harvested").resolve()
            if harvested_root not in candidate.parents or not candidate.is_file():
                continue
            key_path = str(candidate)
        candidate = _make_credential(
            user=str(record.get("user") or account),
            account=account,
            auth_scope=scope,
            kind=kind,
            secret=secret,
            key_path=key_path,
            domain=str(record.get("domain", "")),
            source="harvested",
            source_host=source_host,
        )
        if candidate is not None:
            credentials.setdefault(candidate.cred_id, candidate)
    return list(credentials.values())


def _host_records(inventory: dict) -> dict[str, Host]:
    grouped: dict[str, dict] = {}
    entries = inventory.get("entries", []) if isinstance(inventory, dict) else []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("state") not in {None, "open"}:
            continue
        if str(entry.get("proto", "tcp")).casefold() != "tcp":
            continue
        host = _normalize(entry.get("ip"))
        try:
            port = int(entry.get("port"))
        except (TypeError, ValueError):
            continue
        if not host or not 1 <= port <= 65535:
            continue
        service = str(entry.get("service", "")).casefold()
        product = " ".join(str(entry.get(key, "")) for key in (
            "service", "product", "extrainfo"
        )).casefold()
        categories = {str(item).casefold() for item in entry.get("categories", [])
                      if isinstance(item, str)}
        record = grouped.setdefault(host, {"ports": {}, "products": []})
        if port in {5985, 5986} or service in {"winrm", "wsman"}:
            record["ports"].setdefault("winrm", port)
        if port == 22 or "ssh" in service or "ssh" in categories:
            record["ports"].setdefault("ssh", port)
        if port == 445 or service in {"smb", "microsoft-ds", "netbios-ssn"}:
            record["ports"].setdefault("exec", port)
        if product:
            record["products"].append(product)

    hosts: dict[str, Host] = {}
    for name, record in grouped.items():
        if not record["ports"]:
            continue
        products = " ".join(record["products"])
        # Graded OS evidence, strongest first (REVIEW-020): the literal "windows"
        # wins even beside a non-Windows app banner (a Windows host running Red Hat
        # JBoss stays Windows); then any explicit non-Windows OS/server banner
        # (samba/xrdp/linux/ubuntu/...) outranks both the generic "microsoft-ds"
        # service name and a bare "microsoft" APP banner, so a Linux host running
        # Microsoft SQL/IIS is not promoted to Windows (and not WinRM-seeded); only
        # a bare "microsoft" with no OS banner is Windows; then the port signal.
        if "windows" in products:
            os_name = "windows"
        elif _NOT_WINDOWS_PRODUCT.search(products):
            os_name = "linux"
        elif "microsoft" in products:
            os_name = "windows"
        elif "winrm" in record["ports"] or "exec" in record["ports"]:
            os_name = "windows"
        elif "ssh" in record["ports"]:
            os_name = "linux"
        else:
            os_name = "unknown"
        # Discovery's default nmap scan (top-1000 ports) omits WinRM (5985/5986),
        # which rank well outside the top 1000 by frequency. A host is still
        # classified Windows above when its SMB port (445, inside top-1000) seeds
        # an `exec` entry or its service banners carry a windows/microsoft product
        # string, so seed WinRM as a candidate endpoint: it is aranum's default
        # Windows management transport. Without this, a WinRM-only Windows host
        # carries no actionable transport and the propagation wave never attempts
        # it (owning nothing). setdefault preserves a port the scan observed.
        # NOTE: this only reaches hosts already classified Windows with >=1 port
        # entry; a Windows host exposing only LDAP/RDP (no 445, no WinRM, no SSH)
        # has no port entry and is dropped above — widening discovery port
        # coverage is tracked separately, not in this transport-seeding fix.
        if os_name == "windows":
            record["ports"].setdefault("winrm", 5985)
        hosts[name] = Host(name=name, os_name=os_name, ports=record["ports"])
    return hosts


def _transport_port(host: Host, transport: str) -> Optional[int]:
    """Return the endpoint port for a journal transport identity."""
    if transport in EXEC_METHODS:
        return host.ports.get("exec")
    return host.ports.get(transport)


def load_inventory(path: Path) -> dict:
    try:
        inventory = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SweepError(f"cannot parse recursion inventory {path}: {exc}") from exc
    if not isinstance(inventory, dict) or not isinstance(inventory.get("entries"), list):
        raise SweepError(f"invalid recursion inventory contract: {path}")
    return inventory


class AuthorizedScope:
    """Exact names plus declared IP networks/ranges from the original target."""

    def __init__(self, names: Iterable[str] = (), networks: Iterable[object] = (),
                 ranges: Iterable[tuple[ipaddress.IPv4Address,
                                        ipaddress.IPv4Address]] = ()) -> None:
        self.names = {_normalize(name).casefold() for name in names if _normalize(name)}
        self.networks = list(networks)
        self.ranges = list(ranges)

    @classmethod
    def from_target(cls, target: str, kind: str, initial_hosts: Iterable[str]) -> "AuthorizedScope":
        if kind == "nmap":
            return cls(names=initial_hosts)
        path = Path(target)
        if path.is_file():
            raw_tokens = []
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                raw_tokens.extend(line.split("#", 1)[0].split())
        else:
            raw_tokens = [piece for piece in re.split(r"[\s,]+", target) if piece]
        # The initial inventory is the concrete result of scanning the original
        # operator declaration (including hostname resolution for list input).
        # Preserve those exact addresses while never admitting a rediscovered
        # address outside the declaration/network below.
        names: list[str] = list(initial_hosts)
        networks: list[object] = []
        ranges: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = []
        for token in raw_tokens:
            try:
                networks.append(ipaddress.ip_network(token, strict=False))
                continue
            except ValueError:
                pass
            match = re.fullmatch(r"((?:\d{1,3}\.){3})(\d{1,3})-(\d{1,3})", token)
            if match:
                try:
                    first = ipaddress.ip_address(match.group(1) + match.group(2))
                    last = ipaddress.ip_address(match.group(1) + match.group(3))
                    if int(first) <= int(last):
                        ranges.append((first, last))
                        continue
                except ValueError:
                    pass
            names.append(token)
        return cls(names=names, networks=networks, ranges=ranges)

    def contains(self, host: str) -> bool:
        normalized = _normalize(host)
        if not normalized:
            return False
        if normalized.casefold() in self.names:
            return True
        try:
            address = ipaddress.ip_address(normalized)
        except ValueError:
            return False
        return (any(address in network for network in self.networks)
                or any(int(first) <= int(address) <= int(last)
                       for first, last in self.ranges))


class SweepJournal:
    """Atomic append-then-finalize journal plus derived recursion sets.

    The journal is trusted operator-local state.  Its counter and hash chain
    make naive roster deletion, re-keying, reordering, and duplication fail
    closed, but provide tamper evidence rather than secrecy or authenticity.
    An adversary able to rewrite both the roster and its chain head already
    controls the operator's filesystem and is outside the lockout accountant's
    threat model, which prevents accidental or policy-violating over-spray in
    normal operation.
    """

    CHAIN_ROOT = "0" * 64

    ATTEMPT_FIELDS = {
        "cred_id", "auth_scope", "account", "host", "transport", "reserved",
        "outcome", "failure_count", "owned_wave", "wave", "artifact_dir",
        "prev", "self",
    }

    def __init__(self, path: Path, discovered: Iterable[str],
                 credentials: dict[str, Credential], *, reset: bool = False) -> None:
        self.path = path
        self.credentials = credentials
        if path.exists() and not reset:
            self.resumed = True
            self.data = self._load()
        else:
            self.resumed = False
            self.data = {
                "schema": STATE_SCHEMA,
                "run_id": uuid.uuid4().hex,
                "attempts": [],
                "reservations_charged": 0,
                "chain_count": 0,
                "last_hash": self.CHAIN_ROOT,
                "owned": [],
                "lockout_halted": [],
                "discovered": sorted(set(discovered)),
                "known_cred_ids": [],
                "propagated_cred_ids": [],
                "completed_waves": 0,
                "active_wave": None,
                "fixed_point": False,
            }
            self.write()

    @staticmethod
    def _canonical_entry(entry: dict) -> bytes:
        """Return canonical hash material for an entry, excluding ``self``."""
        return json.dumps(
            {key: value for key, value in entry.items() if key != "self"},
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8", "strict")

    @classmethod
    def _entry_hash(cls, entry: dict) -> str:
        return hashlib.sha256(cls._canonical_entry(entry)).hexdigest()

    def _refresh_chain(self) -> None:
        """Seal the current append-only roster after trusted state updates."""
        previous = self.CHAIN_ROOT
        attempts = self.data["attempts"]
        for entry in attempts:
            entry["prev"] = previous
            entry["self"] = self._entry_hash(entry)
            previous = entry["self"]
        self.data["chain_count"] = len(attempts)
        self.data["last_hash"] = previous

    @classmethod
    def _migrate_legacy_ownership(cls, value: dict) -> None:
        """Migrate a pre-REVIEW-020 journal to the current ownership predicate.

        Verifies the stored append-only hash chain over the attempts exactly as
        written (a tampered legacy journal is still rejected), then drops the
        ownership marker from every attempt whose outcome is no longer an owned
        outcome, recomputes the owned set from OK-only, re-seals the chain and
        stamps the current schema. Attempt identities, reservation counts and
        lockout history are preserved, so resume keeps its tried-cell and
        lockout accounting instead of being forced through a lossy --reset.
        """
        attempts = value.get("attempts")
        if not isinstance(attempts, list):
            raise ValueError("bad attempts")
        # 1) Verify the stored chain AND the structural soundness of every field
        #    this migration relies on, BEFORE transforming anything — so a tampered
        #    or malformed legacy journal is rejected, never silently sanitized
        #    (laundered) past the strict checks by the re-seal below.
        if (not isinstance(value.get("chain_count"), int)
                or isinstance(value.get("chain_count"), bool)
                or value["chain_count"] != len(attempts)):
            raise ValueError("legacy chain count mismatch")
        if not isinstance(value.get("owned"), list) or not all(
                isinstance(host, str) for host in value["owned"]):
            raise ValueError("malformed legacy owned set")
        previous = cls.CHAIN_ROOT
        for entry in attempts:
            if not isinstance(entry, dict) or set(entry) != cls.ATTEMPT_FIELDS:
                raise ValueError("malformed legacy attempt fields")
            wave = entry["wave"]
            if not isinstance(wave, int) or isinstance(wave, bool) or wave < 1:
                raise ValueError("malformed legacy wave")
            # The legacy ownership marker was a positive int equal to the attempt's
            # wave (set only for an owned outcome) or None. Enforce that exact rule
            # here so a bogus marker (0, a mismatched wave, ...) is rejected rather
            # than silently cleared below and laundered past strict validation.
            owned_wave = entry["owned_wave"]
            if owned_wave is not None and (
                    not isinstance(owned_wave, int) or isinstance(owned_wave, bool)
                    or owned_wave != wave):
                raise ValueError("malformed legacy owned_wave")
            if entry.get("prev") != previous or entry.get("self") != cls._entry_hash(entry):
                raise ValueError("broken legacy attempt hash chain")
            previous = entry["self"]
        if value.get("last_hash") != previous:
            raise ValueError("legacy hash chain head mismatch")
        # 2) Recompute ownership under the current predicate; drop stale markers.
        #    owned is kept canonically sorted, matching normal finalization.
        owned: set = set()
        for entry in attempts:
            if entry["outcome"] in OWNED_OUTCOMES:
                owned.add(entry["host"])
            else:
                entry["owned_wave"] = None
        value["owned"] = sorted(owned)
        value["schema"] = STATE_SCHEMA
        # 3) Re-seal the append-only chain over the migrated entries.
        previous = cls.CHAIN_ROOT
        for entry in attempts:
            entry["prev"] = previous
            entry.pop("self", None)
            entry["self"] = cls._entry_hash(entry)
            previous = entry["self"]
        value["chain_count"] = len(attempts)
        value["last_hash"] = previous

    def _load(self) -> dict:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise CorruptStateError(
                f"corrupt sweep journal {self.path}; pass --reset to start fresh"
            ) from exc
        try:
            schema = value.get("schema") if isinstance(value, dict) else None
            if not isinstance(value, dict) or (
                    schema != STATE_SCHEMA and schema not in _MIGRATABLE_STATE_SCHEMAS):
                raise ValueError("bad schema")
            if schema in _MIGRATABLE_STATE_SCHEMAS:
                # Verify the legacy append-only chain (so a tampered journal is
                # still rejected), then recompute ownership under the current
                # OWNED_OUTCOMES and re-seal as the current schema. Attempts,
                # reservations and lockout accounting are preserved untouched.
                self._migrate_legacy_ownership(value)
            if (not isinstance(value.get("run_id"), str)
                    or re.fullmatch(r"[0-9a-f]{32}", value["run_id"]) is None):
                raise ValueError("bad run id")
            for field in ("owned", "discovered", "known_cred_ids", "propagated_cred_ids"):
                if not isinstance(value.get(field), list) or not all(
                        isinstance(item, str) for item in value[field]):
                    raise ValueError(f"bad {field}")
                if value[field] != sorted(set(value[field])):
                    raise ValueError(f"non-canonical {field}")
                if not all(_normalize(item) == item for item in value[field]):
                    raise ValueError(f"bad {field} value")
            if not isinstance(value.get("lockout_halted"), list):
                raise ValueError("bad halted accounts")
            halted: set[tuple[str, str]] = set()
            for item in value["lockout_halted"]:
                if (not isinstance(item, dict)
                        or set(item) != {"auth_scope", "account"}
                        or not all(isinstance(v, str) for v in item.values())):
                    raise ValueError("bad halted account")
                key = LOCKOUT.normalize_account(
                    (item["auth_scope"], item["account"])
                )
                if (not all(key) or item["auth_scope"] != key[0]
                        or item["account"] != key[1] or key in halted):
                    raise ValueError("invalid halted account")
                halted.add(key)
            if (not isinstance(value.get("completed_waves"), int)
                    or isinstance(value["completed_waves"], bool)
                    or value["completed_waves"] < 0):
                raise ValueError("bad completed wave count")
            if value.get("active_wave") is not None and (
                    not isinstance(value["active_wave"], int)
                    or isinstance(value["active_wave"], bool)
                    or value["active_wave"] < 1):
                raise ValueError("bad active wave")
            if not isinstance(value.get("fixed_point"), bool):
                raise ValueError("bad fixed-point marker")
            attempts = value.get("attempts")
            if not isinstance(attempts, list):
                raise ValueError("bad attempts")
            reservations_charged = value.get("reservations_charged")
            if (not isinstance(reservations_charged, int)
                    or isinstance(reservations_charged, bool)
                    or reservations_charged < 0
                    or len(attempts) != reservations_charged):
                raise ValueError("reservation count mismatch")
            chain_count = value.get("chain_count")
            if (not isinstance(chain_count, int)
                    or isinstance(chain_count, bool)
                    or chain_count < 0
                    or chain_count != len(attempts)):
                raise ValueError("hash chain count mismatch")
            if (not isinstance(value.get("last_hash"), str)
                    or re.fullmatch(r"[0-9a-f]{64}", value["last_hash"]) is None):
                raise ValueError("bad hash chain head")
            derived_owned: set[str] = set()
            derived_halted: set[tuple[str, str]] = set()
            attempted_hosts: set[str] = set()
            attempt_identities: set[tuple[str, str, str, int]] = set()
            previous_hash = self.CHAIN_ROOT
            for entry in attempts:
                if not isinstance(entry, dict) or set(entry) != self.ATTEMPT_FIELDS:
                    raise ValueError("bad attempt fields")
                if (not isinstance(entry["prev"], str)
                        or not isinstance(entry["self"], str)
                        or re.fullmatch(r"[0-9a-f]{64}", entry["prev"]) is None
                        or re.fullmatch(r"[0-9a-f]{64}", entry["self"]) is None
                        or entry["prev"] != previous_hash
                        or entry["self"] != self._entry_hash(entry)):
                    raise ValueError("broken attempt hash chain")
                previous_hash = entry["self"]
                for field in (
                        "cred_id", "auth_scope", "account", "host", "transport",
                        "artifact_dir"):
                    if not isinstance(entry[field], str) or not entry[field]:
                        raise ValueError(f"bad attempt {field}")
                account_key = LOCKOUT.normalize_account(
                    (entry["auth_scope"], entry["account"])
                )
                if not all(account_key):
                    raise ValueError("invalid attempt account")
                if entry["transport"] not in JOURNAL_TRANSPORTS:
                    raise ValueError("unknown attempt transport")
                credential = self.credentials.get(entry["cred_id"])
                if (credential is None
                        or credential.cred_id != _credential_id(
                            credential.auth_scope, credential.account,
                            credential.kind, credential.secret)
                        or entry["auth_scope"] != credential.auth_scope
                        or entry["account"] != credential.account
                        or not credential.supports(entry["transport"])):
                    raise ValueError("attempt credential identity mismatch")
                if entry["reserved"] is not True or not isinstance(
                        entry["reserved"], bool):
                    raise ValueError("unreserved attempt")
                if entry["outcome"] is not None and (
                        not isinstance(entry["outcome"], str)
                        or entry["outcome"] not in LOCKOUT.KNOWN_OUTCOMES):
                    raise ValueError("bad attempt outcome")
                if (not isinstance(entry["failure_count"], int)
                        or isinstance(entry["failure_count"], bool)
                        or entry["failure_count"] < 0):
                    raise ValueError("bad failure count")
                if entry["owned_wave"] is not None and (
                        not isinstance(entry["owned_wave"], int)
                        or isinstance(entry["owned_wave"], bool)
                        or entry["owned_wave"] < 1):
                    raise ValueError("bad owned wave")
                if (not isinstance(entry["wave"], int)
                        or isinstance(entry["wave"], bool)
                        or entry["wave"] < 1):
                    raise ValueError("bad attempt wave")
                identity = (
                    entry["cred_id"], entry["host"], entry["transport"],
                    entry["wave"],
                )
                if identity in attempt_identities:
                    raise ValueError("duplicate attempt identity")
                attempt_identities.add(identity)
                artifact = Path(entry["artifact_dir"])
                if (artifact.is_absolute() or ".." in artifact.parts
                        or artifact.as_posix() in {"", "."}):
                    raise ValueError("unsafe artifact path")
                digest = hashlib.sha256(json.dumps([
                    entry["cred_id"], entry["host"], entry["transport"],
                ], separators=(",", ":")).encode()).hexdigest()[:24]
                expected_artifact = (
                    Path("propagation") / value["run_id"]
                    / f"wave-{entry['wave']:02d}" / f"cell-{digest}"
                ).as_posix()
                if artifact.as_posix() != expected_artifact:
                    raise ValueError("inconsistent artifact identity")
                host = _normalize(entry["host"])
                if host != entry["host"]:
                    raise ValueError("bad attempt host")
                attempted_hosts.add(host)
                outcome = entry["outcome"]
                if outcome in OWNED_OUTCOMES:
                    if entry["owned_wave"] != entry["wave"]:
                        raise ValueError("owned outcome missing wave")
                    derived_owned.add(host)
                elif entry["owned_wave"] is not None:
                    raise ValueError("non-owned outcome has owned wave")
                if outcome == "AUTH_LOCKOUT":
                    derived_halted.add(account_key)
            if value["last_hash"] != previous_hash:
                raise ValueError("hash chain head mismatch")
            discovered = set(value["discovered"])
            if not attempted_hosts <= discovered:
                raise ValueError("attempt host absent from discovered set")
            if set(value["owned"]) != derived_owned or not derived_owned <= discovered:
                raise ValueError("inconsistent owned set")
            if halted != derived_halted:
                raise ValueError("inconsistent halted set")
        except (KeyError, TypeError, UnicodeError, ValueError) as exc:
            raise CorruptStateError(
                f"corrupt sweep journal {self.path}; pass --reset to start fresh"
            ) from exc
        return value

    def write(self) -> None:
        self._refresh_chain()
        _atomic_json(self.path, self.data)

    def reserve(self, cell: Cell, failure_count: int) -> int:
        try:
            artifact_dir = cell.artifact_dir.relative_to(self.path.parent).as_posix()
        except ValueError as exc:
            raise SweepError("cell artifact directory escapes the sweep output tree") from exc
        entry = {
            "cred_id": cell.credential.cred_id,
            "auth_scope": cell.credential.auth_scope,
            "account": cell.credential.account,
            "host": cell.host.name,
            "transport": cell.transport,
            "reserved": True,
            "outcome": None,
            "failure_count": failure_count,
            "owned_wave": None,
            "wave": cell.wave,
            "artifact_dir": artifact_dir,
            "prev": self.data["last_hash"],
            "self": "",
        }
        self.data["attempts"].append(entry)
        self.data["reservations_charged"] += 1
        self.write()
        return len(self.data["attempts"]) - 1

    def finalize(self, index: int, outcome: str, failure_count: int,
                 owned_wave: Optional[int]) -> None:
        entry = self.data["attempts"][index]
        entry["outcome"] = outcome
        entry["failure_count"] = failure_count
        entry["owned_wave"] = owned_wave
        if owned_wave is not None and entry["host"] not in self.data["owned"]:
            self.data["owned"].append(entry["host"])
            self.data["owned"].sort()
        self.write()

    @property
    def tried(self) -> set[tuple[str, str, str]]:
        return {(entry["cred_id"], entry["host"], entry["transport"])
                for entry in self.data["attempts"]}

    def artifact_path(self, entry: dict) -> Path:
        """Resolve a semantically validated relative cell artifact path."""
        return self.path.parent / entry["artifact_dir"]


class LocalEnumCellExecutor:
    """Dispatch one single-transport cell through the existing access layer."""

    def __init__(self, *, with_battery: bool = False, ad: bool = False,
                 winrm_stage: bool = False,
                 connect_timeout: Optional[int] = None,
                 host_timeout: Optional[int] = None) -> None:
        self.with_battery = with_battery
        self.ad = ad
        self.winrm_stage = winrm_stage
        self.connect_timeout = connect_timeout
        self.host_timeout = host_timeout

    @staticmethod
    def _target(cell: Cell) -> str:
        host = f"[{cell.host.name}]" if ":" in cell.host.name else cell.host.name
        port = _transport_port(cell.host, cell.transport)
        endpoint = f"{host}:{port}" if port else host
        os_name = (
            "windows" if cell.transport == "winrm" or cell.transport in EXEC_METHODS
            else cell.host.os_name
        )
        if os_name not in {"linux", "windows"}:
            os_name = "linux"
        pathway = "exec" if cell.transport in EXEC_METHODS else cell.transport
        return f"{endpoint} os={os_name} via={pathway}\n"

    def __call__(self, cell: Cell) -> None:
        cell.artifact_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        targets = cell.artifact_dir / "target.txt"
        targets.write_text(self._target(cell), encoding="utf-8")
        targets.chmod(0o600)
        output = cell.artifact_dir / "result"
        cred = cell.credential
        selected_transport = "exec" if cell.transport in EXEC_METHODS else cell.transport
        command = [
            sys.executable, str(LOCAL_ENUM), "--targets", str(targets),
            "--transport", selected_transport, "-u", cred.user,
            "--auth-scope", cred.auth_scope, "-P", "1", "-o", str(output),
            "--propagation-cell",
        ]
        if cell.transport in EXEC_METHODS:
            command += ["--win-exec", cell.transport, "--use-smb-admin"]
        if cred.domain:
            command += ["-d", cred.domain]
        if cred.auth_scope == "local":
            command.append("--local-auth")
        if cred.kind == "password":
            command += ["-p", cred.secret]
        elif cred.kind == "key":
            command += ["--key", cred.key_path]
        elif cred.kind == "nthash":
            command += ["-H", cred.secret]
        if self.with_battery:
            command.append("--with-battery")
        if self.ad:
            command.append("--ad")
        if self.winrm_stage and cell.transport == "winrm":
            command.append("--winrm-stage")
        if self.connect_timeout is not None:
            command += ["--connect-timeout", str(self.connect_timeout)]
        if self.host_timeout is not None:
            command += ["--host-timeout", str(self.host_timeout)]
        result = subprocess.run(command)
        if result.returncode != 0 and not any(cell.artifact_dir.rglob("_meta.json")):
            raise SweepError(
                f"cell executor exited {result.returncode} without metadata: "
                f"{cred.cred_id} {cell.host.name} {cell.transport}"
            )


def _ingest_artifact_meta(artifact_dir: Path, host: str) -> tuple[dict, Path]:
    candidates = sorted(artifact_dir.rglob("_meta.json"))
    matching: list[tuple[dict, Path]] = []
    for path in candidates:
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if isinstance(meta, dict) and meta.get("host") == host:
            matching.append((meta, path.parent))
    if len(matching) != 1:
        raise SweepError(
            f"cell produced {len(matching)} matching metadata artifacts for {host}"
        )
    return matching[0]


def _ingest_meta(cell: Cell) -> tuple[dict, Path]:
    return _ingest_artifact_meta(cell.artifact_dir, cell.host.name)


def _outcome(meta: dict, expected_transport: str) -> str:
    status = meta.get("status")
    transport = meta.get("transport")
    if (not isinstance(status, str) or status != status.strip().upper()
            or status not in LOCKOUT.KNOWN_OUTCOMES):
        raise SweepError("cell metadata has a missing or unknown status")
    if transport != expected_transport:
        raise SweepError(
            f"cell metadata transport {transport!r} does not match "
            f"{expected_transport!r}"
        )
    signal = status + "\n" + str(meta.get("fail_reason", ""))
    if LOCKOUT.AUTH_LOCKOUT_RE.search(signal):
        return "AUTH_LOCKOUT"
    return status


def _materialize_owned(out_dir: Path, host: Host, source: Path, meta: dict) -> None:
    """Atomically copy one owned cell into the top-level bulk report layout."""
    os_name = (
        "windows" if meta.get("transport") == "winrm"
        or meta.get("transport") in EXEC_METHODS else host.os_name
    )
    if os_name not in {"linux", "windows"}:
        os_name = "linux"
    root = out_dir / os_name
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    marker = root / "_aranum_bulk_root"
    if not marker.exists():
        marker.write_text(json.dumps({"writer": "sweep.py", "os": os_name}) + "\n")
    artifact_name = "owned-" + hashlib.sha256(host.name.encode("utf-8")).hexdigest()[:24]
    destination = root / artifact_name
    temporary = root / f".{artifact_name}.materializing"
    stale = root / f".{artifact_name}.stale"
    # Recover the narrow rename window from a prior process death, then remove
    # any abandoned copy.  The run lock guarantees one materializer per tree.
    if not destination.exists() and not destination.is_symlink() and stale.exists():
        os.replace(stale, destination)
    if temporary.exists() or temporary.is_symlink():
        if temporary.is_dir() and not temporary.is_symlink():
            shutil.rmtree(temporary)
        else:
            temporary.unlink(missing_ok=True)
    if destination.is_dir() and not destination.is_symlink():
        try:
            copied_meta = json.loads(
                (destination / "_meta.json").read_text(encoding="utf-8")
            )
        except (OSError, UnicodeError, json.JSONDecodeError):
            copied_meta = None
        if (isinstance(copied_meta, dict)
                and copied_meta.get("artifact_id") == artifact_name
                and copied_meta.get("host") == host.name
                and copied_meta.get("transport") == meta.get("transport")):
            if stale.exists() or stale.is_symlink():
                if stale.is_dir() and not stale.is_symlink():
                    shutil.rmtree(stale)
                else:
                    stale.unlink(missing_ok=True)
            return

    replaced = False
    try:
        shutil.copytree(source, temporary)
        copied_meta_path = temporary / "_meta.json"
        copied_meta = json.loads(copied_meta_path.read_text(encoding="utf-8"))
        copied_meta["artifact_id"] = artifact_name
        _atomic_json(copied_meta_path, copied_meta)
        if destination.exists() or destination.is_symlink():
            if stale.exists() or stale.is_symlink():
                if stale.is_dir() and not stale.is_symlink():
                    shutil.rmtree(stale)
                else:
                    stale.unlink(missing_ok=True)
            os.replace(destination, stale)
        os.replace(temporary, destination)
        replaced = True
        directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
        if stale.exists() or stale.is_symlink():
            if not replaced and not destination.exists():
                os.replace(stale, destination)
            elif stale.is_dir() and not stale.is_symlink():
                shutil.rmtree(stale)
            else:
                stale.unlink(missing_ok=True)


def _merge_inventory(base: dict, candidate: dict,
                     authorized: AuthorizedScope) -> tuple[dict, set[str], set[str]]:
    merged = json.loads(json.dumps(base))
    existing = {(str(entry.get("ip", "")), str(entry.get("proto", "tcp")),
                 str(entry.get("port", ""))) for entry in merged.get("entries", [])
                if isinstance(entry, dict)}
    accepted: set[str] = set()
    rejected: set[str] = set()
    for entry in candidate.get("entries", []) if isinstance(candidate, dict) else []:
        if not isinstance(entry, dict):
            continue
        host = _normalize(entry.get("ip"))
        if not host:
            continue
        if not authorized.contains(host):
            rejected.add(host)
            continue
        accepted.add(host)
        key = (host, str(entry.get("proto", "tcp")), str(entry.get("port", "")))
        if key not in existing:
            merged.setdefault("entries", []).append(entry)
            existing.add(key)
    known_hosts = {str(item.get("ip", "")): item for item in merged.get("hosts", [])
                   if isinstance(item, dict) and item.get("ip")}
    for item in candidate.get("hosts", []) if isinstance(candidate, dict) else []:
        if not isinstance(item, dict):
            continue
        host = _normalize(item.get("ip"))
        if host in accepted and host not in known_hosts:
            merged.setdefault("hosts", []).append(item)
            known_hosts[host] = item
    return merged, accepted, rejected


class SweepEngine:
    def __init__(self, *, out_dir: Path, inventory_path: Path,
                 credentials: Sequence[Credential], threshold: Optional[int],
                 max_waves: int = 4, propagate_harvested: bool = False,
                 reset: bool = False, transports: Sequence[str] = TRANSPORT_ORDER,
                 executor: Optional[Callable[[Cell], None]] = None,
                 harvester: Optional[Callable[[Path], list[dict]]] = None,
                 rediscoverer: Optional[Callable[[int], dict]] = None,
                 authorized_scope: Optional[AuthorizedScope] = None,
                 run_lock: Optional[SweepRunLock] = None) -> None:
        if max_waves < 1:
            raise SweepError("--max-waves must be at least 1")
        self.out_dir = out_dir
        self._owns_run_lock = run_lock is None
        self.run_lock = run_lock or SweepRunLock(out_dir / "sweep.lock")
        if self._owns_run_lock:
            self.run_lock.acquire()
        elif not self.run_lock.acquired:
            raise SweepError("the supplied sweep run lock is not acquired")
        try:
            self.inventory_path = inventory_path
            self.inventory = load_inventory(inventory_path)
            current_hosts = _host_records(self.inventory)
            self.credentials = {cred.cred_id: cred for cred in credentials}
            self.accountant = LOCKOUT.LockoutAccountant(threshold)
            self.max_waves = max_waves
            self.propagate_harvested = propagate_harvested
            self.transports = tuple(
                item for item in JOURNAL_TRANSPORTS if item in transports
            )
            self.executor = executor or LocalEnumCellExecutor()
            self.harvester = harvester or (lambda _out: [])
            self.rediscoverer = rediscoverer
            # A prior run may already have dispatched harvested credentials.
            # Rebuild those identities before loading the journal so every
            # reservation can be bound to its real account and credential.
            if self.propagate_harvested:
                for credential in harvested_credentials(
                        self.harvester(self.out_dir), self.out_dir):
                    self.credentials.setdefault(credential.cred_id, credential)
            self.journal = SweepJournal(
                out_dir / "sweep-state.json", current_hosts, self.credentials,
                reset=reset,
            )
            if self.journal.resumed:
                # The journal's inventory membership is authoritative on resume.
                # A caller may have refreshed inventory.json already; ignore its
                # newly appearing hosts until an explicit rediscovery merge.
                persisted = set(self.journal.data["discovered"])
                self.inventory = json.loads(json.dumps(self.inventory))
                self.inventory["entries"] = [
                    entry for entry in self.inventory.get("entries", [])
                    if isinstance(entry, dict) and entry.get("ip") in persisted
                ]
                self.inventory["hosts"] = [
                    host for host in self.inventory.get("hosts", [])
                    if isinstance(host, dict) and host.get("ip") in persisted
                ]
            self.hosts = _host_records(self.inventory)
            self.authorized_scope = (
                authorized_scope or AuthorizedScope(names=self.hosts)
            )
            self.accountant.restore(self.journal.data["attempts"])
            self._reconcile_unresolved()
            self._sync_halted()
            prior_credentials = set(self.journal.data["known_cred_ids"])
            if set(self.credentials) - prior_credentials:
                self.journal.data["fixed_point"] = False
            self.journal.data["known_cred_ids"] = sorted(
                prior_credentials | set(self.credentials)
            )
            self.journal.write()
        except BaseException:
            if self._owns_run_lock:
                self.run_lock.release()
            raise

    def _sync_halted(self) -> None:
        self.journal.data["lockout_halted"] = [
            {"auth_scope": scope, "account": account}
            for scope, account in self.accountant.halted_accounts
        ]

    def _reconcile_unresolved(self) -> None:
        """Resolve reservations exclusively from their real cell artifacts.

        Journal outcomes are retained for audit/compatibility, but are never
        completion evidence.  A known journal value that contradicts the
        artifact is corruption; a missing or ambiguous artifact remains
        pessimistically charged.
        """
        reconciled: list[tuple[int, dict, Path, str]] = []
        for index, entry in enumerate(self.journal.data["attempts"]):
            try:
                meta, artifact = _ingest_artifact_meta(
                    self.journal.artifact_path(entry), entry["host"]
                )
                outcome = _outcome(meta, entry["transport"])
            except SweepError:
                # Missing or malformed metadata is not completion evidence.  The
                # restored reservation deliberately remains charged.
                continue
            if entry["outcome"] is not None and entry["outcome"] != outcome:
                raise CorruptStateError(
                    f"corrupt sweep journal {self.journal.path}; pass --reset "
                    "to start fresh"
                )
            reconciled.append((index, meta, artifact, outcome))

        previous_owned = set(self.journal.data["owned"])
        for entry in self.journal.data["attempts"]:
            entry["outcome"] = None
            entry["owned_wave"] = None
        self.journal.data["owned"] = []
        self.journal.data["propagated_cred_ids"] = []

        for index, meta, artifact, outcome in reconciled:
            entry = self.journal.data["attempts"][index]
            account = (entry["auth_scope"], entry["account"])
            if not self.accountant.record(account, outcome):
                continue
            owned_wave = entry["wave"] if outcome in OWNED_OUTCOMES else None
            if owned_wave is not None:
                host = self.hosts.get(entry["host"])
                if host is not None:
                    # Evidence must exist before state can claim ownership.
                    _materialize_owned(self.out_dir, host, artifact, meta)
            if entry["cred_id"] not in self.journal.data["propagated_cred_ids"]:
                self.journal.data["propagated_cred_ids"].append(entry["cred_id"])
                self.journal.data["propagated_cred_ids"].sort()
            if owned_wave is not None:
                self.journal.data["owned"].append(entry["host"])
                self.journal.data["owned"].sort()
            entry["outcome"] = outcome
            entry["failure_count"] = self.accountant.failure_count(account)
            entry["owned_wave"] = owned_wave

        if previous_owned != set(self.journal.data["owned"]):
            self.journal.data["fixed_point"] = False
        self._sync_halted()
        self.journal.write()

    def _cell_path(self, wave: int, cred_id: str, host: str, transport: str) -> Path:
        digest = hashlib.sha256(
            json.dumps([cred_id, host, transport], separators=(",", ":")).encode()
        ).hexdigest()[:24]
        return (self.out_dir / "propagation" / self.journal.data["run_id"]
                / f"wave-{wave:02d}" / f"cell-{digest}")

    def _add_harvested(self, records: Iterable[dict]) -> set[str]:
        if not self.propagate_harvested:
            return set()
        new: set[str] = set()
        for cred in harvested_credentials(records, self.out_dir):
            if cred.cred_id not in self.credentials:
                self.credentials[cred.cred_id] = cred
                new.add(cred.cred_id)
        return new

    def _rediscover(self, wave: int) -> tuple[set[str], set[str]]:
        if self.rediscoverer is None:
            return set(), set()
        candidate = self.rediscoverer(wave)
        merged, accepted, rejected = _merge_inventory(
            self.inventory, candidate, self.authorized_scope
        )
        old_hosts = set(self.journal.data["discovered"])
        self.inventory = merged
        _atomic_json(self.inventory_path, merged)
        self.hosts = _host_records(merged)
        new_hosts = set(self.hosts) - old_hosts
        if new_hosts:
            self.journal.data["discovered"] = sorted(
                set(self.journal.data["discovered"]) | new_hosts
            )
            self.journal.data["fixed_point"] = False
            self.journal.write()
        return new_hosts, rejected

    @staticmethod
    def _fixed_point(new_owned: set[str], new_credentials: set[str],
                     new_hosts: set[str]) -> bool:
        return not new_owned and not new_credentials and not new_hosts

    def _run_locked(self) -> dict:
        known_before_resume = set(self.journal.data["known_cred_ids"])
        self._add_harvested(self.harvester(self.out_dir))
        resumed_credentials = set(self.credentials) - known_before_resume
        if resumed_credentials:
            self.journal.data["known_cred_ids"] = sorted(
                known_before_resume | set(self.credentials)
            )
            self.journal.data["fixed_point"] = False
            self.journal.write()
        rejected_total: set[str] = set()
        if self.journal.resumed and self.rediscoverer is not None:
            _new_hosts, rejected = self._rediscover(0)
            rejected_total.update(rejected)
        if self.journal.data["fixed_point"]:
            summary = self.summary(rejected_total)
            _atomic_json(self.out_dir / "sweep-summary.json", summary)
            return summary
        if not any(transport in EXEC_METHODS for transport in self.transports):
            for credential in self.credentials.values():
                if credential.kind == "nthash":
                    print(
                        f"[!] propagation credential {credential.cred_id} "
                        f"({credential.account}) is NT-hash-only; skipping because "
                        "the exec path requires both --win-exec and --use-smb-admin",
                        file=sys.stderr,
                    )
        # Rebuild harvested in-memory credentials on resume without ever writing
        # their secret material into sweep-state.json.
        start_wave = self.journal.data["active_wave"] or (
            self.journal.data["completed_waves"] + 1)
        for wave in range(start_wave, self.max_waves + 1):
            self.journal.data["active_wave"] = wave
            self.journal.write()
            owned_before = set(self.journal.data["owned"])
            wave_credentials = list(self.credentials.values())

            for credential in wave_credentials:
                if self.accountant.is_halted(credential.account_key):
                    continue
                for host_name in sorted(self.journal.data["discovered"]):
                    if host_name in self.journal.data["owned"]:
                        continue
                    if not self.authorized_scope.contains(host_name):
                        continue
                    host = self.hosts.get(host_name)
                    if host is None:
                        continue
                    for transport in self.transports:
                        if host_name in self.journal.data["owned"]:
                            break
                        if (_transport_port(host, transport) is None
                                or not credential.supports(transport)):
                            continue
                        key = (credential.cred_id, host_name, transport)
                        if key in self.journal.tried:
                            continue
                        if not self.accountant.reserve(credential.account_key):
                            break
                        cell = Cell(
                            wave=wave,
                            credential=credential,
                            host=host,
                            transport=transport,
                            artifact_dir=self._cell_path(
                                wave, credential.cred_id, host_name, transport
                            ),
                        )
                        index = self.journal.reserve(
                            cell, self.accountant.failure_count(credential.account_key)
                        )
                        # Deliberately do not catch executor/ingestion failures:
                        # the pre-dispatch reservation remains unresolved and is
                        # charged on resume, which is the fail-closed crash model.
                        self.executor(cell)
                        meta, artifact = _ingest_meta(cell)
                        outcome = _outcome(meta, cell.transport)
                        if not self.accountant.record(
                                credential.account_key, outcome):
                            raise SweepError(
                                f"cell metadata has unknown outcome {outcome!r}"
                            )
                        owned_wave = wave if outcome in OWNED_OUTCOMES else None
                        if owned_wave is not None:
                            # A crash during this copy leaves the journal entry
                            # unresolved; resume repeats the idempotent copy from
                            # the still-present cell artifact.
                            _materialize_owned(self.out_dir, host, artifact, meta)
                        if credential.cred_id not in self.journal.data[
                                "propagated_cred_ids"]:
                            self.journal.data["propagated_cred_ids"].append(
                                credential.cred_id
                            )
                            self.journal.data["propagated_cred_ids"].sort()
                        self._sync_halted()
                        self.journal.finalize(
                            index,
                            outcome,
                            self.accountant.failure_count(credential.account_key),
                            owned_wave,
                        )

            harvested = self.harvester(self.out_dir)
            new_credentials = self._add_harvested(harvested)
            known_before = set(self.journal.data["known_cred_ids"])
            new_credentials -= known_before
            self.journal.data["known_cred_ids"] = sorted(
                known_before | set(self.credentials)
            )
            # Rediscovery is between waves.  Do not perform a scan after the
            # hard cap because no subsequent wave could consume its result.
            if wave < self.max_waves:
                new_hosts, rejected = self._rediscover(wave)
            else:
                new_hosts, rejected = set(), set()
            rejected_total.update(rejected)
            new_owned = set(self.journal.data["owned"]) - owned_before
            self.journal.data["completed_waves"] = wave
            self.journal.data["active_wave"] = None
            self._sync_halted()
            reached_fixed_point = self._fixed_point(
                new_owned, new_credentials, new_hosts
            )
            if reached_fixed_point:
                self.journal.data["fixed_point"] = True
            self.journal.write()
            if reached_fixed_point:
                break

        summary = self.summary(rejected_total)
        _atomic_json(self.out_dir / "sweep-summary.json", summary)
        return summary

    def run(self) -> dict:
        """Run while retaining exclusive ownership of the output journal."""
        try:
            return self._run_locked()
        finally:
            if self._owns_run_lock:
                self.run_lock.release()

    def summary(self, rejected: Iterable[str] = ()) -> dict:
        completed = self.journal.data["completed_waves"]
        by_wave: dict[int, list[str]] = {wave: [] for wave in range(1, completed + 1)}
        for entry in self.journal.data["attempts"]:
            wave = entry.get("owned_wave")
            if isinstance(wave, int) and entry["host"] not in by_wave.setdefault(wave, []):
                by_wave[wave].append(entry["host"])
        return {
            "schema": SUMMARY_SCHEMA,
            "waves": completed,
            "owned_per_wave": [
                {"wave": wave, "hosts": sorted(hosts)}
                for wave, hosts in sorted(by_wave.items())
            ],
            "propagated_cred_count": len(self.journal.data["propagated_cred_ids"]),
            "lockout_halted_accounts": list(self.journal.data["lockout_halted"]),
            "owned": sorted(self.journal.data["owned"]),
            "discovered": sorted(self.journal.data["discovered"]),
            "rediscovery_rejected": sorted(set(rejected)),
        }


def parse_transports(value: Optional[str], *, win_exec: Optional[str] = None,
                     use_smb_admin: bool = False) -> tuple[str, ...]:
    """Resolve propagation transports, preserving the explicit exec gate."""
    auto = not value or value.casefold() == "auto"
    requested = (
        set(TRANSPORT_ORDER) if auto else
        {piece.strip().casefold() for piece in value.split(",") if piece.strip()}
    )
    unsupported = requested - set(TRANSPORT_ORDER) - {"exec"}
    if unsupported:
        raise SweepError(
            "propagation cells support only winrm, ssh, and gated exec transports; "
            "unsupported: "
            + ", ".join(sorted(unsupported))
        )
    if win_exec and not use_smb_admin:
        raise SweepError(
            "--win-exec requires --use-smb-admin for propagation exec cells"
        )
    exec_enabled = bool(win_exec and use_smb_admin)
    if "exec" in requested and not exec_enabled:
        raise SweepError(
            "propagation transport exec requires both --win-exec and --use-smb-admin"
        )
    resolved = [item for item in TRANSPORT_ORDER if item in requested]
    if exec_enabled and (auto or "exec" in requested):
        if win_exec not in EXEC_METHODS:
            raise SweepError("unknown propagation exec method")
        resolved.append(str(win_exec))
    return tuple(resolved)


__all__ = [
    "AuthorizedScope", "Cell", "CorruptStateError", "Credential", "Host",
    "LocalEnumCellExecutor", "SweepEngine", "SweepError", "SweepRunLock",
    "harvested_credentials", "load_inventory", "operator_credentials",
    "parse_transports",
]

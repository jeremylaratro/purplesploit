#!/usr/bin/env python3
"""Validate, contain, and classify untrusted ``harvest-1`` evidence.

Collectors only report credentials already present in readable artifacts. This
module performs no discovery and opens no network connection. A record emitted
by a potentially compromised host has unverifiable provenance, so producer
claims such as ``credential_type``, ``os_auth_proof``, and ``bound`` never make
it usable. :func:`harvest_tree` stores and returns harvested records as evidence
with ``usable=False``. It derives only a structural account/authority *shape*
from a key path or an explicitly qualified principal.

The separate sweep option ``--propagate-harvested`` means that the operator
accepts spraying host-sourced, provenance-unverified credentials. That opt-in is
bounded only by the lockout accountant and the operator's declared scope. The
ordinary ``--propagate`` gate for operator-supplied credentials is unchanged.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any, Optional, Union


SCHEMA = "harvest-1"
STORE_SCHEMA = "harvest-store-1"
EVIDENCE_SCHEMA = "harvest-evidence-1"
KINDS = {"key", "password", "nthash"}
AUTH_SCOPES = {"local", "domain", "machine", "unknown"}
CONFIDENCE = {"low", "medium", "high"}
REQUIRED_RECORD_FIELDS = {
    "schema", "kind", "user", "principal", "auth_scope", "domain",
    "authority", "secret_b64", "source_host", "source_path", "confidence",
}
UNTRUSTED_PRODUCER_FIELDS = {"credential_type", "os_auth_proof", "bound"}
RECORD_FIELDS = REQUIRED_RECORD_FIELDS | UNTRUSTED_PRODUCER_FIELDS
STORE_FIELDS = {
    "schema", "kind", "account", "user", "principal", "auth_scope",
    "secret_ref", "domain", "authority", "source_host", "source_path",
    "confidence", "bound", "evidence_only", "usable", "discovered_wave",
}
EVIDENCE_FIELDS = STORE_FIELDS
MAX_LINE_BYTES = 100_000
MAX_KEY_BYTES = 65_536
MAX_PASSWORD_BYTES = 4_096
MAX_FIELD_CHARS = 4_096
NTHASH_RE = re.compile(rb"[0-9A-Fa-f]{32}")
KEY_RE = re.compile(
    rb"\A-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----\r?\n"
    rb".+\r?\n-----END (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----\r?\n?\Z",
    re.DOTALL,
)
KEY_HOME_RE = re.compile(r"\A/home/([^/]+)/\.ssh/[^/]+\Z")
KEY_ROOT_RE = re.compile(r"\A/root/\.ssh/[^/]+\Z")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _contains_unicode_control(value: str) -> bool:
    """Reject Unicode controls/formatters/surrogates, not only ASCII C0."""
    return any(unicodedata.category(char).startswith("C") for char in value)


def _normalize_text(value: Any, *, allow_empty: bool = False,
                    max_chars: int = MAX_FIELD_CHARS) -> Optional[str]:
    if not isinstance(value, str) or len(value) > max_chars:
        return None
    try:
        value.encode("utf-8", "strict")
        normalized = unicodedata.normalize("NFKC", value).strip()
        normalized.encode("utf-8", "strict")
    except (UnicodeEncodeError, UnicodeError):
        return None
    if (not allow_empty and not normalized) or _contains_unicode_control(normalized):
        return None
    return normalized


def _principal_parts(principal: str) -> tuple[str, str]:
    """Return normalized (account, named authority) from a principal."""
    if "\\" in principal:
        authority, account = principal.split("\\", 1)
        return account, authority
    if "@" in principal:
        account, authority = principal.rsplit("@", 1)
        return account, authority
    return principal, ""


def _safe_json_bytes(record: Any) -> Optional[bytes]:
    """Serialize only UTF-8-safe content; never escape a bad surrogate onward."""
    try:
        return json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return None


def _validate_secret(kind: str, secret: bytes) -> Optional[str]:
    if not secret:
        return None
    if kind == "key":
        if len(secret) > MAX_KEY_BYTES or KEY_RE.fullmatch(secret) is None:
            return None
    elif kind == "password":
        if len(secret) > MAX_PASSWORD_BYTES or b"\x00" in secret:
            return None
    elif len(secret) != 32 or NTHASH_RE.fullmatch(secret) is None:
        return None
    try:
        return secret.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None


def _normalize_wire_record(record: Any) -> Optional[tuple[dict[str, Any], bytes]]:
    """Validate syntax while treating all producer trust claims as inert data."""
    if not isinstance(record, dict):
        return None
    fields = set(record)
    if not REQUIRED_RECORD_FIELDS.issubset(fields) or not fields.issubset(RECORD_FIELDS):
        return None
    # Validate that the complete inbound object is UTF-8 serializable before
    # stripping inert legacy trust fields. A surrogate anywhere discards the
    # record rather than being escaped or forwarded.
    if _safe_json_bytes(record) is None:
        return None
    if record.get("schema") != SCHEMA:
        return None

    for field, allowed in (
        ("kind", KINDS), ("auth_scope", AUTH_SCOPES),
        ("confidence", CONFIDENCE),
    ):
        value = record.get(field)
        if not isinstance(value, str) or value not in allowed:
            return None
    # Producer trust fields are accepted only for wire compatibility and are
    # removed here. Their values and types have no classification semantics.
    normalized = {field: record[field] for field in REQUIRED_RECORD_FIELDS}
    for field, allow_empty, limit in (
        ("user", True, 256), ("principal", True, 256),
        ("domain", True, 255), ("authority", True, 255),
        ("source_host", False, 255), ("source_path", False, MAX_FIELD_CHARS),
    ):
        value = _normalize_text(record.get(field), allow_empty=allow_empty,
                                max_chars=limit)
        if value is None:
            return None
        normalized[field] = value
    secret_b64 = record.get("secret_b64")
    if not isinstance(secret_b64, str) or not secret_b64 or len(secret_b64) > 90_000:
        return None
    try:
        secret_b64.encode("ascii", "strict")
        secret = base64.b64decode(secret_b64, validate=True)
    except (ValueError, UnicodeError, binascii.Error):
        return None
    if _validate_secret(normalized["kind"], secret) is None:
        return None
    normalized["secret_b64"] = secret_b64
    return normalized, secret


def _derive_shape(record: dict[str, Any]) -> dict[str, Any]:
    """Derive classification shape without consulting producer trust labels."""
    account = ""
    principal = record["principal"]
    authority = ""
    domain = ""
    auth_scope = "unknown"

    if record["kind"] == "key":
        match = KEY_HOME_RE.fullmatch(record["source_path"])
        candidate = match.group(1) if match else ("root" if KEY_ROOT_RE.fullmatch(
            record["source_path"]) else "")
        account = (_normalize_text(candidate, max_chars=256) or "") if candidate else ""
        if account:
            principal = account
            authority = record["source_host"]
            auth_scope = "local"
    else:
        claimed = principal or record["user"]
        if claimed:
            account, named_authority = _principal_parts(claimed)
            account = _normalize_text(account, max_chars=256) or ""
            named_authority = _normalize_text(
                named_authority, allow_empty=True, max_chars=255
            ) or ""
            if account and named_authority:
                authority = named_authority
                domain = named_authority
                auth_scope = "domain"
            principal = claimed

    return {
        "kind": record["kind"], "account": account, "user": account,
        "principal": principal, "auth_scope": auth_scope, "domain": domain,
        "authority": authority, "source_host": record["source_host"],
        "source_path": record["source_path"], "confidence": record["confidence"],
        # Harvested provenance is never bound/usable merely because the target
        # emitted a structurally complete shape.
        "bound": False, "evidence_only": True, "usable": False,
    }


def _decode_record(raw: bytes) -> Optional[tuple[dict[str, Any], bytes]]:
    """Strictly validate one record and return evidence shape + secret."""
    if not raw or len(raw) > MAX_LINE_BYTES:
        return None
    try:
        obj = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    parsed = _normalize_wire_record(obj)
    if parsed is None:
        return None
    record, secret = parsed
    return _derive_shape(record), secret


def _parent_fd(path: Path) -> int:
    return os.open(path.parent, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _validate_private_fd(fd: int) -> os.stat_result:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError("refusing non-regular or linked private file")
    return info


def _atomic_write(path: Path, data: bytes) -> None:
    """Atomically replace *path* from an exclusive, no-follow 0600 temp."""
    dirfd = _parent_fd(path)
    temp_name = ""
    try:
        for attempt in range(128):
            token = os.urandom(16).hex()
            temp_name = f".{path.name}.{os.getpid()}.{attempt}.{token}.tmp"
            try:
                fd = os.open(
                    temp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW,
                    0o600,
                    dir_fd=dirfd,
                )
            except FileExistsError:
                continue
            try:
                _validate_private_fd(fd)
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temp_name, path.name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
            temp_name = ""
            final = os.open(path.name, os.O_RDONLY | _NOFOLLOW, dir_fd=dirfd)
            try:
                _validate_private_fd(final)
                os.fchmod(final, 0o600)
            finally:
                os.close(final)
            return
        raise OSError("could not reserve private temporary file")
    finally:
        if temp_name:
            try:
                os.unlink(temp_name, dir_fd=dirfd)
            except FileNotFoundError:
                pass
        os.close(dirfd)


def _read_regular(path: Path) -> tuple[bytes, os.stat_result]:
    dirfd = _parent_fd(path)
    try:
        fd = os.open(path.name, os.O_RDONLY | _NOFOLLOW, dir_fd=dirfd)
    finally:
        os.close(dirfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), info
    finally:
        os.close(fd)


def _ensure_private_file(path: Path, data: bytes) -> None:
    try:
        current, info = _read_regular(path)
        if info.st_nlink == 1 and current == data:
            fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
            try:
                _validate_private_fd(fd)
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            return
    except OSError:
        pass

    # An absent key gets a direct exclusive create; a raced, linked, symlinked,
    # or mismatched target is privately replaced without following it.
    dirfd = _parent_fd(path)
    try:
        try:
            fd = os.open(
                path.name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW,
                0o600,
                dir_fd=dirfd,
            )
        except FileExistsError:
            fd = -1
        if fd >= 0:
            try:
                _validate_private_fd(fd)
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            return
    finally:
        os.close(dirfd)
    _atomic_write(path, data)


def _secret_ref(kind: str, secret: bytes, keys_dir: Path) -> str:
    if kind != "key":
        return "base64:" + base64.b64encode(secret).decode("ascii")
    digest = hashlib.sha256(secret).hexdigest()
    _ensure_private_file(keys_dir / digest, secret)
    return f"keys/{digest}"


def _store_record(record: dict[str, Any], secret_ref: str, *, shaped: bool) -> dict:
    """Build an evidence-only row, optionally in the structural-shape store."""
    return {
        "schema": STORE_SCHEMA if shaped else EVIDENCE_SCHEMA,
        "kind": record["kind"],
        "account": record["account"], "user": record["user"],
        "principal": record["principal"], "auth_scope": record["auth_scope"],
        "secret_ref": secret_ref, "domain": record["domain"],
        "authority": record["authority"], "source_host": record["source_host"],
        "source_path": record["source_path"], "confidence": record["confidence"],
        "bound": False, "evidence_only": True, "usable": False,
        "discovered_wave": 0,
    }


def _load_store(path: Path, keys_dir: Path, *, shaped: bool) -> list[tuple[dict, bytes]]:
    """Load one evidence-only store written by this structural trust model."""
    loaded: list[tuple[dict, bytes]] = []
    try:
        data, info = _read_regular(path)
        if info.st_nlink != 1:
            return loaded
        lines = data.decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return loaded
    for line in lines:
        try:
            stored = json.loads(line)
            if not isinstance(stored, dict) or set(stored) != EVIDENCE_FIELDS:
                continue
            expected_schema = STORE_SCHEMA if shaped else EVIDENCE_SCHEMA
            if stored.get("schema") != expected_schema:
                continue
            if (stored.get("bound") is not False
                    or stored.get("evidence_only") is not True
                    or stored.get("usable") is not False):
                continue
            if stored.get("discovered_wave") != 0:
                continue

            normalized: dict[str, Any] = {}
            for field, allow_empty, limit in (
                ("account", True, 256), ("user", True, 256),
                ("principal", True, 256), ("domain", True, 255),
                ("authority", True, 255), ("source_host", False, 255),
                ("source_path", False, MAX_FIELD_CHARS),
            ):
                value = _normalize_text(stored.get(field), allow_empty=allow_empty,
                                        max_chars=limit)
                if value is None:
                    break
                normalized[field] = value
            else:
                pass
            if len(normalized) != 7:
                continue
            kind = stored.get("kind")
            confidence = stored.get("confidence")
            scope = stored.get("auth_scope")
            if (not isinstance(kind, str) or kind not in KINDS
                    or not isinstance(confidence, str) or confidence not in CONFIDENCE
                    or not isinstance(scope, str) or scope not in AUTH_SCOPES):
                continue
            if normalized["user"] != normalized["account"]:
                continue

            ref = stored.get("secret_ref")
            if not isinstance(ref, str):
                continue
            if ref.startswith("base64:"):
                secret = base64.b64decode(ref[7:], validate=True)
            else:
                parts = ref.split("/")
                if (len(parts) != 2 or parts[0] != "keys"
                        or re.fullmatch(r"[0-9a-f]{64}", parts[1]) is None):
                    continue
                secret, key_info = _read_regular(keys_dir / parts[1])
                if key_info.st_nlink != 1 or hashlib.sha256(secret).hexdigest() != parts[1]:
                    continue
            if _validate_secret(kind, secret) is None:
                continue
            record = {
                "kind": kind, "account": normalized["account"],
                "user": normalized["user"], "principal": normalized["principal"],
                "auth_scope": scope, "domain": normalized["domain"],
                "authority": normalized["authority"],
                "source_host": normalized["source_host"],
                "source_path": normalized["source_path"],
                "confidence": confidence, "bound": False,
                "evidence_only": True, "usable": False,
            }
            loaded.append((record, secret))
        except (OSError, ValueError, TypeError, binascii.Error,
                json.JSONDecodeError, RecursionError):
            continue
    return loaded


def _write_jsonl(path: Path, records: list[dict]) -> None:
    serialized = (_safe_json_bytes(record) for record in records)
    data = b"".join(raw + b"\n" for raw in serialized if raw is not None)
    _atomic_write(path, data)


def _redacted_stream(data: bytes) -> bytes:
    redacted: list[bytes] = []
    for raw in data.splitlines():
        try:
            obj = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            redacted.append(b"[REDACTED malformed harvest record]")
            continue
        if not isinstance(obj, dict):
            redacted.append(b"[REDACTED malformed harvest record]")
            continue
        kind = obj.get("kind")
        if not isinstance(kind, str) or kind not in KINDS:
            kind = "unknown"
        marker = {
            "schema": "harvest-1-redacted", "kind": kind, "redacted": True,
        }
        redacted.append(_safe_json_bytes(marker) or b"[REDACTED harvest record]")
    return b"\n".join(redacted) + (b"\n" if redacted else b"")


def _redact_artifacts(out_dir: Path, secrets: list[bytes], encoded: list[bytes]) -> None:
    needles = sorted({item for item in secrets + encoded if item}, key=len, reverse=True)
    for path in sorted(out_dir.rglob("*")):
        try:
            if "harvested" in path.relative_to(out_dir).parts or path.is_symlink():
                continue
            data, info = _read_regular(path)
        except (OSError, ValueError):
            continue
        if path.name == "_harvest.jsonl":
            changed = _redacted_stream(data)
        else:
            changed = data
            for needle in needles:
                changed = changed.replace(needle, b"[REDACTED]")
        # Break every ordinary hardlink with a private copy even if no known
        # needle matched; linked artifacts must never preserve a secret alias.
        if changed != data or info.st_nlink > 1:
            try:
                _atomic_write(path, changed)
            except OSError:
                continue


def _secure_tree(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if out_dir.is_symlink():
        raise OSError("output root is a symlink")
    out_dir.chmod(0o700)
    for path in out_dir.rglob("*"):
        if not path.is_symlink() and path.is_dir():
            try:
                path.chmod(0o700)
            except OSError:
                pass


def split_harvest_stream(source: Union[os.PathLike, str],
                         destination: Union[os.PathLike, str], *,
                         tag: str, source_host: str) -> int:
    """Split valid tagged records and securely discard every invalid tagged line."""
    normalized_host = _normalize_text(source_host, max_chars=255)
    normalized_tag = _normalize_text(tag, max_chars=512)
    if (normalized_host is None or normalized_tag is None or normalized_tag != tag
            or "\n" in tag or "\r" in tag):
        raise ValueError("invalid harvest channel provenance")
    source_path = Path(source)
    destination_path = Path(destination)
    try:
        data, _ = _read_regular(source_path)
    except OSError:
        if source_path.exists() or source_path.is_symlink():
            raise
        return 0
    try:
        prefix = tag.encode("ascii", "strict")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid harvest channel tag") from exc
    kept: list[bytes] = []
    records: list[bytes] = []
    discarded = 0
    for line in data.splitlines(keepends=True):
        bare = line.rstrip(b"\r\n")
        if not bare.startswith(prefix):
            kept.append(line)
            continue
        # Once bytes claim the producer tag, they never return to the ordinary
        # stderr artifact. Invalid records are discarded, not preserved.
        if not bare[len(prefix):] or len(bare) - len(prefix) > MAX_LINE_BYTES:
            discarded += 1
            continue
        try:
            obj = json.loads(bare[len(prefix):])
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            discarded += 1
            continue
        if not isinstance(obj, dict):
            discarded += 1
            continue
        # The operator-side SSH endpoint owns source-host provenance. No field
        # supplied by the target grants trust or usability.
        obj["source_host"] = normalized_host
        parsed = _normalize_wire_record(obj)
        if parsed is None:
            discarded += 1
            continue
        normalized, _ = parsed
        serialized = _safe_json_bytes(normalized)
        if serialized is None:
            discarded += 1
            continue
        records.append(serialized)

    # Scrub the producer channel before attempting to persist accepted records.
    # If the second write fails, raw tagged bytes have still been contained.
    try:
        _atomic_write(source_path, b"".join(kept))
    except OSError:
        try:
            _atomic_write(source_path, b"")
        except OSError:
            pass
        raise
    try:
        _atomic_write(destination_path,
                      b"\n".join(records) + (b"\n" if records else b""))
    except OSError:
        try:
            _atomic_write(destination_path, b"")
        except OSError:
            pass
        raise
    if discarded:
        print(f"[?] discarded {discarded} invalid tagged harvest record(s)",
              file=sys.stderr)
    return len(records)


def harvest_tree(out_dir: Union[os.PathLike, str]) -> list[dict]:
    """Store untrusted evidence, redact artifacts, and return ``usable=False`` rows."""
    root = Path(out_dir)
    if root.is_symlink():
        return []
    try:
        _secure_tree(root)
        harvested = root / "harvested"
        keys_dir = harvested / "keys"
        if harvested.is_symlink() or keys_dir.is_symlink():
            return []
        harvested.mkdir(parents=True, exist_ok=True, mode=0o700)
        keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        harvested.chmod(0o700)
        keys_dir.chmod(0o700)
    except OSError:
        return []

    candidates: list[tuple[dict[str, Any], bytes]] = []
    encoded_secrets: list[bytes] = []
    # Consolidate prior direct-engine stores as well as this root's. Both store
    # types remain evidence-only; creds.jsonl merely has a complete structural
    # account+authority shape for the separate operator-gated S3 adapter.
    shaped_stores = sorted(root.rglob("harvested/creds.jsonl"))
    evidence_stores = sorted(root.rglob("harvested/evidence.jsonl"))
    for store in shaped_stores:
        candidates.extend(_load_store(store, store.parent / "keys", shaped=True))
    for store in evidence_stores:
        candidates.extend(_load_store(store, store.parent / "keys", shaped=False))

    streams = sorted(
        path for path in root.rglob("_harvest.jsonl")
        if not path.is_symlink() and "harvested" not in path.relative_to(root).parts
    )
    for stream in streams:
        try:
            data, _ = _read_regular(stream)
        except OSError:
            continue
        for raw in data.splitlines():
            try:
                parsed = _decode_record(raw)
            except (TypeError, ValueError, UnicodeError, binascii.Error):
                parsed = None
            if parsed is None:
                continue
            record, secret = parsed
            candidates.append((record, secret))
            encoded_secrets.append(base64.b64encode(secret))

    rank = {"low": 0, "medium": 1, "high": 2}
    dedup: dict[tuple[str, str, str, str, bytes], tuple[dict[str, Any], bytes]] = {}
    for record, secret in candidates:
        key = (
            record["kind"], record["account"], record["principal"],
            record["authority"], secret,
        )
        previous = dedup.get(key)
        if previous is None or (
            rank[record["confidence"]], record["source_path"]
        ) > (rank[previous[0]["confidence"]], previous[0]["source_path"]):
            dedup[key] = (record, secret)

    ordered = sorted(
        dedup.values(),
        key=lambda item: (
            item[0]["kind"], item[0]["account"], item[0]["principal"],
            item[0]["authority"], hashlib.sha256(item[1]).hexdigest(),
            item[0]["source_host"], item[0]["source_path"],
        ),
    )
    results: list[dict] = []
    stored: list[dict] = []
    evidence: list[dict] = []
    decoded_secrets: list[bytes] = []
    for record, secret in ordered:
        decoded_secrets.append(secret)
        try:
            ref = _secret_ref(record["kind"], secret, keys_dir)
            shaped = bool(record["account"] and record["authority"])
            destination = stored if shaped else evidence
            destination.append(_store_record(record, ref, shaped=shaped))
            results.append({
                "kind": record["kind"], "account": record["account"],
                "user": record["user"], "principal": record["principal"],
                "auth_scope": record["auth_scope"],
                "secret": secret.decode("utf-8", "strict"), "secret_ref": ref,
                "domain": record["domain"], "authority": record["authority"],
                "source_host": record["source_host"],
                "source_path": record["source_path"],
                "confidence": record["confidence"], "bound": False,
                "evidence_only": True, "usable": False, "discovered_wave": 0,
            })
        except (OSError, TypeError, ValueError, UnicodeError):
            continue

    try:
        # Even structurally shaped rows stay bound=False/usable=False. S3 may
        # consume them only through the separate --propagate-harvested gate.
        _write_jsonl(harvested / "creds.jsonl", stored)
        _write_jsonl(harvested / "evidence.jsonl", evidence)
    except OSError:
        # Containment still runs even if a hostile store path prevents storage.
        pass
    _redact_artifacts(root, decoded_secrets, encoded_secrets)
    return results


def _main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    promote = sub.add_parser("promote")
    promote.add_argument("out_dir")
    split = sub.add_parser("split")
    split.add_argument("source")
    split.add_argument("destination")
    split.add_argument("tag")
    split.add_argument("source_host")
    args = parser.parse_args(argv)
    if args.command == "promote":
        harvest_tree(args.out_dir)
    else:
        split_harvest_stream(args.source, args.destination,
                             tag=args.tag, source_host=args.source_host)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = ["harvest_tree", "split_harvest_stream"]

"""Runtime-only reveal parsing; no receipt, producer, or display behavior."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from .base import SecretReveal
from .dcsync import _RE_DUMP_NT, _RE_DUMP_AES


def key_material(technique: str, kind: str, principal: str, path, *,
                 auth_scope: str = "domain", auth_host: str = "",
                 auth_service: str = "") -> list[SecretReveal]:
    """Snapshot actual bearer bytes before destruction, as recoverable base64.

    A missing/unreadable file is no recovered material; never reveal a guessed
    path or let a display-only read interrupt proof/rollback.
    """
    if not path:
        return []
    try:
        data = Path(path).read_bytes()
    except OSError:
        return []
    return ([SecretReveal(technique, kind + "_base64", principal,
                          base64.b64encode(data).decode("ascii"),
                          auth_scope=auth_scope, auth_host=auth_host,
                          auth_service=auth_service)] if data else [])


def service_ticket_material(technique: str, principal: str, path,
                            spn: str) -> list[SecretReveal]:
    """Capture a TGS with its actual service and host, never as a domain TGT."""
    service, sep, host = spn.partition("/")
    if not sep or not service or not host or "/" in host:
        return []
    return key_material(technique, "ccache", principal, path,
                        auth_scope="service", auth_host=host,
                        auth_service=service.casefold())


def pkinit_hashes(technique: str, principal: str, output: str) -> list[SecretReveal]:
    """Certipy shadow/auth: Got hash for / NT hash for <account>: [LM:]NT.

    Some versions print just the LM:NT pair. Capture complete values only, never
    the presence-only success banner. Principal falls back to the requested one.
    """
    named = re.compile(
        r"(?:Got hash for|NT hash for)\s+['\"]?([^'\"\s:]+)['\"]?:\s*"
        r"(?:[0-9a-f]{32}:)?([0-9a-f]{32})(?![0-9a-f])", re.I)
    reveals = [SecretReveal(technique, "nt_hash", m.group(1), m.group(2))
               for m in named.finditer(output)]
    seen = {r.value for r in reveals}
    for m in re.finditer(r"(?<![0-9a-f])[0-9a-f]{32}:([0-9a-f]{32})(?![0-9a-f])",
                         output, re.I):
        if m.group(1) not in seen:
            reveals.append(SecretReveal(technique, "nt_hash", principal, m.group(1)))
            seen.add(m.group(1))
    return reveals


def dump_hashes(technique: str, output: str) -> list[SecretReveal]:
    """Every complete SAM/replication NT and AES record (not only krbtgt)."""
    return ([SecretReveal(technique, "nt_hash", principal, key)
             for principal, key in _RE_DUMP_NT.findall(output)]
            + [SecretReveal(technique, "aes_key", principal, key)
               for principal, algorithm, key in _RE_DUMP_AES.findall(output)
               if len(key) == (64 if "256" in algorithm else 32)])


_PK_BEGIN = re.compile(
    r"-----BEGIN (?P<label>(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY)-----")


def _private_key_blocks(view: str) -> list[str]:
    """Every ``BEGIN <label> ... END <label>`` PEM block, in order, in LINEAR time.

    Same matches as the lazy ``BEGIN .*? END (same label)`` regex it replaces
    (nearest END with the same label; scanning resumes after a matched block, or
    one char past a BEGIN that has no END), without its quadratic worst case: a
    label whose END was not found once cannot have one later, so it is skipped.
    """
    out: list[str] = []
    no_end: set[str] = set()
    pos = 0
    while True:
        m = _PK_BEGIN.search(view, pos)
        if m is None:
            return out
        label = m.group("label")
        end_tok = f"-----END {label}-----"
        j = -1 if label in no_end else view.find(end_tok, m.end())
        if j < 0:
            no_end.add(label)
            pos = m.start() + 1
            continue
        pos = j + len(end_tok)
        out.append(view[m.start():pos])


def loot_secrets(technique: str, location: str, data: bytes) -> list[SecretReveal]:
    """All values found in inspected content, independent of usable GPP creds.

    File-name hits alone recover no secret. Scan full decoded content rather
    than the intentionally truncated, one-hit-per-category store summaries.
    """
    from . import loot_rules

    patterns = [
        # (private_key is handled by _private_key_blocks below -- the lazy
        # ``BEGIN .*? END`` regex it replaces was quadratic on a file full of
        # BEGIN lines with no END.)
        ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
        ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), 0),
        ("gpp_cpassword", re.compile(r'cpassword\s*=\s*"([^"]+)"', re.I), 1),
        ("aws_secret_access_key", re.compile(
            r"aws_secret_access_key\s*[=:]\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s;<>]+))", re.I), None),
        ("api_token", re.compile(
            r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[=:]\s*"
            r"(?:\"([^\"]+)\"|'([^']+)'|([^\s;<>]+))", re.I), None),
        # ``(?<![\w-])`` on the prefixed alternative makes this LINEAR: "a-a-a-..."
        # (or "glpat-glpat-...") used to restart ``[\w-]*`` -- which swallows the
        # whole remaining run -- from every hyphen (quadratic, uninterruptible).
        # The match set is unchanged: any later start's ``[\w-]*`` prefix is
        # already absorbed by the earlier start of the same hyphenated run.
        ("password", re.compile(
            r"(?<![\w])(?:(?<![\w-])[\w-]*(?:password|passwd)|pwd|pass)\s*[=:]\s*"
            r"(?:\"([^\"]+)\"|'([^']+)'|([^\s;<>]+))", re.I), None),
    ]
    reveals = []
    for view in loot_rules._decoded_text_views(data):
        for block in _private_key_blocks(view):
            reveal = SecretReveal(technique, "private_key", location, block)
            if block and reveal not in reveals:
                reveals.append(reveal)
        for kind, pattern, group in patterns:
            for match in pattern.finditer(view):
                value = (match.group(group) if group is not None
                         else next((v for v in match.groups() if v is not None), ""))
                # cpassword is encrypted material, not a plaintext password.
                if kind == "password" and match.group(0).lower().startswith("cpassword"):
                    continue
                reveal = SecretReveal(technique, kind, location, value)
                if value and reveal not in reveals:
                    reveals.append(reveal)
    # A PuTTY key is a whole inspected file, not a PEM block.
    if data.startswith((b"PuTTY-User-Key-File-2:", b"PuTTY-User-Key-File-3:")):
        reveals.append(SecretReveal(technique, "private_key", location, data.decode("utf-8")))
    return reveals

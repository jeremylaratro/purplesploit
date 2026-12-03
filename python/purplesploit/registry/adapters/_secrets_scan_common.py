"""SECRETS-SCAN common layer -- ONE redaction/detection pass shared by every
transport (mounted/local path, winrm, ssh). Every transport feeds fetched
``(path, data)`` pairs (plus filename-only entries with no bytes) through the
SAME :mod:`purplesploit.validation.executors.loot_rules` pack, so a match
always becomes the SAME shape: a PRIVATE reveal (the location + context that
may carry the secret) and a CODED public finding -- rule-class (``category``)
+ an OPAQUE location id + an aggregate count. The matched VALUE is NEVER part
of the public summary; it is reachable only through
:meth:`ScanSession.private_detail`.
"""
from __future__ import annotations

import secrets as _secrets
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from ...validation.executors import loot_rules
from ...validation.executors._reveal_common import loot_secrets
from ...validation.executors.base import SecretReveal

TECHNIQUE = "SECRETS-SCAN"

# Fixed (default, ceiling) per bound -- an operator/persisted input can tighten
# a bound, never loosen it past the ceiling; a bad/missing value falls back to
# the default. Applied IDENTICALLY by every transport (ScanBounds.clamp).
_CEILINGS: dict[str, tuple[int, int]] = {
    "max_depth": (8, 64),
    "max_entries": (20000, 200000),
    "max_files": (500, 5000),
    "max_file_bytes": (1_000_000, 10_000_000),
    "max_total_bytes": (20_000_000, 200_000_000),
    "deadline_s": (60, 1800),
}


@dataclass(frozen=True)
class ScanBounds:
    max_depth: int = 8
    max_entries: int = 20000
    max_files: int = 500
    max_file_bytes: int = 1_000_000
    max_total_bytes: int = 20_000_000
    deadline_s: int = 60

    @classmethod
    def clamp(cls, values: dict) -> "ScanBounds":
        """Build bounds from submitted/defaulted values, clamped to the FIXED
        ceilings above -- never from raw, unbounded operator input."""
        out: dict[str, int] = {}
        for name, (default, ceiling) in _CEILINGS.items():
            try:
                raw = values.get(name)
                n = int(raw) if raw is not None else default
            except (TypeError, ValueError):
                n = default
            out[name] = max(1, min(n, ceiling))
        return cls(**out)


@contextmanager
def isolated_nxc_env(output_dir=None) -> Iterator[dict]:
    """Yield an ``env`` for ONE nxc invocation whose ``NXC_PATH`` is a fresh,
    private (``0700``), per-run temp directory that is removed afterwards.

    nxc writes its persistent log/db under ``NXC_PATH`` (default ``~/.nxc``).
    The remote transports run ONE nxc command whose stdout is the nonce-framed
    record stream -- REVERSIBLE base64 of file contents -- so with the
    operator's normal nxc profile that content would land in a persistent log
    BEFORE any redaction. Isolating ``NXC_PATH`` (mirrors
    ``onhost_search``'s ``.nxc-host-search-`` tempdir) keeps it out of the
    operator's nxc home and deletes it with the run. Fail-closed: if the
    directory cannot be created this raises, and the caller must NOT run nxc.
    """
    base: Optional[str] = None
    if output_dir:
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            base = str(output_dir)
        except OSError:
            base = None                      # system temp is still private (0700)
    path = tempfile.mkdtemp(prefix=".nxc-secrets-scan-", dir=base)
    try:
        yield {"NXC_PATH": path}
    finally:
        shutil.rmtree(path, ignore_errors=True)


def relative_path(path: str, root: str) -> str:
    """``path`` relative to ``root`` (the basis the LOCAL transport scores on),
    so a root that itself contains e.g. ``secrets`` does not make every file
    under it a filename hit on the remote transports only. A path that is not
    under ``root`` is returned unchanged. Comparison is case-insensitive for
    Windows drive paths."""
    p, r = str(path), str(root)
    if r and p.lower().startswith(r.lower()) and (
            len(p) == len(r) or r[-1] in "/\\" or p[len(r)] in "/\\"):
        return p[len(r):].lstrip("/\\")
    return p


@dataclass
class ScanSession:
    """Accumulates CODED public results + PRIVATE detail across one scan.

    ``locations`` is the PRIVATE loc_id -> {transport, host, path, findings}
    map -- raw paths and any matched context never leave this object.
    ``by_category`` / ``hits`` / ``findings_count`` (via :meth:`public_summary`)
    are the ONLY things a surface may serialize: a rule-class label, an opaque
    location id, and a count -- never the matched value.
    """
    bounds: ScanBounds
    locations: dict = field(default_factory=dict)
    by_category: dict = field(default_factory=dict)
    hits: list = field(default_factory=list)
    reveals: list = field(default_factory=list)
    findings_count: int = 0
    files_scanned: int = 0
    files_fetched: int = 0
    bytes_fetched: int = 0

    def _loc(self, transport: str, host: str, path: str) -> str:
        lid = "loc:" + _secrets.token_hex(8)
        self.locations[lid] = {"transport": transport, "host": host, "path": path}
        return lid

    def over_fetch_budget(self) -> bool:
        return (self.files_fetched >= self.bounds.max_files
                or self.bytes_fetched >= self.bounds.max_total_bytes)

    def remaining_bytes(self) -> int:
        """What is left of the TOTAL byte allowance (never negative)."""
        return max(0, self.bounds.max_total_bytes - self.bytes_fetched)

    def record(self, transport: str, host: str, path: str,
               data: Optional[bytes], *, rel_path: Optional[str] = None) -> None:
        """Score ONE candidate file against the shared loot_rules pack.

        ``data`` is the fetched content (``b""``/``None`` if not fetched --
        filename rules alone still apply, matching SHARE-LOOT's own
        presence-without-fetch behavior). ``rel_path`` is the root-relative
        path the filename rules are scored on (defaults to ``path``). A matched
        ``Finding.detail`` (which MAY carry the secret value/context --
        loot_rules' own contract) is captured ONLY in ``self.reveals``, a
        PRIVATE, out-of-band list; it is never written into ``self.locations``
        or any public field.
        """
        self.files_scanned += 1
        lid = self._loc(transport, host, path)
        findings = list(loot_rules.filename_findings(rel_path if rel_path is not None else path))
        if data:
            self.files_fetched += 1
            self.bytes_fetched += len(data)
            findings += loot_rules.content_findings(data)
            location_tag = f"{transport}:{host}:{path}"
            self.reveals.extend(loot_secrets(TECHNIQUE, location_tag, data))
        if not findings:
            return
        # PUBLIC-safe per-location record: category + match_type (both fixed
        # code constants) ONLY -- never Finding.detail.
        self.locations[lid]["findings"] = [
            {"category": f.category, "match_type": f.match_type} for f in findings
        ]
        self.hits.append(lid)
        self.findings_count += len(findings)
        for f in findings:
            self.by_category[f.category] = self.by_category.get(f.category, 0) + 1
            # PRIVATE reveal only -- f.detail may itself carry the secret
            # value/context.
            self.reveals.append(SecretReveal(TECHNIQUE, f"loot_{f.category}", path, f.detail))

    def public_summary(self) -> dict:
        """PUBLIC-safe projection: counts + opaque ids + rule-class labels only."""
        return {
            "findings": self.findings_count,
            "by_category": dict(self.by_category),
            "hits": list(self.hits)[:200],
            "files_scanned": self.files_scanned,
            "files_fetched": self.files_fetched,
            "bytes_fetched": self.bytes_fetched,
        }

    def private_detail(self) -> dict:
        """PRIVATE-only: the raw loc_id -> path map + every captured reveal."""
        return {"locations": dict(self.locations), "reveals": list(self.reveals)}

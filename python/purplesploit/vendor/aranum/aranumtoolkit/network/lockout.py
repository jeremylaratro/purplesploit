#!/usr/bin/env python3
"""Count-based, fail-closed authentication lockout accounting.

The accountant knows no policy unless the operator supplies one.  A reservation
is taken before a wire attempt and remains charged until an outcome is recorded;
therefore a process crash can be reconstructed pessimistically without granting
the account fresh budget.
"""

from __future__ import annotations

import re
import threading
import unicodedata
from collections import defaultdict
from typing import Iterable, Optional, Tuple, Union


AUTH_LOCKOUT_RE = re.compile(
    r"status_account_locked_out|account (?:is )?locked(?:.?out)?|0xc0000234|"
    r"data 775|the referenced account is currently locked out",
    re.I,
)

# Every persisted outcome must belong to the status vocabulary emitted by the
# remote access layer.  An unrecognized value is not evidence that an attempt
# completed and therefore must never release its pessimistic reservation.
KNOWN_OUTCOMES = frozenset({
    "OK", "REMOTE_ERR", "AUTH_FAIL", "AUTH_LOCKOUT", "UNREACHABLE",
    "TIMEOUT", "HOST_TIMEOUT",
})

Account = Union[str, Tuple[str, str]]
AccountKey = Tuple[str, str]


def normalize_account(account: Account) -> AccountKey:
    """Return the normalized ``(auth_scope, account)`` accounting key.

    A bare account has no declared scope and is consequently unknown/fail-closed.
    Unicode NFKC plus case-folding makes journal reconstruction deterministic
    without guessing a domain, host authority, or account type.
    """
    if isinstance(account, tuple) and len(account) == 2:
        scope, name = account
    else:
        scope, name = "", account
    if not isinstance(scope, str) or not isinstance(name, str):
        return "", ""
    try:
        scope = unicodedata.normalize("NFKC", scope).strip().casefold()
        name = unicodedata.normalize("NFKC", name).strip().casefold()
    except (TypeError, UnicodeError):
        return "", ""
    if scope not in {"local", "domain", "machine"} or not name:
        return "", ""
    if any(unicodedata.category(char).startswith("C") for char in scope + name):
        return "", ""
    return scope, name


class LockoutAccountant:
    """Thread-safe K-1 failure-budget accountant.

    ``threshold=None`` represents an unknown policy and permits no reservation.
    ``failure_count`` includes unresolved reservations because they are charged
    pessimistically until :meth:`record` resolves them.
    """

    def __init__(self, threshold: Optional[int]) -> None:
        if threshold is not None and (isinstance(threshold, bool) or threshold < 1):
            raise ValueError("lockout threshold must be at least 1 or None")
        self.threshold = threshold
        self._failures: dict[AccountKey, int] = defaultdict(int)
        self._reserved: dict[AccountKey, int] = defaultdict(int)
        self._halted: set[AccountKey] = set()
        self._lock = threading.Lock()

    def reserve(self, account: Account) -> bool:
        """Atomically charge one attempt if its known K-1 budget permits it."""
        key = normalize_account(account)
        with self._lock:
            if not all(key) or self.threshold is None or key in self._halted:
                return False
            used = self._failures[key] + self._reserved[key]
            if used >= self.threshold - 1:
                return False
            self._reserved[key] += 1
            return True

    def record(self, account: Account, outcome: object) -> bool:
        """Resolve one reservation only for a recognized outcome.

        Free-form lockout diagnostics are accepted because transports may pass
        the server's literal lockout message.  Every other unknown value stays
        unresolved and charged.
        """
        key = normalize_account(account)
        text = outcome.strip() if isinstance(outcome, str) else ""
        normalized = text.upper()
        if normalized not in KNOWN_OUTCOMES:
            if AUTH_LOCKOUT_RE.search(text):
                normalized = "AUTH_LOCKOUT"
            else:
                return False
        with self._lock:
            if not all(key):
                return False
            if self._reserved[key] > 0:
                self._reserved[key] -= 1
            if normalized == "AUTH_LOCKOUT":
                self._halted.add(key)
            elif normalized == "AUTH_FAIL":
                self._failures[key] += 1
        return True

    def restore(self, attempts: Iterable[dict]) -> None:
        """Restore every persisted reservation as charged.

        The journal is a reservation ledger, not completion evidence.  In
        particular, its mutable ``outcome`` field must never release budget.
        The sweep engine resolves restored reservations separately, and only
        after reconciling the cell's real on-disk ``_meta.json``.
        """
        for entry in attempts:
            if not isinstance(entry, dict) or entry.get("reserved") is not True:
                continue
            account = (str(entry.get("auth_scope", "")), str(entry.get("account", "")))
            key = normalize_account(account)
            if all(key) and self.threshold is not None:
                # Reconstruction is not a new attempt and therefore must not be
                # rejected merely because this very reservation filled K-1.
                with self._lock:
                    self._reserved[key] += 1

    def failure_count(self, account: Account) -> int:
        """Return failures plus unresolved reservations for *account*."""
        key = normalize_account(account)
        with self._lock:
            return self._failures[key] + self._reserved[key] if all(key) else 0

    def is_halted(self, account: Account) -> bool:
        key = normalize_account(account)
        with self._lock:
            return key in self._halted if all(key) else True

    @property
    def halted_accounts(self) -> list[AccountKey]:
        with self._lock:
            return sorted(self._halted)


__all__ = [
    "AUTH_LOCKOUT_RE", "KNOWN_OUTCOMES", "LockoutAccountant",
    "normalize_account",
]

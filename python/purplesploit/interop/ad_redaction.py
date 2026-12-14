"""Secret redaction + the single ingestion/serialization safety boundary (design F9;
diff review BLOCKER 1 & 2).

Ingested AD data (BloodHound ``Properties`` and retained raw records, ldapdomaindump
attributes, bloodyAD ``get object`` output) can carry live secret material -- LAPS/gMSA
passwords, NT/LM hashes, Kerberos keys (``aes256-cts-*``/``rc4_hmac``/``des-*``),
``unicodePwd``, certificate private keys, DPAPI blobs. None may reach the attack graph,
``to_dict``, the ``ad-ingest`` output, playbooks, diagnostics, or logs.

The guarantee is enforced in two complementary ways:
  * ``redact`` -- key-based recursive scrub: the value of any secret-named key (at any
    depth, in dicts/lists) becomes ``REDACTED``; the key survives so the *fact* that the
    attribute exists is kept.
  * ``sanitize_graph`` -- the deny-by-default boundary applied to the whole graph after
    ingestion: it drops the unbounded raw-record metadata blobs that collectors (notably
    the BloodHound importer) retain, then redacts every remaining node/edge property and
    metadata value. Call it before any graph leaves ingestion.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED:secret]"

# Secret-bearing attribute names across AD collectors (lowercased, substring match).
# Broad on purpose: a false redaction loses a value we never wanted; a miss leaks a
# credential. Keep in sync with the ingestion sentinel-secret tests.
_SECRET_SUBSTRINGS: tuple[str, ...] = (
    "password", "pwd", "passwd", "secret", "credential",
    "nthash", "lmhash", "nt_hash", "lm_hash", "ntlm", "lanman",
    "aes", "aeskey", "aes_key", "aes128", "aes256", "aes-128", "aes-256",
    "cts-hmac", "rc4", "arcfour", "des_cbc", "des-cbc", "des-ede", "des3",
    "kerberoskey", "kerberoskeys", "krb5key", "krbkey", "krbtgt",
    "sessionkey", "session_key",
    "unicodepwd", "dbcspwd", "supplementalcredentials", "cleartext",
    "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "laps",
    "msds-managedpassword", "managedpassword", "gmsa",
    "privatekey", "private_key", "pkcs12", "pfx", ".p12", ".pvk", "keymaterial",
    "dpapi", "masterkey", "master_key",
    "cpassword", "ccache", "passphrase", "keypackage", "msfve", "mstpm",
    "trustauthincoming", "trustauthoutgoing",
    "hash",   # bare: catches "hash", "nt", generic hash fields
)

# Value-content scrubbing: key-name redaction cannot catch a credential embedded in the
# VALUE of a non-secret-named key (e.g. a URL's userinfo, a GPP cpassword, a banner line).
# These patterns scrub the secret out of any string value (Claude audit A/14).
_VALUE_SCRUBBERS: tuple[tuple[re.Pattern, str], ...] = (
    # scheme length bounded to 15 so the prefix cannot backtrack quadratically on a long
    # [a-z0-9+.-] run with no "://" (Claude fix-review NEW-1, a quadratic ReDoS).
    (re.compile(r"([a-z][a-z0-9+.\-]{0,15}://)[^/\s:@]+:[^/\s@]+@"), r"\1" + REDACTED + "@"),  # URL userinfo
    (re.compile(r"(?i)\bcpassword\b\s*[=:]\s*\"?[^\"\s]+"), "cpassword=" + REDACTED),       # GPP
    (re.compile(r"(?i)\b(pass(?:word|phrase)?|pwd|secret|nthash|aes\d*key)\b\s*[=:]\s*\"?\S+"),
     r"\1=" + REDACTED),
)
# A value under an _ALLOW_EXACT key is kept only if it is NOT credential-shaped.
_HEXISH = re.compile(r"^[0-9a-fA-F]{16,}$")
_B64ISH = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
# Free-text annotation keys that routinely carry stray credentials (GPP, pasted notes).
# These get a stronger token scrub; it is scoped to these keys so legitimate hex-ish
# values elsewhere (objectGUID, SIDs) are never touched (Claude fix-review residual #1).
_FREETEXT_KEYS: frozenset[str] = frozenset({
    "description", "info", "notes", "comment", "admindescription", "title", "memo",
})
_CRED_TOKEN = re.compile(r"\b([0-9a-fA-F]{32,}(?::[0-9a-fA-F]{32})?|[A-Za-z0-9+/]{24,}={0,2})\b")
_PW_PHRASE = re.compile(r"(?i)\b(pass(?:word|phrase)?|pwd)\b[\s:=]+\S+")
# Keys that *contain* a secret substring but are safe FACTS -- allowed only when the
# value is simple (bool/int/None or a short opaque reference), else still redacted.
_ALLOW_EXACT: frozenset[str] = frozenset({
    "passwordlastset", "pwdlastset", "passwordneverexpires", "passwordnotrequired",
    "dontreqpreauth", "badpwdcount", "pwdexpires", "passwordexpires",
    "haslapspassword", "hasspn", "credential_ref", "credential_store_ref", "has_secret",
})
# Node/edge metadata keys that hold whole raw records / collector blobs -> dropped.
_RAW_METADATA_KEYS: frozenset[str] = frozenset({
    "graph_node", "raw", "record", "raw_record", "unsupported_records", "properties_raw",
})


def _is_simple_safe(value: Any) -> bool:
    if value is None or isinstance(value, (bool, int, float)):
        return True
    if not isinstance(value, str) or len(value) > 64 or " " in value:
        return False
    # reject credential-shaped values (NT/LM/AES hex, base64 blobs) under allow-exact keys
    return not (_HEXISH.match(value) or _B64ISH.match(value))


def _scrub_value(value: str) -> str:
    if "://" in value:   # fast-path: only run the URL pattern when a scheme is present
        value = _VALUE_SCRUBBERS[0][0].sub(_VALUE_SCRUBBERS[0][1], value)
    for pattern, repl in _VALUE_SCRUBBERS[1:]:
        value = pattern.sub(repl, value)
    return value


def _scrub_freetext(value: Any) -> Any:
    """Strong scrub for known free-text keys: the generic value scrub PLUS bare
    credential tokens (hex/NT:LM/base64) and `password <token>` phrases. Scoped to
    free-text keys so objectGUID/SID-shaped values elsewhere are never redacted."""
    if isinstance(value, str):
        value = _scrub_value(value)
        value = _CRED_TOKEN.sub(REDACTED, value)
        value = _PW_PHRASE.sub(r"\1 " + REDACTED, value)
        return value
    if isinstance(value, (list, tuple)):
        return [_scrub_freetext(v) for v in value]
    return redact(value)


def is_secret_key(name: Any) -> bool:
    """True if ``name``'s VALUE must be redacted. ``_ALLOW_EXACT`` keys are decided by
    value in ``redact`` instead, so they are not reported secret here."""
    if not isinstance(name, str):
        return False
    low = name.strip().lower()
    if low in _ALLOW_EXACT:
        return False
    return any(token in low for token in _SECRET_SUBSTRINGS)


def redact(obj: Any) -> Any:
    """Deep copy with every secret-keyed value replaced by ``REDACTED`` (key kept)."""
    if isinstance(obj, dict):
        out: dict = {}
        for key, value in obj.items():
            low = key.strip().lower() if isinstance(key, str) else key
            if isinstance(low, str) and low in _ALLOW_EXACT:
                out[key] = value if _is_simple_safe(value) else REDACTED
            elif is_secret_key(key):
                out[key] = REDACTED
            elif isinstance(low, str) and low in _FREETEXT_KEYS:
                out[key] = _scrub_freetext(value)    # stronger token scrub for free-text
            else:
                out[key] = redact(value)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(item) for item in obj]
    if isinstance(obj, str):
        return _scrub_value(obj)   # catch creds embedded in a non-secret-keyed value
    return obj


def _deep_strip_raw(obj: Any) -> Any:
    """Recursively drop raw-record metadata keys (graph_node/raw/unsupported_records/…)
    at ANY depth, so a collector's retained records in graph- or node-level metadata are
    removed before serialization (diff review round-2 finding 1)."""
    if isinstance(obj, dict):
        return {k: _deep_strip_raw(v) for k, v in obj.items()
                if not (isinstance(k, str) and k.strip().lower() in _RAW_METADATA_KEYS)}
    if isinstance(obj, (list, tuple)):
        return [_deep_strip_raw(v) for v in obj]
    return obj


def sanitize_graph(graph) -> None:
    """The deny-by-default boundary: drop raw-record metadata blobs (node-, edge- AND
    graph-level), then redact every remaining property/metadata value in place."""
    for node in graph.nodes.values():
        node.properties = redact(_deep_strip_raw(node.properties))
        node.metadata = redact(_deep_strip_raw(node.metadata))
        # node.label is surfaced verbatim in to_dict(), escalation step labels, explanations and
        # report commands; it is derived from the object's `name`, so it must pass the same
        # value scrub as any string value -- a name carrying a credential must not leak.
        if isinstance(node.label, str):
            node.label = _scrub_value(node.label)
    for edge in graph.edges.values():
        edge.properties = redact(_deep_strip_raw(edge.properties))
        if isinstance(getattr(edge, "label", None), str):
            edge.label = _scrub_value(edge.label)
    # graph-level metadata is serialized by to_dict() too (e.g. BloodHound's retained
    # unsupported_records) -- it must pass the same boundary.
    graph.metadata = redact(_deep_strip_raw(graph.metadata))


def contains_secret_value(obj: Any, needle: str) -> bool:
    """True if ``needle`` (a sentinel secret) appears anywhere in ``obj`` as a value."""
    if isinstance(obj, dict):
        return any(contains_secret_value(v, needle) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(contains_secret_value(v, needle) for v in obj)
    if isinstance(obj, str):
        return needle in obj
    return False

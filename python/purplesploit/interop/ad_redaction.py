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
    "hash",   # bare: catches "hash", "nt", generic hash fields
)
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
    return isinstance(value, str) and len(value) <= 64 and " " not in value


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
            else:
                out[key] = redact(value)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(item) for item in obj]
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
        node.properties = redact(node.properties)
        node.metadata = redact(_deep_strip_raw(node.metadata))
    for edge in graph.edges.values():
        edge.properties = redact(edge.properties)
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

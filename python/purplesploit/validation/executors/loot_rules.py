"""SHARE-LOOT S3 — the curated, secrets-first loot rule pack + scanner.

Two rule kinds, applied to a crawled file:
- FILENAME rules match the (lower-cased) path/basename -> a presence finding, and a
  ``fetch`` flag marking the file worth reading for CONTENT rules.
- CONTENT rules match the fetched bytes -> a content finding.

A finding is PRESENCE + LOCATION + CATEGORY only. The matched secret VALUE/context is
NEVER returned for a receipt -- it is handed back separately for the operator's
out-of-band store (the loot). Categories are public labels; they never embed a value.

Design: high-signal, low-false-positive (owner: "curated secrets-first"); a broad pack
is a future opt-in rule set. Rules are data, so the pack is swappable/extensible.

SECRETS-SCAN (``registry/adapters/secrets_scan.py``) is a second, transport-agnostic
consumer of this SAME pack: every candidate file any of its three readers (mounted/
local path, winrm, ssh) fetches is scored through ``filename_findings``/
``content_findings`` unchanged, so all three transports apply IDENTICAL rules.
"""
from __future__ import annotations

import re
from typing import NamedTuple, Optional


class Finding(NamedTuple):
    category: str          # public label, e.g. "ssh_private_key" / "gpp_cpassword"
    match_type: str        # "filename" | "content"
    detail: str            # OPERATOR-STORE ONLY redacted context (never put in a receipt)


# ---- FILENAME rules: (compiled regex over the lower-cased path, category, fetch?) ----
_FILENAME_RULES: list[tuple[re.Pattern, str, bool]] = [
    (re.compile(r"(^|[\\/])id_(rsa|dsa|ecdsa|ed25519)$"), "ssh_private_key", True),
    (re.compile(r"\.ppk$"), "putty_private_key", True),
    (re.compile(r"\.kdbx?$"), "keepass_db", False),                 # binary/large -> presence only
    (re.compile(r"\.(pfx|p12)$"), "pkcs12_bundle", False),
    (re.compile(r"\.(pem|key)$"), "private_key_file", True),
    (re.compile(r"(^|[\\/])(auto)?unattend\.xml$|(^|[\\/])sysprep\.(inf|xml)$"), "windows_unattend", True),
    (re.compile(r"(^|[\\/])web\.config$|(^|[\\/])app\.config$"), "dotnet_config", True),
    (re.compile(r"(^|[\\/])\.env(?:$|\.)|\.env$"), "dotenv", True),
    (re.compile(r"(^|[\\/])groups\.xml$"), "gpp_groups", True),     # SYSVOL GPP cpassword
    (re.compile(r"(^|[\\/])\.aws[\\/]credentials$|(^|[\\/])\.git-credentials$"), "cloud_or_vcs_creds", True),
    (re.compile(r"(^|[\\/])vnc\.ini$|\.rdp$|(^|[\\/])\.pgpass$|(^|[\\/])\.my\.cnf$"), "service_config_creds", True),
    # Common config/token/key classes (SECRETS-SCAN): the usual non-AD places a
    # stray credential or API token ends up, shared by every transport.
    (re.compile(r"(^|[\\/])\.netrc$"), "netrc_creds", True),
    (re.compile(r"(^|[\\/])\.npmrc$"), "npm_token", True),
    (re.compile(r"(^|[\\/])\.dockercfg$|(^|[\\/])\.docker[\\/]config\.json$"), "docker_registry_creds", True),
    (re.compile(r"(^|[\\/])\.kube[\\/]config$|(^|[\\/])kubeconfig$"), "kube_config", True),
    (re.compile(r"\.tfvars$|(^|[\\/])terraform\.tfstate$"), "terraform_state_or_vars", True),
    (re.compile(r"(^|[\\/])\.htpasswd$"), "htpasswd_hash", True),
    (re.compile(r"(password|passwd|secret|creds|credential)"), "suggestive_name", True),
]

# ---- CONTENT rules: (compiled bytes regex, category) -- high-signal ----
_CONTENT_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"), "private_key_block"),
    (re.compile(rb'cpassword\s*=\s*"[^"]+"'), "gpp_cpassword"),
    (re.compile(rb"(?i)\bAKIA[0-9A-Z]{16}\b"), "aws_access_key_id"),
    (re.compile(rb"(?i)aws_secret_access_key\s*[=:]\s*\S{20,}"), "aws_secret_access_key"),
    (re.compile(rb"(?i)(connection ?string|data source|initial catalog)[^\n]{0,120}?\b(password|pwd)\s*="), "db_connection_string"),
    (re.compile(rb"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[=:]\s*\S{8,}"), "api_token"),
    (re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}"), "slack_token"),
    # match prefixed fields too (db_password=, user_passwd:, pwd=) -- no leading \b,
    # require a 2+ char value so a bare "password=" placeholder is not a hit.
    (re.compile(rb"(?i)pass(?:word|wd)?\s*[=:]\s*\S{2,}"), "password_assignment"),
    # Common config/token/key classes (SECRETS-SCAN): high-signal, curated --
    # mirrors the filename additions above, applied to fetched content.
    # LINEAR by construction (ReDoS review): the start is anchored to a token
    # boundary with a lookbehind over the SAME class as the segments (so a long
    # run of base64url bytes / "eyJ-eyJ-eyJ-..." can only be started ONCE, not
    # re-tried from every "eyJ" inside it), every segment is length-bounded, and
    # the tail is a lookahead (no backtracking into a segment). The class has no
    # overlap with the "." separator, so a failed segment costs O(segment).
    (re.compile(rb"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,16384}"
                rb"\.[A-Za-z0-9_-]{10,2048}(?![A-Za-z0-9_-])"), "jwt_token"),
    (re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), "github_token"),
    (re.compile(rb"\bglpat-[A-Za-z0-9_-]{20,}\b"), "gitlab_token"),
    (re.compile(rb"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"), "slack_webhook_url"),
    (re.compile(rb"\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b"), "stripe_api_key"),
    (re.compile(rb"(?i)AccountKey=[A-Za-z0-9+/]{40,}={0,2}"), "azure_storage_account_key"),
    (re.compile(rb"(?i)://[^/\s:@]{2,}:[^/\s@]{3,}@[^/\s]+"), "basic_auth_in_url"),
]

# file-extension hint: skip CONTENT-scanning obvious binaries we don't fetch by name
_BINARY_EXT = re.compile(r"\.(exe|dll|msi|cab|zip|7z|gz|tar|png|jpe?g|gif|ico|pdf|mp[34]|avi|iso|vhdx?|vmdk)$")


def all_categories() -> list[str]:
    """Every PUBLIC rule-class label this pack can emit (filename + content
    rules). A capability (e.g. SECRETS-SCAN) uses this to advertise its rule
    coverage without reaching into the rule tables directly -- the labels
    themselves are fixed code constants, never provider/target text."""
    cats = {cat for _, cat, _ in _FILENAME_RULES} | {cat for _, cat in _CONTENT_RULES}
    return sorted(cats)


def fetch_filename_patterns() -> list[str]:
    """Pattern TEXT of every FILENAME rule flagged ``fetch=True`` (matched against
    the lower-cased path). A remote reader (winrm/ssh) uses these to decide what
    is worth shipping back, so its prefilter is the rule pack itself -- there is
    no second, hand-maintained name list that can drift from ``should_fetch``."""
    return [rx.pattern for rx, _cat, fetch in _FILENAME_RULES if fetch]


def presence_filename_patterns() -> list[str]:
    """Pattern text of the PRESENCE-ONLY filename rules (``fetch=False``: a
    keepass/pkcs12 file is reported by name, its content is never read)."""
    return [rx.pattern for rx, _cat, fetch in _FILENAME_RULES if not fetch]


def binary_ext_pattern() -> str:
    """Pattern text of the obvious-binary exclusion ``should_fetch`` applies."""
    return _BINARY_EXT.pattern


def filename_findings(path: str) -> list[Finding]:
    """Presence findings from the path/name alone (the detail is OPERATOR-STORE ONLY)."""
    low = (path or "").lower()
    out: list[Finding] = []
    for rx, cat, _fetch in _FILENAME_RULES:
        if rx.search(low):
            out.append(Finding(cat, "filename", detail=path))     # raw path -> store only
    return out


def should_fetch(path: str, size: int, max_file_bytes: int) -> bool:
    """Fetch a file for content scanning when a FILENAME rule marks it fetch-worthy
    and it is within the per-file byte cap and not an obvious binary we don't want."""
    if size <= 0 or size > max_file_bytes:
        return False
    low = (path or "").lower()
    if _BINARY_EXT.search(low):
        return False
    return any(fetch and rx.search(low) for rx, _cat, fetch in _FILENAME_RULES)


# ---- S4: usable-credential extraction (GPP cpassword decrypt) ----
# The GPP AES-256 key Microsoft published (MS14-025 / KB2962486) -- GPP cpasswords
# are decryptable by anyone, which is the whole point of the finding.
_GPP_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")
# userName/accountName/runAs + cpassword in a GPP XML (Groups/Services/ScheduledTasks/
# DataSources/Printers), in EITHER attribute order.
_RE_GPP_CRED = re.compile(
    rb'(?:userName|accountName|runAs)="([^"]*)"[^>]{0,400}?cpassword="([^"]+)"'
    rb'|cpassword="([^"]+)"[^>]{0,400}?(?:userName|accountName|runAs)="([^"]*)"', re.I)
# STRING form -- used on PROPERLY DECODED text so non-ASCII principals (e.g. "DOM\Jose")
# survive exactly (de-NUL'ing + utf-8-ignore would corrupt them -> wrong account).
_RE_GPP_CRED_STR = re.compile(
    r'(?:userName|accountName|runAs)="([^"]*)"[^>]{0,400}?cpassword="([^"]+)"'
    r'|cpassword="([^"]+)"[^>]{0,400}?(?:userName|accountName|runAs)="([^"]*)"', re.I)


def _decoded_text_views(data: bytes) -> list[str]:
    """Decode bytes to TEXT with the right codec (BOM, else UTF-16 LE/BE heuristic,
    else UTF-8/latin-1) so credential principals survive EXACTLY across Windows
    (UTF-16LE/BE/UTF-8-BOM) and Linux (UTF-8). Returns the candidate decodings."""
    views: list[str] = []

    def _try(enc: str, buf: bytes):
        try:
            t = buf.decode(enc)
            if t not in views:
                views.append(t)
        except Exception:
            pass

    if data[:3] == b"\xef\xbb\xbf":
        _try("utf-8", data[3:])
    elif data[:2] == b"\xff\xfe":
        _try("utf-16-le", data[2:])
    elif data[:2] == b"\xfe\xff":
        _try("utf-16-be", data[2:])
    _try("utf-8", data)
    if b"\x00" in data[:8192]:                        # BOM-less UTF-16 -> try both byte orders
        _try("utf-16-le", data)
        _try("utf-16-be", data)
    if not views:
        views.append(data.decode("latin-1", "replace"))
    return views


def _aes_cbc_decrypt(key: bytes, iv: bytes, ct: bytes):
    """AES-256-CBC decrypt via whatever crypto backend is present (portable)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return d.update(ct) + d.finalize()
    except Exception:
        pass
    for mod in ("Cryptodome.Cipher", "Crypto.Cipher"):
        try:
            AES = __import__(mod, fromlist=["AES"]).AES
            return AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
        except Exception:
            continue
    return None


def gpp_decrypt(cpassword: str) -> Optional[str]:
    """Decrypt a GPP ``cpassword`` to its plaintext, or ``None``. STRICT at every
    step so a hostile/garbage cpassword returns ``None`` (never a fabricated
    credential, S3/S4 review): strict Base64, FULL PKCS#7 padding validation, and
    STRICT UTF-16LE decoding. Deterministic."""
    import base64
    import binascii
    try:
        s = (cpassword or "").strip()
        if not s:
            return None
        m = len(s) % 4
        if m:
            s += "=" * (4 - m)
        try:
            ct = base64.b64decode(s, validate=True)           # strict Base64
        except (binascii.Error, ValueError):
            return None
        if not ct or len(ct) % 16:
            return None
        dec = _aes_cbc_decrypt(_GPP_KEY, b"\x00" * 16, ct)
        if not dec:
            return None
        pad = dec[-1]
        if not (1 <= pad <= 16) or dec[-pad:] != bytes([pad]) * pad:  # FULL PKCS#7 check
            return None
        body = dec[:-pad]
        if len(body) % 2:                                     # UTF-16LE is 2 bytes/char
            return None
        try:
            out = body.decode("utf-16-le")                    # STRICT decode (no 'ignore')
        except UnicodeDecodeError:
            return None
        return out or None
    except Exception:
        return None


class Credential(NamedTuple):
    principal: str         # the account the looted credential is FOR
    secret: str            # the recovered plaintext (OPERATOR-STORE / in-memory only)
    source: str            # e.g. "gpp_cpassword"


def extract_credentials(path: str, data: bytes) -> list[Credential]:
    """Parse named, usable account/password pairs from fetched GPP or dotenv files.

    A lone password assignment remains a location-only reveal, never an auth
    identity. Secrets stay in operator storage and memory, outside receipts.
    """
    out: list[Credential] = []
    seen: set = set()
    # Decode to TEXT first (exact Unicode principals), then match with the str regex.
    for view in _decoded_text_views(data or b""):
        for m in _RE_GPP_CRED_STR.finditer(view):
            user = (m.group(1) or m.group(4) or "").strip()
            cpw = (m.group(2) or m.group(3) or "").strip()
            if not cpw or (user, cpw) in seen:
                continue
            seen.add((user, cpw))
            pw = gpp_decrypt(cpw)
            if pw:
                out.append(Credential(user or "(unknown)", pw, "gpp_cpassword"))
        if _is_dotenv(path):
            for cred in _dotenv_credentials(view):
                key = (cred.principal, cred.secret, cred.source)
                if key not in seen:
                    seen.add(key)
                    out.append(cred)
    return out


_ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.*?)\s*$")
_ENV_PAIRS = (("AD_USERNAME", "AD_PASSWORD"), ("AD_USER", "AD_PASS"),
              ("DOMAIN_USERNAME", "DOMAIN_PASSWORD"), ("DOMAIN_USER", "DOMAIN_PASS"),
              ("LDAP_USERNAME", "LDAP_PASSWORD"), ("LDAP_USER", "LDAP_PASS"),
              ("USERNAME", "PASSWORD"), ("USER", "PASS"))
_PLACEHOLDERS = frozenset({"changeme", "change_me", "placeholder", "example", "password",
                           "your_password", "your_username", "username", "user", "none", "null"})


def _is_dotenv(path: str) -> bool:
    name = re.split(r"[/\\]", path)[-1].lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _dotenv_credentials(view: str) -> list[Credential]:
    fields: dict[str, str] = {}
    for line in view.splitlines():
        if len(line) > 4096:
            continue
        match = _ENV_ASSIGNMENT.fullmatch(line)
        if not match:
            continue
        value = match.group(2).strip()
        if value[:1] in ("'", '"'):
            if len(value) < 2 or value[-1] != value[0]:
                continue
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        if (not value or len(value) > 1024 or "${" in value or
                value.casefold() in _PLACEHOLDERS or
                any(ord(char) < 32 or ord(char) == 127 for char in value)):
            continue
        fields[match.group(1).upper()] = value
    out: list[Credential] = []
    for account_key, password_key in _ENV_PAIRS:
        principal = fields.get(account_key, "")
        secret = fields.get(password_key, "")
        if not principal or not secret or re.search(r"[\s/]", principal):
            continue
        # Generic USERNAME/PASSWORD pairs can be app or database credentials.
        # Require an explicit AD realm before using them for domain auth.
        if account_key in ("USERNAME", "USER") and not ("@" in principal or "\\" in principal):
            continue
        out.append(Credential(principal, secret, "env_account_password"))
    return out


def _scan_views(data: bytes) -> list[bytes]:
    """Byte views to run the ASCII content/credential rules over. Adds a de-NUL'd
    view when the data looks UTF-16/UTF-32 (ASCII bytes interleaved with NULs) so a
    Windows UTF-16LE config's ``password=`` / key block / ``cpassword`` still matches
    -- the byte regexes would otherwise evade it entirely (cross-FS robustness)."""
    views = [data]
    if b"\x00" in data[:8192]:
        stripped = data.replace(b"\x00", b"")
        if stripped and stripped != data:
            views.append(stripped)
    return views


def content_findings(data: bytes) -> list[Finding]:
    """Content findings over fetched bytes (ASCII + a de-NUL'd UTF-16 view). ``detail``
    is a SHORT redacted context for the operator store -- it may contain secret
    material and must NEVER reach a receipt. One finding per category; capped per
    match so a huge blob can't bloat the store."""
    out: list[Finding] = []
    if not data:
        return out
    for rx, cat in _CONTENT_RULES:
        for view in _scan_views(data):
            m = rx.search(view)
            if m:
                start = max(0, m.start() - 24)
                ctx = view[start:m.end() + 96]        # enough context to carry the value for the operator
                try:
                    detail = ctx.decode("utf-8", "replace")
                except Exception:
                    detail = repr(ctx[:160])
                out.append(Finding(cat, "content", detail=detail[:256]))
                break                                 # one finding per category (don't double-count views)
    return out

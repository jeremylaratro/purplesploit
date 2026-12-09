"""Operator-supplied configuration for the AD validation automation.

The UX (claude-mem #66142) requires the operator to set *all* inputs up front:
domain, DC IP, credentials, extra targets, output dir. This dataclass is that
single config object. Lab identities and targets are supplied by the operator.

Secrets (password / NT hash / AES key) live here only to be passed to the
Kerberos/impacket tooling; :meth:`ValidationConfig.redacted` strips them for any
log, receipt, or operator preview.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Optional

from . import netresolve   # dependency-free leaf (duck-typed cfg) -> one-way import, no cycle


_SAFE_LABEL = re.compile(r"[^A-Za-z0-9._-]+")

# SHARE-LOOT mount hardening: the SMB dialect is strictly allowlisted (a value with a
# comma or an unknown token is an injection channel).
_SMB_VERS_ALLOWED = frozenset({"1.0", "2.0", "2.1", "3.0", "3.02", "3.1.1", "default"})

# The operator `--share-mount-opts` passthrough is a POSITIVE ALLOWLIST (HIGH, final
# round): only this SMALL set of genuinely-safe PERFORMANCE/CACHING tuning option KEYS is
# permitted per protocol. Every other key is rejected by construction -- this closes ALL
# credential / auth / domain / destination / identity / dialect options and their aliases
# (e.g. password2=, pass2=, cred=, user=, dom=, workgroup=, domainauto, multiuser, unc=,
# ip=, addr=, vers=), known AND future, without another denylist patch. The mandatory
# ro,nosuid,nodev,noexec,sec=ntlmssp still append last. When in doubt, reject.
_MOUNT_OPT_ALLOW = {
    "smb": frozenset({
        "rsize", "wsize", "bsize", "rasize", "actimeo", "acregmax", "acdirmax",
        "cache", "echo_interval", "closetimeo", "handlecache", "nohandlecache",
        "nobrl", "serverino", "noserverino", "mapchars", "nomapchars", "nocase", "fsc",
    }),
    "nfs": frozenset({
        "rsize", "wsize", "bsize", "actimeo", "acregmin", "acregmax",
        "acdirmin", "acdirmax", "nconnect", "nocto", "noac", "lookupcache",
        "rdirplus", "nordirplus", "fsc", "nofsc",
    }),
}


def _split_safe_mount_opts(raw: str, protocol: str) -> tuple[list[str], list[str]]:
    """Split an operator opts string into (safe, rejected) token lists against the
    per-protocol positive allowlist. A token is rejected if its key is not allowlisted or
    the token carries whitespace. Used by config validation (reject -> fail closed) AND by
    _mount_argv (keep only safe tokens -> defense in depth so a secret can never reach the
    mount argv even if a cfg is forced past validation)."""
    allowed = _MOUNT_OPT_ALLOW.get("nfs" if protocol == "nfs" else "smb", frozenset())
    safe: list[str] = []
    rejected: list[str] = []
    for token in raw.split(","):
        tok = token.strip()
        if not tok:
            continue
        key = tok.split("=", 1)[0].strip().lower()
        if any(ch.isspace() for ch in tok) or key not in allowed:
            rejected.append(tok)
        else:
            safe.append(tok)
    return safe, rejected


def _validate_mount_opts(raw: str, protocol: str) -> None:
    """Fail closed (``ValueError``) if ``--share-mount-opts`` carries any option whose key
    is not on the per-protocol safe-tuning allowlist (or a malformed/space-bearing token).
    A clean passthrough (e.g. ``rsize=1048576,nobrl``) is accepted untouched."""
    _, rejected = _split_safe_mount_opts(raw, protocol)
    if rejected:
        raise ValueError(
            "share_mount_opts allows only safe tuning options "
            f"({'/'.join(sorted(_MOUNT_OPT_ALLOW['nfs' if protocol == 'nfs' else 'smb']))}); "
            f"rejected {rejected[0]!r}")


def principal_base(username: Optional[str]) -> str:
    """The bare, lowercased account label used to derive recommended names.

    ``EXAMPLE\\joe`` / ``joe@example.test`` / ``joe`` all collapse to ``joe``. This
    is the seed for recommended defaults like ``<user>_escalation_test`` and
    ``<user>_cmp_delegation`` (the owner worked example, #66142).
    """
    if not username:
        return "op"
    name = str(username)
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    name = _SAFE_LABEL.sub("_", name).strip("_").lower()
    return name or "op"


@dataclass
class ValidationConfig:
    """All operator inputs for one validation run.

    Required: ``domain`` + ``dc_ip``. Credentials are optional only because a
    few chains (e.g. unauthenticated coercion) do not need them; every
    authenticated chain checks :meth:`has_credentials` and fails closed.
    """

    # --- target identity -------------------------------------------------
    domain: str
    dc_ip: str
    # NetBIOS short name of the domain. Defaults (where None) to the FQDN's first
    # label uppercased -- the usual case. Set it only for the rare domain whose
    # NetBIOS name differs from its first DNS label (used to disambiguate names
    # like krbtgt in a multi-domain forest).
    netbios_domain: Optional[str] = None
    # DNSHARDEN name-resolution surface (all optional, non-secret, runtime). ``kdc_host``
    # names the KDC for Kerberos discovery (defaults to dc_ip) -- always safe to pass.
    # ``dns_server`` is OPT-IN: when set, tools are told to resolve via it; when None,
    # the tool's system/``/etc/hosts`` resolver is left intact (forcing --dns-server
    # would bypass it). No host-pinning.
    kdc_host: Optional[str] = None
    dns_server: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    nt_hash: Optional[str] = None           # 'LM:NT', ':NT', or bare NT
    aes_key: Optional[str] = None
    # A selected host-local credential authenticates only to this member.
    # The engagement AD domain remains in ``domain`` for scope and receipts.
    local_auth_host: Optional[str] = None
    local_auth_realm: Optional[str] = None
    # A service ticket is usable only for its service class on one host.
    service_auth_host: Optional[str] = None
    service_auth_class: Optional[str] = None
    # Optional separate identity for verified rollback of a test object. It
    # is never used to create/request/authenticate and never enters receipts.
    cleanup_username: Optional[str] = None
    cleanup_domain: Optional[str] = None
    cleanup_password: Optional[str] = None
    cleanup_nt_hash: Optional[str] = None
    cleanup_aes_key: Optional[str] = None
    # Set only by --as-cred ccache. Ambient KRB5CCNAME alone never selects auth.
    use_kerberos_cache: bool = False
    # T4 forging signing key (SECRET): the krbtgt NT/AES key (Golden/Diamond/
    # Sapphire) or a service-account key (Silver), supplied out-of-band by the
    # operator (CLI --forge-key-file / env) for standalone dispatch. NEVER a
    # ParamSpec (would leak via params_preview) and NEVER serialized -- masked in
    # redacted(). In a chain the key is threaded from the KRBTGT capability instead.
    forge_key: Optional[str] = None
    forge_key_kind: Optional[str] = None    # 'aes' | 'nt' (how to pass it to ticketer)
    forge_key_nt: Optional[str] = None      # SECRET: the krbtgt NT hash for Sapphire (needs both NT+AES)
    ca_pfx_path: Optional[str] = None       # SECRET: operator-owned CA key bundle for GOLDEN-CERT
    extra_targets: list[str] = field(default_factory=list)  # member hosts / DCs by IP or FQDN

    # --- run i/o ---------------------------------------------------------
    output_dir: Path = Path("./validation-run")
    cred_store_dir: Optional[str] = None   # default <output_dir>/cred-store
    cred_store_file: Optional[str] = None  # explicit file path overrides directory
    collect_creds: bool = True
    # Runtime-only store implementation. The shared registry injects the
    # framework-backed adapter; direct validation CLI runs leave it unset and
    # retain the documented JSON-file store. It is never rendered or serialized.
    _credential_store: Any = field(default=None, repr=False, compare=False)

    # --- detection layer (aranum) ---------------------------------------
    aranum_bin: str = "aranum"
    aranum: bool = False                  # discover: native probes + vendored recursive enum
    nmap_input: Optional[Path] = None       # fed to `aranum run -i`; required unless findings_json set
    findings_json: Optional[Path] = None    # pre-existing aranum findings.json -> skip enumeration

    # --- scoring layer (ad-lab-harness) ---------------------------------
    # argv prefix that runs adlab.score_proof, e.g.
    #   ["python3", "-m", "adlab.score_proof"] with cwd on the harness, or an
    #   absolute path to a wrapper. None -> scoring is skipped, receipts only.
    score_proof_cmd: Optional[list[str]] = None
    proof_truth: Optional[Path] = None      # adlab.plan003.proof-truth.v1 facet

    # Raw-host -> canonical identity attributes for scoring. The proof-truth
    # facet keys on identity attributes (host_id/domain/principal/share). For a
    # generic target the operator maps each raw host/IP to the attributes the
    # facet uses, e.g. {"192.0.2.10": {"host_id": "example-dc"}}. Optional: when a
    # host is unmapped the receipt target carries the raw host only.
    host_aliases: dict[str, dict[str, Any]] = field(default_factory=dict)

    # --- behaviour -------------------------------------------------------
    authorized: bool = True                 # engagement/lab is authorized (gate default not_required)
    auto_confirm: bool = False              # accept recommended defaults without prompting
    # T3: explicit, operator-set pre-authorization for a NON-INTERACTIVE run's
    # destructive ops (ChainEngine's own `allow_destructive` kwarg shares this
    # exact name/meaning -- deliberately one flag, not two similarly-named
    # things). Never a silent default-on bypass: it only stands in for the
    # interactive press-yes prompt when there is genuinely no stdin to block on.
    allow_destructive: bool = False
    # Explicitly preserve a proved access path when its executor supports it.
    # Failures and interruptions still run the registered cleanup.
    retain_access: bool = False
    # Keep gained credentials and share loot only for this autopwn invocation.
    # The run can still pivot across them, but its private stores are removed
    # after the execution stack unwinds.
    proof_only: bool = False
    show_flag: bool = False                # live terminal display only (opt-in)
    tool_timeout_s: int = 300
    # Interval between listener-output polls for the listener-based executors
    # (ADR-001). Small by default; the total poll is bounded by tool_timeout_s.
    # Tests inject a tiny/zero interval so the poll loop never actually sleeps.
    poll_interval_s: float = 2.0

    # --- SHARELOOT (SMB/NFS share discovery + crawl) -------------------------
    # Read-only share access. 'crawl' = programmatic client reads (default, no
    # privilege, portable). 'mount' (S1b) = kernel SMB/NFS client mount (ro,nosuid,
    # nodev,noexec) crawled with descriptor-anchored containment (mnt_id-pinned
    # openat walk; see mount_reader.py) -- needs CAP_SYS_ADMIN; fails closed
    # (inconclusive:mount_unavailable) if nothing can be mounted.
    share_access_mode: str = "crawl"
    # SHARE-LOOT transport: 'smb' (S1, impacket) or 'nfs' (S2, pyNfsClient NFSv3).
    # The crawl/loot engine is transport-agnostic; only discovery + the read-only
    # reader differ. Per-run (no host pin); 'auto' per-host probing is a follow-up.
    share_protocol: str = "smb"
    # Operator out-of-band store for the raw host/share/path -> opaque-location-ID
    # map (paths can contain secrets, so they NEVER go in a receipt). None -> a
    # per-run file under output_dir. The map is the operator's; receipts carry IDs.
    loot_store_dir: Optional[str] = None
    # Crawl BOUNDS (enforced DURING traversal; a bound hit -> an explicit partial
    # outcome, never a silent truncation). All runtime-configurable, no host pins.
    share_max_shares: int = 64          # readable shares enumerated per host
    share_max_depth: int = 12           # directory recursion depth
    share_max_entries: int = 50000      # total dir entries visited per run
    share_max_files: int = 20000        # files recorded in the inventory per run
    share_crawl_deadline_s: int = 300   # whole-run wall-clock deadline for the crawl
    # SHARELOOT mount-mode usability (S2): elevate ONLY the mount/umount syscall via
    # `sudo -n` so a venv operator never runs the whole crawl process as root
    # ('auto' = wrap iff euid!=0; 'always'; 'never'). SMB auth hardening (explicit
    # sec=ntlmssp, configurable dialect, operator -o passthrough) + an already-mounted
    # local path crawled in place (operator owns the mount; never un/mounted by us).
    share_mount_sudo: str = "auto"              # 'auto' | 'always' | 'never'
    share_smb_vers: str = "3.0"                 # CIFS dialect for mount mode
    share_mount_opts: Optional[str] = None      # extra comma-separated -o options (passthrough)
    # Already-mounted mountpoints to crawl in place (repeatable). Each is independently
    # validated + contained (never un/mounted). Empty -> normal network discovery.
    share_local_paths: list[Path] = field(default_factory=list)
    # SHARELOOT S3 loot search: fetch candidate files (matched by the curated
    # secrets-first rule pack) read-only and scan for credentials/keys. Findings are
    # PRESENCE+LOCATION (opaque) in the receipt; recovered values go ONLY to the
    # operator store. Bounds cap the fetch work; a hit never fabricates a receipt.
    loot_enabled: bool = True
    loot_max_fetch_files: int = 2000    # files fetched for content scanning per run
    loot_max_file_bytes: int = 2_000_000   # per-file fetch cap (stop mid-file at the cap)
    loot_max_fetch_bytes_total: int = 200_000_000  # aggregate fetch cap per run

    # PASSWORD-SPRAY: explicit private, one-password input. No candidate value or
    # file location is copied into a public plan or receipt.
    spray_users_file: Optional[Path] = None
    spray_password_file: Optional[Path] = None

    def __post_init__(self) -> None:
        if not self.domain:
            raise ValueError("domain is required")
        if not self.dc_ip:
            raise ValueError("dc_ip is required")
        if self.proof_only and self.retain_access:
            raise ValueError("proof_only and retain_access conflict")
        self.output_dir = Path(self.output_dir)
        if self.nmap_input is not None:
            self.nmap_input = Path(self.nmap_input)
        if self.findings_json is not None:
            self.findings_json = Path(self.findings_json)
        if self.proof_truth is not None:
            self.proof_truth = Path(self.proof_truth)
        if self.spray_users_file is not None:
            self.spray_users_file = Path(self.spray_users_file)
        if self.spray_password_file is not None:
            self.spray_password_file = Path(self.spray_password_file)
        if not isinstance(self.extra_targets, list):
            raise ValueError("extra_targets must be a list")
        if self.share_protocol not in ("smb", "nfs"):
            raise ValueError("share_protocol must be 'smb' or 'nfs'")
        if self.share_access_mode not in ("crawl", "mount"):
            raise ValueError("share_access_mode must be 'crawl' or 'mount'")
        if self.share_mount_sudo not in ("auto", "always", "never"):
            raise ValueError("share_mount_sudo must be 'auto', 'always', or 'never'")
        if self.share_smb_vers not in _SMB_VERS_ALLOWED:
            raise ValueError("share_smb_vers must be one of "
                             + "/".join(sorted(_SMB_VERS_ALLOWED)))
        if self.share_mount_opts is not None:
            _validate_mount_opts(self.share_mount_opts, self.share_protocol)   # allowlist only
        if not isinstance(self.share_local_paths, list):
            raise ValueError("share_local_paths must be a list")
        self.share_local_paths = [Path(p) for p in self.share_local_paths]

    # --- derived helpers -------------------------------------------------
    @property
    def principal_base(self) -> str:
        return principal_base(self.username)

    @property
    def netbios(self) -> str:
        """Canonical NetBIOS short name -- delegates to :mod:`netresolve` so the
        ``netbios_domain`` override is honored (this property previously ignored
        it) and the whole codebase shares one definition."""
        return netresolve.netbios(self)

    def has_credentials(self) -> bool:
        return bool(self.password or self.nt_hash or self.aes_key or self.use_kerberos_cache)

    def auth_method(self) -> str:
        if self.nt_hash:
            return "hash"
        if self.aes_key:
            return "aeskey"
        if self.password:
            return "password"
        if self.use_kerberos_cache:
            return "ccache"
        return "none"

    def resolve_target_identity(self, host: str) -> dict[str, Any]:
        """Identity attributes for ``host`` for proof-truth matching.

        Always carries ``host`` and ``domain``; merges any operator-supplied
        :attr:`host_aliases` (e.g. a ``host_id``) so the receipt target can
        match a facet that keys on canonical identifiers.
        """
        identity: dict[str, Any] = {"host": host, "domain": self.domain}
        alias = self.host_aliases.get(host)
        if isinstance(alias, dict):
            identity.update(alias)
        return identity

    def redacted(self) -> dict[str, Any]:
        """Config as a dict with secret fields masked -- safe to log/preview."""
        data = {
            item.name: getattr(self, item.name)
            for item in fields(self)
            if not item.name.startswith("_")
        }
        # Credential collection is operator-side state, not report content.
        for key in ("cred_store_dir", "cred_store_file", "collect_creds",
                    "spray_users_file", "spray_password_file",
                    "cleanup_username", "cleanup_domain", "cleanup_password",
                    "cleanup_nt_hash", "cleanup_aes_key"):
            data.pop(key)
        if not self.local_auth_host:
            data.pop("local_auth_host")
        if not self.local_auth_realm:
            data.pop("local_auth_realm")
        if not self.service_auth_host:
            data.pop("service_auth_host")
        if not self.service_auth_class:
            data.pop("service_auth_class")
        # Preserve the existing default report bytes when reveal is not enabled.
        if not self.show_flag:
            data.pop("show_flag")
        for key in ("password", "nt_hash", "aes_key", "forge_key", "forge_key_nt", "ca_pfx_path"):
            if data.get(key):
                data[key] = "***redacted***"
        for key in ("output_dir", "nmap_input", "findings_json", "proof_truth"):
            if data.get(key) is not None:
                data[key] = str(data[key])
        # SHARE-LOOT mount knobs are operator-local inputs (mountpoint paths, a dialect,
        # raw -o options) -- never report them in a receipt/preview (HIGH-2).
        for key in ("share_local_paths", "share_mount_opts", "share_smb_vers"):
            data.pop(key, None)
        return data

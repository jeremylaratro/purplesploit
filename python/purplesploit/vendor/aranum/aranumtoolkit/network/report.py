#!/usr/bin/env python3
"""report.py — unified findings report from an auto-enum output tree.

Walks an auto-enum.sh output directory (the one passed as -o / --output) and
emits three artifacts at its root:

    report.md       — Markdown: per-service summary table, per-host findings,
                      links to raw evidence files
    findings.json   — flat machine-readable list: {host, port, service,
                      finding, severity, evidence_path, ...}
    report.html     — single-file HTML rendering of report.md (no external CSS,
                      embeds a minimal stylesheet)

Severity heuristics (anchored on the markers the dispatchers actually emit):

    CRITICAL  — "CRITICAL"-prefixed log lines, unauth daemon detected, OT
                signal, etcd v2/keys unauth, Docker 2375 unauth, k8s 8080
                insecure apiserver
    HIGH      — "EXPOSED" lines (paths/admin UIs), "UNAUTH" lines, "TRUST"
                (postgres trust auth), "ANON AUTH" (mysql), default-cred
                hits, RealVNC bypass, JWT alg=none, CVE-* signal markers
    MEDIUM    — CORS reflection without credentials, "key-only" SSH advisory,
                signing-disabled relay candidates, version-range CVE candidate
                signals (without confirmed unauth)
    LOW       — informational banners, version fingerprints, normal HTTP
                discovery, MUC items, etc.

Operator can override severity rules via --severity-rules FILE (one JSON
object per line — see standalones/jabber/README.md for an example).

--redact replaces target IPs/hostnames with <TARGET-N> for shareable output.
"""

from __future__ import annotations

import argparse
import hashlib
import datetime
import html
import importlib.util
import ipaddress
import itertools
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable, NamedTuple

HERE = Path(__file__).resolve().parent


def _load_manifest_module():
    """Load the sibling manifest helper when report.py is imported by path."""
    path = HERE / "manifest.py"
    spec = importlib.util.spec_from_file_location("aranum_manifest_report", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aranum_manifest_report"] = mod
    spec.loader.exec_module(mod)
    return mod


MANIFEST = _load_manifest_module()


def _report_run_id(out_dir: Path):
    """Resolve the report run id using run, local, then run-state precedence."""
    candidates = (
        out_dir / "stages" / "run.json",
        out_dir / "stages" / "local.json",
        out_dir / "run-state.json",
    )
    for path in candidates:
        try:
            value = json.loads(path.read_text(encoding="utf-8")).get("run_id")
        except (OSError, ValueError, TypeError):
            continue
        if value is not None:
            return str(value)
    return None

# ---------------------------------------------------- color (stdout only)
def _c(s: str, code: str) -> str:
    if not sys.stdout.isatty():
        return s
    return {"R": "\033[1;31m", "G": "\033[1;32m", "Y": "\033[1;33m",
            "C": "\033[1;36m", "M": "\033[1;35m"}.get(code, "") + s + "\033[0m"


_FINDINGS_SCHEMA_VERSION = "2"
_DEFAULT_SERVICE_METADATA: dict[str, dict] = {
    "defaults": {},
    "services": {},
}
_FINDING_ID_PREFIX = f"AR-{_FINDINGS_SCHEMA_VERSION}"
_SEVERITY_TO_CONFIDENCE = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
}
_SEVERITY_TO_PRIORITY = {
    "critical": "P0",
    "high": "P1",
    "medium": "P2",
    "low": "P3",
}
_SEVERITY_TO_TAGS = {
    "critical": ["critical", "triage:high"],
    "high": ["high", "triage:med"],
    "medium": ["medium", "triage:low"],
    "low": ["low", "triage:low"],
}
_SEVERITY_TO_NEXT_ACTIONS = {
    "critical": ["validate", "contain", "remediate", "track"],
    "high": ["validate", "remediate", "track"],
    "medium": ["validate", "track"],
    "low": ["review", "track"],
}


def _load_service_metadata(out_dir: Path | None = None) -> dict[str, dict]:
    """Load repository metadata, then overlay run-local metadata.

    Precedence is repository defaults < ``<out>/network`` < ``<out>``.  Both
    defaults and individual service records are merged field-by-field so a
    run-local file can override one title/priority without copying the catalog.
    """
    files: list[Path] = [Path(__file__).resolve().parent / "service-metadata.json"]
    if out_dir is not None:
        files.append(out_dir / "network" / "service-metadata.json")
        files.append(out_dir / "service-metadata.json")

    merged_defaults: dict[str, object] = {}
    merged_services: dict[str, dict] = {}
    for fp in files:
        if not fp.is_file():
            continue
        try:
            raw = json.loads(fp.read_text(errors="replace"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue

        services_raw = raw.get("services")
        if isinstance(services_raw, dict):
            services = services_raw
        else:
            services = {
                k: v for k, v in raw.items()
                if isinstance(k, str) and k not in {"defaults"}
                and isinstance(v, dict)
            }

        merged_defaults.update(_coerce_service_metadata_fields(raw.get("defaults")))
        for service, cfg in _coerce_service_metadata_services(services).items():
            merged_services[service] = {**merged_services.get(service, {}), **cfg}
    return {"defaults": merged_defaults, "services": merged_services}


def _credentialed_dispatchers() -> set[str]:
    """Dispatcher names/categories whose registry contract uses credentials."""
    path = Path(__file__).resolve().parent / "dispatchers.json"
    try:
        records = json.loads(path.read_text(encoding="utf-8")).get("dispatchers", [])
    except (OSError, ValueError, TypeError):
        return set()
    names: set[str] = set()
    for record in records:
        if not isinstance(record, dict) or record.get("uses_credentials") is not True:
            continue
        names.update(str(record.get(field, "")).lower() for field in ("name", "category")
                     if record.get(field))
    return names


def _stage_invocation(out_dir: Path, stage: str) -> dict:
    try:
        value = json.loads((out_dir / "stages" / f"{stage}.json").read_text(
            encoding="utf-8")).get("invocation", {})
    except (OSError, ValueError, TypeError):
        value = {}
    return value if isinstance(value, dict) else {}


def _stage_account_label(out_dir: Path, stage: str) -> str:
    try:
        value = json.loads((out_dir / "stages" / f"{stage}.json").read_text(
            encoding="utf-8")).get("account_label", "")
    except (OSError, ValueError, TypeError):
        value = ""
    return value if isinstance(value, str) else ""


def _normalized_invocation(value: object) -> dict:
    raw = value if isinstance(value, dict) else {}
    scope = raw.get("auth_scope_declared")
    return {
        "domain_arg": str(raw.get("domain_arg", "")),
        "local_auth_flag": bool(raw.get("local_auth_flag", False)),
        "username_form": str(raw.get("username_form", "bare")),
        "credential_kind": str(raw.get("credential_kind", "none")),
        "auth_scope_declared": scope if scope in {"local", "domain", "machine"} else None,
    }


def _auth_context(invocation: object, *, account_label: str, host: str,
                  domain: str = "", dispatcher: str = "") -> dict:
    """Resolve scope only from invocation facts; never from domain/user shape."""
    inv = _normalized_invocation(invocation)
    declared = inv["auth_scope_declared"]
    if declared is not None:
        scope = declared
        basis = "declared"
    elif inv["local_auth_flag"]:
        scope = "local"
        basis = "invoked"
    else:
        scope = None
        basis = "invoked"
    kind = inv["credential_kind"]
    if kind == "none":
        method = "null-session" if dispatcher.lower() == "smb" else "anonymous"
    else:
        method = kind if kind in {"password", "hash", "key", "ticket"} else "anonymous"
    return {
        "account_label": account_label,
        "scope": scope,
        "scope_basis": basis,
        "domain": domain if scope in {"domain", "machine"} else None,
        "local_host": host if scope in {"local", None} and host != "(dispatcher)" else None,
        "auth_method": method,
        "invocation": inv,
    }


def _coerce_service_metadata_fields(raw: object) -> dict[str, object]:
    if not isinstance(raw, dict):
        return {}
    return dict((k, v) for k, v in raw.items() if isinstance(k, str))


def _coerce_service_metadata_services(raw: object) -> dict[str, dict]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict] = {}
    for service, cfg in raw.items():
        if not isinstance(service, str):
            continue
        cfg_obj = _coerce_service_metadata_fields(cfg)
        if cfg_obj:
            out[service] = cfg_obj
    return out


# ---------------------------------------------------- finding knowledge base
# S2/D2.1 — the remediation knowledge base. Keyed by the `rule_id` attached at
# classification time (D1.0), so a finding's "why / how to test / how to fix"
# comes from the very rule that graded it — there is no second regex pass that
# could drift from the grading pass. A custom or absent rule id falls back to a
# service -> category map in the same file. Commands are templates: <host>,
# <port>, <service> are filled at render time; nothing ever executes here.
_FINDING_KB_DEFAULT = Path(__file__).resolve().parent / "finding-kb.json"
_FINDING_KB_CACHE: "dict | None" = None
_FINDING_KB_CACHE_PATH: "str | None" = None
_ATTACK_TECHNIQUE_RE = re.compile(
    r"attack\.mitre\.org/techniques/(T\d{4})(?:/(\d{3}))?(?:/|$)", re.IGNORECASE)


def _finding_kb_path() -> Path:
    """The KB file path. `ARANUM_FINDING_KB` overrides it (the coverage gate's
    RED proof points it at a temp copy with a class removed)."""
    override = os.environ.get("ARANUM_FINDING_KB", "").strip()
    return Path(override) if override else _FINDING_KB_DEFAULT


def _tool_version() -> str:
    """Return the repository version through manifest.py's shared reader."""
    return MANIFEST._tool_version()


def _raw_finding_kb() -> tuple[dict, str]:
    """Load the installed KB without normalization and digest its file bytes."""
    path = _finding_kb_path()
    try:
        data = path.read_bytes()
    except OSError:
        data = b""
    try:
        with path.open(encoding="utf-8") as stream:
            raw = json.load(stream)
    except (OSError, ValueError, TypeError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return raw, hashlib.sha256(data).hexdigest()


def _attack_ids(entry: dict) -> list[str]:
    """Extract normalized ATT&CK technique ids from one raw KB entry."""
    refs = entry.get("refs") if isinstance(entry.get("refs"), list) else []
    attack_ids: list[str] = []
    seen: set[str] = set()
    for ref in refs:
        if not isinstance(ref, str):
            continue
        match = _ATTACK_TECHNIQUE_RE.search(ref)
        if match is None:
            continue
        attack_id = match.group(1).upper()
        if match.group(2):
            attack_id += f".{match.group(2)}"
        if attack_id not in seen:
            seen.add(attack_id)
            attack_ids.append(attack_id)
    return attack_ids


def _kb_subset(findings: Iterable[dict]) -> dict:
    """Build the run-pinned, reference-closed subset of the raw installed KB."""
    records = list(findings)
    raw, digest = _raw_finding_kb()
    raw_categories = raw.get("categories") if isinstance(raw.get("categories"), dict) else {}
    raw_classes = raw.get("classes") if isinstance(raw.get("classes"), dict) else {}
    raw_checks = raw.get("checks") if isinstance(raw.get("checks"), dict) else {}
    referenced_ids = {
        str(finding.get("kb_id"))
        for finding in records
        if finding.get("kb_id") not in (None, "")
    }

    def selected_entries(source: dict) -> dict:
        selected = {}
        for entry_id, entry in source.items():
            if entry_id not in referenced_ids or not isinstance(entry, dict):
                continue
            copied = dict(entry)
            copied["attack_ids"] = _attack_ids(entry)
            selected[entry_id] = copied
        return selected

    classes = selected_entries(raw_classes)
    checks = selected_entries(raw_checks)
    category_names = {
        str(finding.get("category"))
        for finding in records
        if finding.get("category") not in (None, "")
    }
    for entry in itertools.chain(classes.values(), checks.values()):
        category = entry.get("category")
        if isinstance(category, str) and category:
            category_names.add(category)
    categories = {
        name: entry for name, entry in raw_categories.items()
        if name in category_names and isinstance(entry, dict)
    }
    schema = raw.get("schema", 1)
    if not isinstance(schema, int) or isinstance(schema, bool):
        schema = 1
    return {
        "schema": schema,
        "aranum_version": _tool_version(),
        "digest": digest,
        "categories": categories,
        "classes": classes,
        "checks": checks,
    }


def _load_finding_kb() -> dict:
    """Load and cache the finding KB. Returns a dict with `categories`,
    `classes`, and `service_categories`. A missing or malformed file yields an
    empty KB (every finding then falls back to `kb_match=''`), so report
    generation never hard-fails on a KB problem."""
    global _FINDING_KB_CACHE, _FINDING_KB_CACHE_PATH
    path = str(_finding_kb_path())
    if _FINDING_KB_CACHE is not None and _FINDING_KB_CACHE_PATH == path:
        return _FINDING_KB_CACHE
    empty = {"categories": {}, "classes": {}, "service_categories": {}, "checks": {}}
    try:
        raw = json.loads(Path(path).read_text(errors="replace"))
    except Exception:
        raw = None
    if not isinstance(raw, dict):
        kb = empty
    else:
        # Normalize nested structure so a syntactically valid but structurally
        # malformed KB (a null category value, a class with `test: null` or no
        # title) can never reach a renderer and raise. Category values must be
        # dicts; a class must point at a known category and is coerced to safe
        # field types (missing/wrong-typed fields become empty, not None). A
        # class whose category is absent/non-string is dropped (it then falls
        # back to the service->category map), honoring the "never hard-fail on
        # a KB problem" contract.
        raw_cats = raw.get("categories") if isinstance(raw.get("categories"), dict) else {}
        categories = {k: v for k, v in raw_cats.items() if isinstance(v, dict)}
        raw_classes = raw.get("classes") if isinstance(raw.get("classes"), dict) else {}
        classes: dict = {}
        for rid, c in raw_classes.items():
            if not isinstance(c, dict):
                continue
            cat = c.get("category")
            if not isinstance(cat, str) or cat not in categories:
                continue
            classes[rid] = _kb_guidance(c, rid, cat)
        raw_svc = raw.get("service_categories") if isinstance(raw.get("service_categories"), dict) else {}
        service_categories = {k: v for k, v in raw_svc.items() if isinstance(v, str) and v}
        # S3/D3.3 — posture checks keyed by POSTURE check id. Each is also
        # projected into `classes` (rule ids are lowercase-hash, check ids are
        # uppercase LIN-/WIN-/AD-, so they cannot collide) so a posture finding
        # with rule_id=<check id> resolves kb_match="rule" and gets Top-risks
        # and dashboard guidance through the existing path.
        raw_checks = raw.get("checks") if isinstance(raw.get("checks"), dict) else {}
        checks: dict = {}
        for cid, c in raw_checks.items():
            if not isinstance(cid, str) or not _CHECK_ID_RE.match(cid) or not isinstance(c, dict):
                continue
            cat = c.get("category")
            if not isinstance(cat, str) or cat not in categories:
                continue
            scope = c.get("scope")
            if scope not in ("host", "domain"):
                scope = "domain" if cid.startswith("AD-") else "host"
            check = _kb_guidance(c, cid, cat)
            check.update({
                "os": str(c.get("os") or ""),
                "scope": scope,
                "group": str(c.get("group") or ""),
                "semantics": str(c.get("semantics") or ""),
                "sev_fail": c.get("sev_fail") if c.get("sev_fail") in _KB_SEVERITIES else "",
                "sev_warn": c.get("sev_warn") if c.get("sev_warn") in _KB_SEVERITIES else "",
            })
            checks[cid] = check
            classes.setdefault(cid, _kb_guidance(c, cid, cat))
        kb = {"categories": categories, "classes": classes,
              "service_categories": service_categories, "checks": checks}
    _FINDING_KB_CACHE = kb
    _FINDING_KB_CACHE_PATH = path
    return kb


_KB_SEVERITIES = ("critical", "high", "medium", "low")
_CHECK_ID_RE = re.compile(r"^(?:LIN|WIN|AD)-[A-Z0-9][A-Z0-9-]*$")


def _kb_guidance(c: dict, rid: str, cat: str) -> dict:
    """The safe-typed guidance fields shared by a KB class and a KB check:
    missing/wrong-typed fields become empty, never None."""
    return {
        "category": cat,
        "title": str(c.get("title") or rid),
        "why": str(c.get("why") or ""),
        "test": [t for t in c.get("test", []) if isinstance(t, dict)]
                if isinstance(c.get("test"), list) else [],
        "fix": [x for x in c.get("fix", []) if isinstance(x, dict)]
               if isinstance(c.get("fix"), list) else [],
        "refs": [r for r in c.get("refs", []) if isinstance(r, str)]
                if isinstance(c.get("refs"), list) else [],
    }


def _service_category(service: str, kb: dict, host_ports: "set[str] | None" = None) -> str:
    """Map a service to a KB category when no rule class matched. The `smb`
    special case (relay vs plain file service) needs the host's other open
    ports: smb -> ad only when the host also exposes 88 (Kerberos) or 389
    (LDAP), else network. `host_ports` is that host's port set."""
    table = kb.get("service_categories", {})
    service = (service or "").lower()
    if service == "smb":
        ports = host_ports or set()
        if "88" in ports or "389" in ports:
            return str(table.get("smb_dc", table.get("smb", "network")))
        return str(table.get("smb", "network"))
    mapped = table.get(service)
    return str(mapped) if isinstance(mapped, str) and mapped else "network"


def _attach_kb(finding: dict, kb: dict, host_ports: "set[str] | None" = None) -> None:
    """Attach additive `category` / `kb_id` / `kb_match` to a finding in place.

    `kb_match` is `"rule"` when the finding's rule_id has its own KB class,
    `"service-default"` when it falls back to the service->category map, and
    `""` when neither resolves (no KB loaded, or an unknown service)."""
    classes = kb.get("classes", {})
    categories = kb.get("categories", {})
    rule_id = str(finding.get("rule_id", ""))
    cls = classes.get(rule_id) if rule_id else None
    if isinstance(cls, dict) and isinstance(cls.get("category"), str) \
            and cls["category"] in categories:
        finding["category"] = cls["category"]
        finding["kb_id"] = rule_id
        finding["kb_match"] = "rule"
        return
    category = _service_category(str(finding.get("service", "")), kb, host_ports)
    if category in categories:
        finding["category"] = category
        finding["kb_id"] = ""
        finding["kb_match"] = "service-default"
    else:
        finding["category"] = category or ""
        finding["kb_id"] = ""
        finding["kb_match"] = ""


def _coerce_list_text(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        out.append(cleaned)
    return out


def _coerce_str(value: object, *, fallback: str = "") -> str:
    return value.strip() if isinstance(value, str) and value.strip() else fallback


# QT-1: a colon-head that is only a dispatcher marker (`[!]`/`[+]`/`[-]`/`[*]`)
# and/or a bare severity word — no informative text of its own.
_TITLE_MARKER_HEAD_RE = re.compile(
    r"^(?:\[[!+\-*]\])?\s*(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)?$", re.I)


def _finding_title(service: str, severity: str, line: str, cfg: dict[str, object]) -> str:
    title = _coerce_str(cfg.get("title"), fallback="")
    if not title:
        title = _coerce_str(cfg.get("title_template"), fallback="")
    if title:
        try:
            return title.format(service=service, severity=severity, line=line.strip())
        except (IndexError, KeyError):
            return title
    head, sep, rest = line.strip().partition(":")
    head = head.strip()
    if head:
        # QT-1: a head that is only a dispatcher marker and/or a bare severity
        # word (`[!] CRITICAL`, `HIGH`, `[+]`) carries no information — title on
        # the text after the first colon instead. Any other head, or an empty
        # remainder, keeps the head-only title.
        if sep and _TITLE_MARKER_HEAD_RE.match(head):
            rest = rest.strip()
            if rest:
                return f"{service.upper()}: {rest[:90]}"
        return f"{service.upper()}: {head[:90]}"
    return f"{service.upper()}: {severity.upper()} finding"


def _compose_tags(service: str, severity: str, cfg: dict[str, object]) -> list[str]:
    tags = [severity, service]
    tags.extend(_SEVERITY_TO_TAGS.get(severity, []))
    tags.extend(_coerce_list_text(cfg.get("tags")))
    tags.extend(_coerce_list_text(cfg.get("categories")))
    deduped: list[str] = []
    seen: set[str] = set()
    for t in tags:
        if t in seen:
            continue
        seen.add(t)
        deduped.append(t)
    return deduped


def _next_actions(cfg: dict[str, object], severity: str) -> list[str]:
    actions = _coerce_list_text(cfg.get("next_actions"))
    return actions or _SEVERITY_TO_NEXT_ACTIONS.get(severity, ["track"])


def _structured_finding(
    host: str,
    port: str,
    service: str,
    severity: str,
    line: str,
    evidence_path: str,
    service_metadata: dict[str, dict],
    protocol: str = "",
    rule_id: str = "",
) -> dict:
    cfg_defaults = _coerce_service_metadata_fields(service_metadata.get("defaults", {}))
    cfg_service = _coerce_service_metadata_fields(service_metadata.get("services", {}).get(service, {}))
    cfg = {**cfg_defaults, **cfg_service}
    complete_line = _clean_line(line).strip()
    normalized_line = complete_line[:300]
    evidence_identity = hashlib.sha256(complete_line.encode()).hexdigest()
    _id_seed = f"{service}|{host}|{port}|{protocol}|{severity}|{evidence_identity}"
    finding_id = f"{_FINDING_ID_PREFIX}-{hashlib.sha1(_id_seed.encode()).hexdigest()[:14]}"
    logical_id = _logical_finding_id(rule_id, evidence_identity, host, port, service)
    return {
        "host": host,
        "port": port,
        "protocol": protocol,
        "service": service,
        "severity": severity,
        "line": normalized_line,
        "evidence_path": evidence_path,
        "evidence_paths": [evidence_path] if evidence_path else [],
        "evidence_identity": evidence_identity,
        "finding_id": finding_id,
        "logical_id": logical_id,
        "rule_id": rule_id,
        "title": _finding_title(service, severity, normalized_line, cfg),
        "confidence": _coerce_str(cfg.get("confidence"), fallback=_SEVERITY_TO_CONFIDENCE.get(severity, "medium")),
        "priority": _coerce_str(cfg.get("priority"), fallback=_SEVERITY_TO_PRIORITY.get(severity, "P3")),
        "tags": _compose_tags(service, severity, cfg),
        "next_actions": _next_actions(cfg, severity),
        "triage_status": _coerce_str(cfg.get("triage_status"), fallback="new"),
        "schema_version": _FINDINGS_SCHEMA_VERSION,
    }


def _logical_finding_id(rule_id: object, evidence_identity: object, host: object,
                        port: object, service: object, user: object = "",
                        artifact_id: object = "") -> str:
    """Cross-run finding identity including the A3 account-label slot."""
    rid = str(rule_id or evidence_identity or "")
    seed = f"{rid}|{host or ''}|{port or ''}|{service or ''}|{user or ''}|{artifact_id or ''}"
    return "AR-L-" + hashlib.sha256(seed.encode()).hexdigest()[:14]


# ---------------------------------------------------- rule identity
class Rule(NamedTuple):
    """One severity rule. `rule_id` is a stable, unique key the shadow audit
    (tests/test_rule_shadowing.py) and the finding knowledge base key on;
    `miss_ok` marks the few rules legitimately emitted through a dispatcher
    miss/log marker (see _classify_line)."""
    pattern: "re.Pattern"
    severity: str
    rule_id: str
    miss_ok: bool = False


def _derive_rule_id(pattern: "re.Pattern") -> str:
    """Stable kebab id for a rule, derived from its pattern. A readable slug of
    the pattern text plus an 8-hex digest of (flags, pattern) so distinct
    patterns always get distinct ids; two rules with identical pattern text get
    the same id and are a real duplicate the uniqueness guard test catches."""
    slug = re.sub(r"[^a-z0-9]+", "-", pattern.pattern.lower()).strip("-")[:55].strip("-")
    digest = hashlib.sha1(("%d:%s" % (pattern.flags, pattern.pattern)).encode()).hexdigest()[:8]
    return (slug + "-" + digest) if slug else ("rule-" + digest)


def _build_rules(raw, *, miss_ok_patterns=()) -> "list[Rule]":
    """Convert a list of (pattern, severity) 2-tuples (or already-built Rules)
    into Rule objects with derived ids. A rule whose pattern text is in
    miss_ok_patterns is flagged miss_ok=True."""
    miss_ok = set(miss_ok_patterns)
    out: list = []
    for item in raw:
        if isinstance(item, Rule):
            out.append(item)
            continue
        pat, sev = item
        out.append(Rule(pat, sev, _derive_rule_id(pat), pat.pattern in miss_ok))
    return out


# ---------------------------------------------------- severity rules
# (regex, severity) pairs evaluated in order. First match wins per line.
# Anchored on the markers the dispatchers emit (err/hit/log color flags +
# the literal "CRITICAL"/"EXPOSED"/"UNAUTH"/etc. words in their log lines).
# The literal lists below stay 2-tuples; _build_rules() converts each to a
# Rule (with a derived stable rule_id) at the bottom of this section.
_DEFAULT_RULES_RAW: list = [
    (re.compile(r"\bUNAUTH (?:Docker|etcd|/v2/keys|kubelet|apiserver)\b", re.I), "critical"),
    # REVIEW-004 service-additions: NATS + ClickHouse (unauth-by-default).
    (re.compile(r"\bCRITICAL: UNAUTH NATS\b", re.I),                    "critical"),
    (re.compile(r"\bNATS auth_required=false\b", re.I),                "critical"),
    (re.compile(r"\bCRITICAL: UNAUTH ClickHouse\b", re.I),             "critical"),
    (re.compile(r"\bClickHouse HTTP interface alive\b", re.I),         "low"),
    (re.compile(r"\bNATS INFO banner\b", re.I),                        "low"),
    # enum-http.sh AD-surface detectors (ESC8 / Exchange / ADFS).
    (re.compile(r"\bESC8 relay target\b", re.I),                       "high"),
    (re.compile(r"\bExchange endpoint .* detected\b", re.I),           "medium"),
    (re.compile(r"\bADFS sign-on page detected\b", re.I),              "medium"),
    # REVIEW-004 TCP service-additions.
    (re.compile(r"\bUNAUTH git daemon\b", re.I),                       "critical"),
    (re.compile(r"\bOPEN PROXY:", re.I),                               "critical"),
    (re.compile(r"\bX11 OPEN DISPLAY\b", re.I),                        "critical"),
    (re.compile(r"\bTFTP readable config", re.I),                      "critical"),
    (re.compile(r"\bUNAUTH Couchbase mgmt\b", re.I),                   "critical"),
    (re.compile(r"\bUNAUTH RethinkDB\b", re.I),                        "critical"),
    (re.compile(r"\bUNAUTH Redis\b", re.I),                            "critical"),
    (re.compile(r"\bfinger responds with user info\b", re.I),         "medium"),
    (re.compile(r"\bAFP (?:server|shares)\b", re.I),                  "low"),
    (re.compile(r"\binsecure apiserver\b", re.I),                       "critical"),
    (re.compile(r"\bauth bypass\b", re.I),                              "critical"),
    (re.compile(r"\bcipher 0\b", re.I),                                 "critical"),
    (re.compile(r"\bremote command execution\b", re.I),                 "critical"),
    (re.compile(r"\bguest:guest\b", re.I),                              "critical"),
    # D1.2 — specific CRITICAL HTTP product exposures, hoisted ABOVE the generic
    # EXPOSED/UNAUTH high rules so first-match-wins grades them critical (their
    # emission text contains "exposed:"/"UNAUTH", which the generics would steal).
    (re.compile(r"\bUNAUTH: Tomcat Manager exposed:", re.I),            "critical"),
    (re.compile(r"\bUNAUTH: Tomcat host-manager exposed:", re.I),       "critical"),
    (re.compile(r"\bUNAUTH: Jenkins API exposed:", re.I),               "critical"),
    (re.compile(r"\bCRITICAL: Jenkins Groovy script console reachable:", re.I), "critical"),
    # D1.5 — critical findings the classifier previously missed (G07).
    (re.compile(r"\badmin:admin WORKS\b", re.I),                        "critical"),
    (re.compile(r"\bno_root_squash\b", re.I),                           "critical"),
    # E2 tier-2a medium rules that contain "UNAUTH" — must precede the generic UNAUTH high rule
    # so first-match-wins classifies them at the intended severity.
    (re.compile(r"\bCUPS UNAUTH and POTENTIALLY VULN\b", re.I),         "high"),
    (re.compile(r"\bCUPS UNAUTH:", re.I),                               "medium"),
    (re.compile(r"\bConsul UNAUTH agent API:", re.I),                   "medium"),
    # E1 tier-1 dispatcher-specific HIGH rules (documented intent, survive generic rule rewrite)
    (re.compile(r"\bAJP responding without auth\b", re.I),               "high"),
    (re.compile(r"\bOracle (?:TNS:|SIDs discovered)", re.I),             "high"),
    (re.compile(r"\bPOP3 (?:plaintext-auth allowed|AUTH SUCCESS)", re.I),"high"),
    (re.compile(r"\bIMAP (?:plaintext-auth allowed|AUTH SUCCESS)", re.I),"high"),
    (re.compile(r"\bTelnet (?:open|device):", re.I),                     "high"),
    (re.compile(r"\brsync HIGH-VALUE module exposed", re.I),             "high"),
    (re.compile(r"\bMQTT UNAUTH broker\b", re.I),                        "high"),
    (re.compile(r"\bSIP service:", re.I),                                "high"),
    (re.compile(r"\bTRUST AUTH\b", re.I),                               "high"),
    (re.compile(r"\bANON AUTH\b", re.I),                                "high"),
    (re.compile(r"\bUSER_EXISTS\b", re.I),                              "high"),
    (re.compile(r"\bRealVNC\b.*\bbypass\b", re.I),                      "high"),
    (re.compile(r"\balg=none\b", re.I),                                 "high"),
    (re.compile(r"\bdefault[- ]cred", re.I),                            "high"),
    # E2 tier-2a HIGH rules
    (re.compile(r"\bZookeeper 4LW exposed:", re.I),                     "high"),
    (re.compile(r"\bZookeeper config exposed \(HIGH-VALUE\)", re.I),    "high"),
    (re.compile(r"\bCassandra UNAUTH CQL:", re.I),                      "high"),
    (re.compile(r"\bKafka UNAUTH broker:", re.I),                       "high"),
    (re.compile(r"\bNeo4j UNAUTH HTTP API:", re.I),                     "high"),
    (re.compile(r"\bNeo4j DEFAULT CRED \(neo4j/neo4j\) WORKED:", re.I),"high"),
    (re.compile(r"\bInfluxDB UNAUTH query API:", re.I),                 "high"),
    (re.compile(r"\bConsul UNAUTH KV dump \(HIGH-VALUE\)", re.I),       "high"),
    (re.compile(r"\bVault NOT INITIALIZED \(claim-init opportunity\)", re.I), "high"),
    (re.compile(r"\bNetBIOS workgroup mismatch \(HIGH-VALUE", re.I),    "high"),
    # E2 tier-2a MEDIUM rules
    (re.compile(r"Solr reachable:.+ — (1\.|2\.|3\.|4\.|5\.|6\.|7\.|8\.[0-9]\.|8\.10|8\.11\.[0-3])", re.I), "medium"),
    (re.compile(r"\bSolr cores exposed:", re.I),                        "medium"),
    (re.compile(r"\bMSRPC anonymous srvinfo:", re.I),                   "medium"),
    # Linux standalone privesc markers (container-detect / capabilities / group)
    # so they grade when run individually and fed to report.py (auto-enum path).
    (re.compile(r"\bdocker\.sock present\b", re.I),                    "critical"),
    (re.compile(r"\b(release_agent|notify_on_release|core_pattern|sysrq-trigger) writable\b", re.I), "critical"),
    (re.compile(r"\bCAP_SYS_ADMIN held\b|\blooks privileged\b", re.I), "critical"),
    (re.compile(r"\bpossible host PID namespace\b", re.I),             "high"),
    (re.compile(r"serviceaccount/token\b", re.I),                      "high"),
    (re.compile(r"\bcap_(setuid|setgid|dac_read_search|dac_override|sys_admin|sys_ptrace|sys_module|sys_rawio)\S*\+ep", re.I), "high"),
    (re.compile(r"^\s*\[\+\]\s*(docker|lxd|lxc|disk|shadow|adm)\b", re.I | re.M), "high"),
    # redis-rce-lua.sh — Lua EVAL RCE surface on modern Redis.
    (re.compile(r"\bEVAL scripting REACHABLE\b", re.I),                "high"),
    (re.compile(r"\bLUA_RCE: CVE-2024-31449 candidate\b", re.I),       "high"),
    # enum-redis.sh — CVE-2022-0543 + Sentinel (the UNAUTH Redis critical is
    # hoisted above the generic UNAUTH→high rule; see near the git/couchbase block).
    (re.compile(r"\bCVE-2022-0543 candidate\b", re.I),                 "critical"),
    (re.compile(r"\bRedis Sentinel\b.*master topology", re.I),         "medium"),
    # proc-hardening-check.sh — weak sysctl/LSM/proc hardening (host audit).
    (re.compile(r"HARDENING:.*(ptrace_scope=0|unprivileged_bpf_disabled=0|suid_dumpable)", re.I), "medium"),
    (re.compile(r"\bHARDENING:\b", re.I),                              "low"),
    # regreSSHion is a pre-auth RCE — grade it high, ahead of the generic CVE rule.
    (re.compile(r"CVE-2024-6387 \(regreSSHion\)", re.I),                "high"),
    (re.compile(r"\bCVE-\d{4}-\d{4,7}\b.*\b(candidate|VULNERABLE|signal)\b", re.I), "medium"),
    (re.compile(r"\bsigning disabled\b|\bsigning enabled but not required\b", re.I), "medium"),
    (re.compile(r"\bCORS\b.*\breflect", re.I),                          "medium"),
    (re.compile(r"\bKEY_ONLY\b", re.I),                                 "medium"),
    (re.compile(r"\bAUTH OK\b", re.I),                                  "medium"),
    # E3 HTTP product-detect rules — HIGH for unauth product exposures; MEDIUM
    # for Spark UI (lower-impact API). The CRITICAL Tomcat/Jenkins rules were
    # hoisted above the generic EXPOSED/UNAUTH rules (D1.2); see that block.
    (re.compile(r"\bJenkins user enumeration exposed:", re.I),          "high"),
    (re.compile(r"\bUNAUTH: GitLab API exposed:", re.I),                "high"),
    (re.compile(r"\bUNAUTH: SonarQube system info exposed:", re.I),     "high"),
    (re.compile(r"\bUNAUTH: Grafana datasources exposed:", re.I),       "high"),
    (re.compile(r"\bUNAUTH: Prometheus config exposed:", re.I),         "high"),
    (re.compile(r"\bHadoop NameNode UI exposed:", re.I),                "high"),
    (re.compile(r"\bHadoop JMX endpoint exposed:", re.I),               "high"),
    (re.compile(r"\bSpark UI applications API exposed:", re.I),         "medium"),
    # E4 opt-in aggressive UDP probes — IKE, SLP, RADIUS, vCenter.
    # Ordered: CRITICAL first (PSK hash harvest, SLP amplification, RADIUS bogus-accept
    # already caught by the top-level \bCRITICAL\b rule, but listed here explicitly
    # so the intent is clear and the rule survives a future rule-list rewrite).
    (re.compile(r"\bAGGRESSIVE MODE PSK HASH HARVESTED:", re.I),       "critical"),
    (re.compile(r"\bSLP AMPLIFICATION VECTOR \(CVE-2023-29552\):", re.I), "critical"),
    (re.compile(r"\bNTP AMPLIFICATION VECTOR \(CVE-2013-5211", re.I),   "critical"),
    (re.compile(r"\bNTP responds to mode-6 readvar\b", re.I),          "medium"),
    (re.compile(r"\bSSDP/UPnP responder\b", re.I),                     "medium"),
    (re.compile(r"\bmDNS/DNS-SD catalog\b", re.I),                     "low"),
    (re.compile(r"\bCRITICAL: RADIUS Access-Accept to bogus credential:", re.I), "critical"),
    (re.compile(r"\bRADIUS BlastRADIUS \(CVE-2024-3596\) precondition:", re.I), "high"),
    (re.compile(r"\bSLP service-type list exposed \(HIGH-VALUE\):", re.I), "high"),
    (re.compile(r"\bVMware vCenter SDK reachable:", re.I),              "high"),
    (re.compile(r"\bSLP open service registry:", re.I),                 "medium"),
    (re.compile(r"\bVMware vCenter UI:", re.I),                         "medium"),
    # I-D — BMC vendor consoles (out-of-band management). MEDIUM by default
    # because detection alone is engagement-meaningful (default-cred history),
    # but no UNAUTH evidence so not HIGH.
    (re.compile(r"\bBMC (HPE iLO|Dell iDRAC|Supermicro IPMI|Lenovo XCC/IMM|Cisco CIMC) detected:", re.I), "medium"),
    # I-J — VPN concentrator detection. HIGH because every supported vendor has
    # had at least one pre-auth CVE in 2023-2024 (CVE-2024-3400, -42475, -3519,
    # -46805/-21887, -40766) — fingerprint alone is high-yield.
    (re.compile(r"\bVPN (Cisco AnyConnect/ASA SSL VPN|Fortinet SSL VPN|Palo Alto GlobalProtect|Pulse/Ivanti Connect Secure|Citrix NetScaler Gateway|SonicWall SMA/NetExtender) detected:", re.I), "high"),
    # I-E — hypervisor / virtualization product consoles.
    # MEDIUM for detection-only (parity with BMC); HIGH for explicit UNAUTH
    # escalation (e.g., Proxmox /api2/json/version returning data without auth).
    (re.compile(r"\bUNAUTH: Proxmox version API exposed:", re.I),          "high"),
    (re.compile(r"\bHypervisor (VMware ESXi host|Proxmox VE|Nutanix Prism) detected:", re.I), "medium"),
    (re.compile(r"\bOpenStack Keystone detected:", re.I),                  "medium"),
    # I-I — source/CI product consoles (Gerrit + Atlassian stack).
    # MEDIUM for detection (Atlassian stack has perennial RCE history but
    # fingerprint alone doesn't confirm exploitability); HIGH for the Jira
    # serverInfo UNAUTH escalation (that endpoint disclosing version + base
    # URL + deployment type without auth is the classic Atlassian recon
    # entrypoint).
    (re.compile(r"\bUNAUTH: Jira serverInfo exposed:", re.I),              "high"),
    (re.compile(r"\bSource/CI (Gerrit|Atlassian Confluence|Atlassian Jira|Atlassian Bamboo) detected:", re.I), "medium"),
    # Operator-centric expansion — artifact registries, platform control planes,
    # storage fabrics, backup appliances, and additional source/CI products.
    (re.compile(r"\bArtifact Docker Registry UNAUTH catalog surface:", re.I), "high"),
    (re.compile(r"\bArtifact (Docker Registry|Sonatype Nexus|JFrog Artifactory|Harbor registry) detected:", re.I), "medium"),
    (re.compile(r"\bPlatform Nomad UNAUTH job inventory:", re.I),           "high"),
    (re.compile(r"\bPlatform (HashiCorp Nomad|Portainer|Rancher|Argo CD) detected:", re.I), "medium"),
    (re.compile(r"\bStorage iSCSI target exposed:", re.I),                  "high"),
    (re.compile(r"\bStorage (MinIO|Ceph/RADOSGW object gateway|Ceph monitor|Gluster management) (?:detected|reachable):", re.I), "medium"),
    # D1.2 — the live emission is "Rubrik backup API detected:" (Dell omits the
    # word "backup"); match that and the legacy "Backup Rubrik API detected:".
    (re.compile(r"\b(?:(?:Rubrik|Cohesity) backup|Dell PowerProtect Data Manager|Backup (?:Rubrik|Cohesity|Dell PowerProtect Data Manager)) API detected:", re.I), "high"),
    (re.compile(r"\bDell Avamar / PowerProtect legacy service reachable:", re.I), "high"),
    (re.compile(r"\bSource/CI (TeamCity|GitHub Enterprise|Azure DevOps Server) detected:", re.I), "medium"),
    (re.compile(r"\bHTTP source fingerprint:", re.I),                "low"),
    (re.compile(r"\bRADIUS server reachable:", re.I),                   "low"),
    (re.compile(r"\bIKE/IPsec VPN endpoint reachable:", re.I),          "low"),
    (re.compile(r"\bIKE vendor:", re.I),                                "low"),
    # I-K — network print services (JetDirect 9100 / LPD 515). Unauth by design.
    # HIGH because PJL filesystem dump and stored-job-name credential leak are
    # established post-discovery follow-ups; LPD reachable is MEDIUM because
    # the default probe does not retrieve queue jobs unless a queue name hits.
    (re.compile(r"\bJetDirect / PJL UNAUTH:", re.I),                   "high"),
    (re.compile(r"\bLPD reachable:", re.I),                            "medium"),
    # I-C — FlexNet/FLEXlm license-server (engineering/science lab characteristic).
    # HIGH because lmstat-disclosed user list + product list is intelligence-grade.
    (re.compile(r"\bFlexNet UNAUTH lmstat disclosure:", re.I),         "high"),
    (re.compile(r"\bFlexNet/FLEXlm license server reachable:", re.I),  "medium"),
    # I-F — HPC schedulers. HIGH on YARN UNAUTH (apps inventory + scheduler config
    # are intelligence-grade); LOW on Slurm/HTCondor banner-only reachability.
    (re.compile(r"\bYARN UNAUTH app inventory:", re.I),                "high"),
    (re.compile(r"\bYARN ResourceManager UNAUTH:", re.I),              "high"),
    (re.compile(r"\bHTCondor collector reachable:", re.I),             "low"),
    (re.compile(r"\bSlurm scheduler reachable:", re.I),                "low"),
    # I-G — monitoring (Zabbix + NRPE + Splunk). HIGH on Zabbix agent UNAUTH and
    # Splunk mgmt API UNAUTH (both leak system identity + version); MEDIUM on
    # Zabbix server / NRPE reachability without obvious leak.
    (re.compile(r"\bZabbix agent UNAUTH metric query:", re.I),         "high"),
    (re.compile(r"\bSplunk mgmt API UNAUTH:", re.I),                   "high"),
    (re.compile(r"\bZabbix server reachable:", re.I),                  "medium"),
    (re.compile(r"\bNagios NRPE reachable:", re.I),                    "medium"),
    # I-H — backup infrastructure. HIGH on every detection because backup is
    # the highest-value lateral target — the detection itself is engagement-
    # meaningful even before any exploit.
    (re.compile(r"\bVeeam B&R REST detected:", re.I),                  "high"),
    (re.compile(r"\bCommVault detected:", re.I),                       "high"),
    (re.compile(r"\bVeritas NetBackup detected:", re.I),               "high"),
    # T4 — OT/ICS read-side identification (Modbus/S7/EnIP/BACnet/OPC-UA/DNP3/IEC-104).
    # Per ADR-005 D6: situational-awareness output, no CVE-lookup. LOW by default
    # (matches the docstring's "informational banners, version fingerprints" tier).
    # OPC-UA `None`-policy advertisement is intentionally also LOW — many servers
    # advertise None on the discovery endpoint only; correlating that with the
    # actual session security requires operator interpretation. NO CRITICAL rules
    # at T4 — write-side is hard-prohibited (ADR-005 D2).
    (re.compile(r"\bOPC-UA endpoint advertises 'None' security policy:", re.I), "low"),
    (re.compile(r"\bOT-ID (Modbus|S7|EtherNet/IP|BACnet|OPC-UA|DNP3|IEC-104)\b", re.I), "low"),
    (re.compile(r"\bBAMBU_LAB_CORRELATED:", re.I),                   "low"),
    # D1.5 — true positives the classifier previously missed (G07/G08). Each is
    # anchored to its exact dispatcher emission text so it cannot broaden into a
    # false positive; placed before the catch-all banner rule below.
    (re.compile(r"\bOPEN RELAY CANDIDATE\b", re.I),                   "high"),
    (re.compile(r"\bVRFY enabled\b", re.I),                           "medium"),
    (re.compile(r"\bno_all_squash\b", re.I),                          "medium"),
    (re.compile(r"\bNFS insecure export\b", re.I),                    "low"),
    (re.compile(r"\bPOTENTIAL CRED LEAK\b", re.I),                    "high"),
    (re.compile(r"\bHMAC; brute the secret\b", re.I),                 "medium"),
    (re.compile(r"\bTerrapin \(ssh-audit\)", re.I),                   "medium"),
    (re.compile(r"\b(?:deprecated )?read-only kubelet\b", re.I),      "high"),
    (re.compile(r"\bBloodHound collection:", re.I),                   "high"),
    (re.compile(r"\bRMI registry:", re.I),                            "medium"),
    (re.compile(r"\bKIBANA API responds\b", re.I),                    "medium"),
    (re.compile(r"\b(?:Jenkins|GitLab|SonarQube|Grafana|Prometheus) detected:", re.I), "medium"),
    # Generic content-word fallbacks (REVIEW Phase-6 #1): these catch a bare
    # "exposed"/"unauth" line that no product-specific rule above matched. They
    # The two low product catch-alls stay LAST inside _DEFAULT_RULES_RAW so every
    # specific product rule above wins first-match and keeps its own stable
    # rule_id (the S2 KB key). The generic EXPOSED/UNAUTH (high) and CRITICAL/
    # [!!] (critical) fallbacks were moved OUT of this list (REVIEW #1) into
    # _GENERIC_FALLBACK_RULES, which every walker appends AFTER the AD-depth
    # rules — so a generic can never shadow a specific rule (incl. AD-depth) and
    # steal its rule_id. The critical severity floor is enforced structurally in
    # _classify_line, not by rule order.
    (re.compile(r"\bVault reachable\b", re.I),                        "low"),
    (re.compile(r"\b(OpenSSH|nginx|Apache|MySQL|PostgreSQL|Redis)\b", re.I), "low"),
]

# Markers we strip when a line is wrapped in dispatcher color codes. Some
# shells/log collectors drop the ESC byte and leave literal "[1;32m" fragments.
_ANSI_RE = re.compile(r"(?:\x1b)?\[[0-9;]*m")

# Structured/raw evidence the finding walkers skip — machine-readable or raw
# target-response artifacts, not finding text. Line-scanning them double-counts
# against sibling .txt, lets the broad LOW banner rule match JSON keys, and — for
# raw HTTP response artifacts — mines target-controlled bytes for severity
# keywords and surfaces them as findings.
#   .json/.xml/.pem — machine-readable structured bodies (e.g. the v0.35.3 service
#     bodies saved as `.json` so an operator-named resource can't match a rule).
#   .html/.headers/.body — RAW HTTP response artifacts dumped only as in-script
#     corroboration for a grep: `source_*.html` (enum-http/https root HTML, used by
#     the product-fingerprint regex), the `*_*.headers` response-header dumps, and
#     the `*_*.body` response-body dumps written by enum-{http,https,storage,
#     platform,artifact,backup}.sh. Every such file is consumed by an in-script
#     `grep … && hit/crit`, so the real detection is re-emitted as a dispatcher
#     STDOUT marker → `_dispatcher.log`; the raw file carries no finding of its own.
#     Line-scanning them let a target-controlled body (e.g. a genuine iDRAC page
#     whose text contains the word "CRITICAL", or a root page named with a severity
#     keyword) surface as an unrelated finding regardless of what was detected.
#     See REVIEW-020 follow-up (iDRAC body-scan blocker, re-review bzazbvkqd F1).
_SKIP_SCAN_SUFFIXES = {".json", ".xml", ".pem", ".html", ".headers", ".body"}
# Top-level `_*` files a walker must NOT line-scan for findings — runner metadata
# and operator guidance, not detections, whose descriptive text can incidentally
# match a severity rule and surface as a false finding:
#   _nmap_commands.log — the dispatch runner's command journal (enum-unknown.sh
#     `log_nmap_cmd`: "[<ISO>] baseline: timeout … nmap …"). See V-FINDING-3.
#   _hints.txt — operator hints/follow-up GUIDANCE only. Dispatchers emit real
#     findings to STDOUT via _lib.sh crit()/hit()/miss()/err() ([!!]/[+]/[-]/[!]
#     markers), captured to `_dispatcher.log`; `_hints.txt` is written solely by
#     `echo "Hint: …"` and "<service> follow-ups:" heredocs (~66 dispatchers),
#     e.g. "* CORS reflection — see cors_*.txt; … critical", "* JWTs found …
#     alg=none", "* CVE-2022-0543 … unauth RCE". On a benign/default service those
#     describe what to CHECK, not what was FOUND, yet graded CRITICAL/HIGH (a false
#     CRITICAL CORS on a default nginx; 17/21 findings in the docker dispatcher
#     sweep). No dispatcher writes a crit()/hit() finding to _hints.txt.
#     See REVIEW-020 follow-up (docker service-dispatcher validation).
_SKIP_SCAN_NAMES = {"_nmap_commands.log", "_hints.txt"}


def _clean_line(line: str) -> str:
    return _ANSI_RE.sub("", line)


# Prefilter cache: one combined alternation regex per (flag-group), built from the
# EXACT same rule patterns, so short-circuiting on it can never drop a finding — if
# none of the combined regexes matches, no individual rule can match either. This
# turns the per-line hot path from ~90 Python-level .search() calls into a couple of
# C-level alternation scans for the overwhelmingly-common no-match line.
_PREFILTER_CACHE: dict[tuple[tuple[str, int, str], ...], tuple] = {}


def _prefilter_for(rules: "list[Rule]"):
    # Content keys cannot alias when CPython recycles a short-lived list id.
    key = tuple((r.pattern.pattern, r.pattern.flags, r.severity) for r in rules)
    pf = _PREFILTER_CACHE.get(key)
    if pf is None:
        groups: dict[int, list[str]] = defaultdict(list)
        for r in rules:
            groups[r.pattern.flags].append(r.pattern.pattern)
        combined = []
        for flags, pats in groups.items():
            try:
                combined.append(re.compile("|".join(f"(?:{p})" for p in pats), flags))
            except re.error:
                # A pattern that won't combine (named groups/backrefs) → disable the
                # prefilter entirely (fall back to the full loop; never drop findings).
                pf = ()
                _PREFILTER_CACHE[key] = pf
                return pf
        pf = tuple(combined)
        _PREFILTER_CACHE[key] = pf
    return pf


def _classify(line: str, rules: "list[Rule]") -> "Rule | None":
    """Return the matched Rule for a line, or None if no rule matched. Callers
    that want only the severity read `.severity`; D1.0 gave rules a stable
    `rule_id` so the shadow audit and KB can key on identity."""
    # Cap length before regex: an operator-supplied --severity-rules pattern can
    # backtrack catastrophically (e.g. (a+)+$) on a long line; bounding the input
    # is a mitigation (Python re has no match timeout). Findings text we care
    # about is short; the normalized line is truncated to 300 chars downstream.
    line = _clean_line(line)[:4096]
    prefilter = _prefilter_for(rules)
    if prefilter and not any(cre.search(line) for cre in prefilter):
        return None
    for r in rules:
        if r.pattern.search(line):
            return r
    return None


# Dispatcher markers that mean "this line is a miss/log line, not a finding".
# D1.1 suppression keys on the MARKER only — never on content negation such as
# "NOT VULNERABLE" or "STATUS_ACCOUNT_DISABLED", which legitimately appear inside
# enumeration output. The three markers are the _lib.sh miss prefix, the _lib.sh
# log timestamp, and the NetExec failure column.
_SUPPRESS_MARKERS: tuple = (
    re.compile(r"^\s*\[-\]\s"),                            # _lib.sh miss  → [-] ...
    re.compile(r"^\s*\[\d{2}:\d{2}:\d{2}\]\s"),            # _lib.sh log   → [HH:MM:SS] ...
    # V-FINDING-3: the dispatch runner's ISO-8601 command journal
    # (`_nmap_commands.log`) is excluded from finding-walking at the source
    # (_SKIP_SCAN_NAMES), which is file-scoped and cannot suppress a real finding.
    # A line-shape marker here was dropped: requiring a `<label>:` after the
    # timestamp still over-suppressed a genuine unmarked finding whose text begins
    # with a severity word (e.g. "[<ISO>] CRITICAL: ..."). See REVIEW-020.
    re.compile(r"^\S+\s+\S+\s+\d{1,5}\s+\S+\s+\[-\]\s"),   # NetExec       → PROTO host port name [-] ...
)


def _is_suppressed_marker(cleaned: str) -> bool:
    return any(m.search(cleaned) for m in _SUPPRESS_MARKERS)


# Dispatcher critical markers (REVIEW #1). A line carrying either marker is a
# critical finding no matter which severity rule won first-match; _classify_line
# enforces this as a severity FLOOR (never a downgrade) so correctness does not
# depend on rule ordering. _CRITICAL_FLOOR_MARKERS and _GENERIC_HIGH_PATTERNS are
# the exact patterns used to build _GENERIC_FALLBACK_RULES (below, appended last
# by every walker). _GENERIC_FALLBACK_IDS holds all four derived ids so
# _classify_line can tell "only a generic fallback matched" from "a specific rule
# matched" and keep the specific id when there is one.
_CRITICAL_FLOOR_MARKERS: tuple = (
    re.compile(r"\bCRITICAL\b", re.I),
    re.compile(r"^\s*\[!!\]\s"),
)
_GENERIC_HIGH_PATTERNS: tuple = (
    re.compile(r"\bEXPOSED\b", re.I),
    re.compile(r"\bUNAUTH\b", re.I),
)
_GENERIC_FALLBACK_IDS: frozenset = frozenset(
    _derive_rule_id(m) for m in _CRITICAL_FLOOR_MARKERS + _GENERIC_HIGH_PATTERNS
)
_FLOOR_ID_STRIP: tuple = (
    # URL scheme+authority only (host:port); the PATH/QUERY is a distinguishing
    # resource and MUST be kept (ROUND2 #1) so e.g. ".../admin" and ".../debug"
    # on different hosts do not collapse to one KB key.
    re.compile(r"https?://[^/\s]+", re.I),       # URL scheme + host[:port]
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),  # bare IPv4
    re.compile(r":\d{1,5}\b"),                   # :port
)

# A comma-separated enumeration run (ROUND2 #2). An element may contain internal
# whitespace ("Finance Team"), so a multi-WORD list is protected element-wise and
# as a whole run — "Finance Team, HR Team" and "Legal Team, HR Team" no longer
# reduce to the same {team, hr} token set and can never false-merge in dedup.
_ENUM_ELEM = r"[\w$.*/\\-]+(?:[ \t]+[\w$.*/\\-]+)*"
_ENUM_RUN_RE = re.compile(r"%s(?:[ \t]*,[ \t]*%s)+" % (_ENUM_ELEM, _ENUM_ELEM))


def _floor_rule_id(cleaned: str) -> str:
    """Line-derived id for a generic dispatcher critical with no specific rule.

    Host/IP/port/URL are stripped first so the SAME critical fact seen on
    several hosts shares one KB key, while two DIFFERENT critical facts get
    distinct keys — the collapse REVIEW #1 flagged (every generic critical
    sharing one pattern-derived id) is what this avoids."""
    norm = cleaned
    for rx in _FLOOR_ID_STRIP:
        norm = rx.sub("", norm)
    norm = norm.strip()
    slug = re.sub(r"[^a-z0-9]+", "-", norm.lower()).strip("-")[:55].strip("-")
    digest = hashlib.sha1(norm.encode()).hexdigest()[:8]
    return ("crit-" + slug + "-" + digest) if slug else ("crit-" + digest)


def _apply_critical_floor(matched: "Rule", cleaned: str) -> "Rule":
    """Enforce the unconditional critical floor on an already-matched rule: a
    dispatcher-marked critical is graded critical, and if a GENERIC fallback won
    (its id would collapse every critical onto one key) swap in a line-derived id
    so distinct criticals keep distinct KB keys. A specific or custom rule keeps
    its own id; only a generic fallback id is replaced."""
    rule_id = matched.rule_id
    if rule_id in _GENERIC_FALLBACK_IDS:
        rule_id = _floor_rule_id(cleaned)
    if matched.severity != "critical" or rule_id != matched.rule_id:
        return matched._replace(severity="critical", rule_id=rule_id)
    return matched


def _classify_line(line: str, rules: "list[Rule]") -> "Rule | None":
    """Marker-aware classifier used by every finding walker (G01/G02).

    `_classify` stays the raw first-match primitive; this wrapper adds
    dispatcher-marker suppression so a line carried on a miss/log marker does
    not surface as a finding. Overrides run before suppression: a line matched
    by a `miss_ok` rule (operator `--severity-rules`, always miss_ok, or a
    built-in rule flagged miss_ok because it is legitimately emitted through
    Miss()/Log()) is kept regardless of its marker. Marker detection only runs
    when a non-miss_ok rule actually matched — the only case where suppression
    changes the outcome — so the common no-match line costs nothing extra."""
    matched = _classify(line, rules)
    cleaned = _clean_line(line)
    crit_marked = any(m.search(cleaned) for m in _CRITICAL_FLOOR_MARKERS)
    if matched is not None and matched.miss_ok:
        # miss_ok bypasses marker SUPPRESSION only. The critical floor still
        # applies (ROUND2 #9): a dispatcher-marked critical is never downgraded,
        # not even by an operator custom rule (every custom rule is miss_ok) or a
        # built-in miss_ok rule.
        return _apply_critical_floor(matched, cleaned) if crit_marked else matched
    if _is_suppressed_marker(cleaned):
        return None
    if matched is None:
        # Forgiving-by-default: a dispatcher-marked critical that no rule
        # matched (e.g. the caller passed a list without the generic
        # fallbacks) is still a critical finding, never silently lost. Give it
        # a line-derived id so distinct criticals get distinct KB keys.
        if crit_marked:
            return Rule(_CRITICAL_FLOOR_MARKERS[0], "critical",
                        _floor_rule_id(cleaned), False)
        return None
    # Critical severity FLOOR (REVIEW #1): a dispatcher-marked critical can
    # never be downgraded by a lower-severity rule, and a generic fallback must
    # not collapse every critical onto one rule_id.
    if crit_marked:
        return _apply_critical_floor(matched, cleaned)
    return matched


# NR-1: lines the walker line-scans must skip before classification — they are
# structure, not findings. Four shapes: a `#` comment line (ldapsearch echoes
# `# filter: ...` / `# requesting: ...`), a blank line, a BARE dispatcher severity
# marker with nothing after it, and a `=== <label> ===` section divider echoed
# into probe-output evidence. The marker anchor ends at `\s*$` so `[!] CRITICAL:
# real content` (which carries content after the colon) is NOT noise. Applied at
# the walker call sites, never inside
# `_structured_finding`, so a structured promoter can still build a finding
# whose evidence is a `#`-comment hint file.
_NOISE_COMMENT_RE = re.compile(r"^\s*#")
_NOISE_BARE_MARKER_RE = re.compile(
    r"^\s*\[!\]\s*(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)\s*$", re.I)
# Dispatcher section dividers echoed into probe-output evidence files, e.g.
# enum-activemq.sh "=== unauth GET / ===" / "=== Jolokia /list ===". They label a
# captured probe, not a detection, but the generic keyword rules match words like
# "UNAUTH" inside the label. A "=== … ===" divider is never a finding — real
# detections carry a [!!]/[+]/[-] marker. (REVIEW-020 follow-up.)
_NOISE_SECTION_DIVIDER_RE = re.compile(r"^\s*={2,}\s.*\s={2,}\s*$")


def _is_noise_line(line: str) -> bool:
    cleaned = _clean_line(line)
    return (not cleaned.strip()
            or _NOISE_COMMENT_RE.match(cleaned) is not None
            or _NOISE_BARE_MARKER_RE.match(cleaned) is not None
            or _NOISE_SECTION_DIVIDER_RE.match(cleaned) is not None)


def _load_rules(path: Path | None) -> "list[Rule]":
    custom: list = []
    if path:
        for lineno, ln in enumerate(path.read_text().splitlines(), 1):
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            try:
                obj = json.loads(ln)
                sev = obj["severity"]
                if sev not in _SEV_ORDER:
                    raise ValueError(
                        f"severity must be one of {sorted(_SEV_ORDER)}, got {sev!r}")
                # Custom operator rules keep the (pattern, severity) FILE contract;
                # here they become Rules with a stable custom id and miss_ok=True
                # so the D1.1 guard never suppresses an operator-chosen match.
                # The id is derived from the PATTERN (REVIEW #6), not the file
                # line number, so reordering/editing the rules file does not
                # churn the KB key; two rules with the same pattern collide on
                # one id, which is a real duplicate the uniqueness guard catches.
                cre = re.compile(obj["pattern"], re.I)
                custom.append(Rule(cre, sev, "custom-" + _derive_rule_id(cre), True))
            except (json.JSONDecodeError, KeyError, re.error, TypeError, ValueError) as exc:
                print(f"error: {path}:{lineno}: invalid severity rule ({exc})",
                      file=sys.stderr)
                sys.exit(2)
    # Explicit operator policy overrides defaults under first-match semantics;
    # the generic fallbacks are appended LAST so this is a self-complete rule
    # set (direct callers grade generic EXPOSED/UNAUTH/CRITICAL lines too).
    return _compose_rules(custom, _DEFAULT_RULES)


# ---------------------------------------------------- redaction
def _looks_like_ip(token: str) -> bool:
    """True if token is an IPv4/IPv6 literal (bracketed or bare) — used to keep
    hostname redaction from re-matching IPs the IP patterns already cover."""
    t = token.strip().strip("[]")
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", t):
        return True
    return ":" in t and bool(re.fullmatch(r"[0-9A-Fa-f:.]+", t))


class Redactor:
    """Maintains a stable mapping from raw target tokens to <TARGET-N>.

    Redacts IPv4, bracketed AND bare IPv6, and — when seeded via
    set_known_hosts() — the exact hostnames discovered in the scan. Hostnames
    are redacted only from the known-host set (never a broad FQDN regex) so
    URLs, product strings, and CVE identifiers in evidence text are preserved.
    """
    def __init__(self, enable: bool):
        self.enable = enable
        self._map: dict[str, str] = {}
        self._counter = 0
        self._hosts: list[str] = []

    def set_known_hosts(self, hosts) -> None:
        # Longest-first so a parent domain never partially shadows a subdomain.
        self._hosts = sorted(
            {h.strip() for h in (hosts or []) if h and not _looks_like_ip(h)},
            key=len, reverse=True,
        )

    def _target_re(self) -> re.Pattern:
        ipv4 = r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])"
        bracketed_ipv6 = r"\[[0-9A-Fa-f:.]+\]"
        # Bare IPv6 CANDIDATE — any hex run with >=2 colons (covers mid-string
        # `::` compression like fe80::dead:beef). Over-matches on purpose; each
        # hit is validated with ipaddress in _sub so MACs/time/hex strings that
        # are not real addresses are left untouched.
        bare_ipv6 = r"(?<![0-9A-Fa-f:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}(?![0-9A-Fa-f:.])"
        parts = [bracketed_ipv6, bare_ipv6, ipv4]
        if self._hosts:
            # Hostnames/domains are case-insensitive (CORP.LOCAL == corp.local).
            parts.append(r"(?i:\b(?:" + "|".join(re.escape(h) for h in self._hosts) + r")\b)")
        return re.compile("|".join(parts))

    def __call__(self, text: str) -> str:
        if not self.enable:
            return text
        host_set = {h.lower() for h in self._hosts}
        def _sub(m):
            # One token per identity regardless of case (and per IPv6 hex case).
            raw = m.group(0)
            key = raw.lower()
            # A colon-bearing, non-bracketed match is a bare-IPv6 candidate:
            # redact only if it is a real IP address or a known host, else leave
            # it verbatim (avoids mangling MACs / hex tokens the loose regex catches).
            if ":" in key and not key.startswith("["):
                try:
                    ipaddress.ip_address(key)
                except ValueError:
                    if key not in host_set:
                        return raw
            if key not in self._map:
                self._counter += 1
                self._map[key] = f"<TARGET-{self._counter}>"
            return self._map[key]
        return self._target_re().sub(_sub, text)


# ---------------------------------------------------- bulk-enum severity rules
# Patterns specific to standalones/linux/linenum-fast.sh output. Operators can extend via
# --severity-rules just like for the network rules. Each entry is
# (compiled regex, severity). First-match wins.
#
# Anchored on what linenum-fast.sh actually prints (see standalones/linux/linenum-fast.sh
# section headers — SUDO, SUID, CAPABILITIES, WRITABLE, LD_*, etc.).
_BULK_GTFOBINS = (
    "bash", "sh", "dash", "ksh", "zsh", "csh", "tcsh",
    "less", "more", "vi", "vim", "nvim", "nano", "ed", "emacs",
    "awk", "gawk", "mawk", "sed", "grep", "find", "xargs",
    "perl", "python", "python2", "python3", "ruby", "lua", "node", "nodejs", "php",
    "gdb", "strace", "ltrace", "ftrace",
    "env", "nice", "nohup", "time", "timeout", "watch",
    "mount", "umount", "fusermount",
    "nmap", "ncat", "nc", "socat",
    "ssh", "scp", "sftp", "rsync",
    "tar", "zip", "unzip", "gzip", "gunzip", "bzip2", "xz", "7z",
    "base32", "base64", "xxd", "hexdump",
    "wget", "curl", "tftp",
    "busybox",
    "make", "cmake", "msfconsole",
    "apt", "apt-get", "dpkg", "rpm", "yum", "dnf", "pip", "pip3", "gem", "npm",
    "cp", "mv", "dd", "install", "tee", "tail", "head",
    "expect", "screen", "tmux",
    "ar", "ld",
    "git", "ssh-keyscan",
)
# Build one alternation so the SUID/SGID line regex stays fast.
_GTFO_ALT = "|".join(re.escape(b) for b in _BULK_GTFOBINS)
_BULK_RULES_RAW: list = [
    # SUDO — NOPASSWD is the canonical root primitive
    (re.compile(r"NOPASSWD", re.I),                                              "critical"),
    (re.compile(r"\(ALL\s*:\s*ALL\)\s*ALL", re.I),                               "critical"),
    (re.compile(r"sudo version (1\.8\.[0-9]|1\.8\.1[0-9]|1\.8\.2[0-9]|1\.8\.31p1|1\.9\.[0-4])\b", re.I), "high"),
    # CAPABILITIES — these are root-equivalent or near-root via documented chains
    (re.compile(r"\bcap_(setuid|setgid|dac_read_search|dac_override|sys_admin|sys_ptrace|sys_module|chown|fowner|net_admin)\b\+ep", re.I), "critical"),
    (re.compile(r"\bcap_(net_raw|net_bind_service|kill|sys_rawio)\b\+ep", re.I), "high"),
    # SUID — match gtfobin binaries explicitly; non-gtfobin SUIDs are MEDIUM
    (re.compile(rf"^-rws.*\b/((?:[^/\s]+/)*)({_GTFO_ALT})\s*$", re.I | re.M),    "critical"),
    (re.compile(r"^-rws"),                                                       "medium"),
    # WRITABLE — world-writable in /etc, /usr, systemd, init
    (re.compile(r"^/(etc|usr|lib|lib64|sbin|bin)/.*\s.*\s.*\s.*world.*writable", re.I), "critical"),
    (re.compile(r"^-rw.r..rw.\s.*/etc/(passwd|shadow|sudoers|sudoers\.d)", re.I),"critical"),
    (re.compile(r"\bwritable\b.*/etc/systemd", re.I),                            "high"),
    (re.compile(r"\bwritable\b.*/etc/cron", re.I),                               "high"),
    # LD_* env in sudo env_keep
    (re.compile(r"env_keep.*LD_(PRELOAD|LIBRARY_PATH)", re.I),                   "critical"),
    # NFS exports (D1.5 — no_root_squash raised high->critical for parity with
    # _DEFAULT_RULES; no_all_squash/insecure added so a bulk NFS tree grades too).
    (re.compile(r"\bno_root_squash\b", re.I),                                    "critical"),
    (re.compile(r"\bno_all_squash\b", re.I),                                     "medium"),
    (re.compile(r"\bNFS insecure export\b", re.I),                               "low"),
    # Docker
    (re.compile(r"Privileged:\s*true", re.I),                                    "critical"),
    (re.compile(r"docker.sock", re.I),                                           "high"),
    # SSH key with no passphrase + private key location not in user dir
    (re.compile(r"^-rw-+\s.*\sid_(rsa|ed25519|ecdsa|dsa)\b"),                    "high"),
    # Cred patterns in history / files
    (re.compile(r"(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S{4,}", re.I), "high"),
    # Old kernel — Dirty Pipe (CVE-2022-0847) fixed in 5.16.11/5.15.25
    (re.compile(r"Linux\s+\S+\s+(2\.|3\.|4\.|5\.([0-9]|1[0-5])\.)", re.I),       "medium"),
    # THICK-CLIENT / WORKSTATION app enumeration (ADR-006 1d — thickclient-hunt.sh
    # markers, shared with the Windows list). Keys/creds/sessions at rest = high.
    (re.compile(r"\bTHICKCLIENT-(SSHKEY-AT-REST|SAVED-SESSION|CRED-AT-REST|CONFIG-SECRET):", re.I), "high"),
    (re.compile(r"\bTHICKCLIENT-(RDP-CREDS|VPN-PROFILE|BROWSER-LOGINDB):", re.I), "medium"),
    (re.compile(r"\bTHICKCLIENT-(KEYRING|ELECTRON|APP):", re.I),                 "low"),
]


# ---------------------------------------------------- Windows bulk-enum severity rules
# Anchored on what standalones/windows/Invoke-PrivEscEnum.ps1 actually prints (see that
# script's Section / Sub / Hit functions — formatting is stable across runs).
_BULK_RULES_WIN_RAW: list = [
    # ---- CRITICAL ---- (direct privesc primitives)
    # AlwaysInstallElevated ENABLED — msfvenom -f msi -> SYSTEM
    (re.compile(r"AlwaysInstallElevated ENABLED", re.I),                        "critical"),
    # SE* token privileges that are direct SYSTEM primitives when ENABLED.
    # Anchored on `\(ENABLED\)` (literal parens, no re.I) — Invoke-PrivEscEnum.ps1
    # always emits `(ENABLED)` upper-case for the enabled hit; the disabled
    # miss is `(disabled — can still be enabled)`. Without these anchors the
    # `.*ENABLED` regex with re.I matches the disabled-hint trailing "enabled".
    (re.compile(r"\bSe(Impersonate|AssignPrimaryToken|Debug|Tcb|CreateToken|LoadDriver)Privilege\s*\(ENABLED\)"), "critical"),
    # Service binary the current user can overwrite
    (re.compile(r"WRITABLE BINARY:", re.I),                                     "critical"),
    # AutoLogon password disclosed in registry
    (re.compile(r"DefaultPassword=", re.I),                                     "critical"),
    # Membership in fully-privileged groups (any of Domain/Enterprise/Schema
    # Admins, local Administrators, Backup/Server Operators)
    (re.compile(r"^\[\+\] Member of (Domain Admins|Enterprise Admins|Schema Admins|Administrators|Backup Operators|Server Operators|Hyper-V Administrators)", re.I | re.M), "critical"),
    # GPP cpassword surface — these files commonly contain decryptable creds
    (re.compile(r"^\[\+\] .*\\(Groups|Services|Scheduledtasks|DataSources|Printers|Drives)\.xml", re.I | re.M), "critical"),
    # Unattend / sysprep on disk — common cred-leak path
    (re.compile(r"^\[\+\] .*\\(Unattend(ed)?\.xml|sysprep\.(xml|inf)|unattend\.(xml|inf|txt))", re.I | re.M), "critical"),

    # ---- HIGH ---- (indirect privesc / needs second step)
    # Backup/restore/ownership-take privileges — read or write anything as SYSTEM-equivalent
    # Same `\(ENABLED\)` literal anchor as the CRITICAL Se* rule above.
    (re.compile(r"\bSe(Backup|Restore|TakeOwnership|ManageVolume|Security)Privilege\s*\(ENABLED\)"), "high"),
    # Unquoted service path (CRITICAL only if combined with writable dir — we'd
    # need cross-checking which the report layer doesn't do; flag HIGH so it
    # surfaces but isn't false-positive CRITICAL)
    (re.compile(r"^\[\+\] \S+ -> [A-Za-z]:\\Program Files\\.*\s.*\(StartMode=", re.I | re.M), "high"),
    # Writable PATH dir (the operator can drop a DLL planted by a system EXE)
    (re.compile(r"^\[\+\] WRITABLE: [A-Za-z]:\\", re.I | re.M),                 "high"),
    # Limited-but-privileged group memberships
    (re.compile(r"^\[\+\] Member of (Account Operators|Print Operators|DnsAdmins)", re.I | re.M), "high"),
    # Scheduled task running as SYSTEM/NETWORK SERVICE/Administrators
    (re.compile(r"^\[\+\] \[(SYSTEM|NETWORK SERVICE|.*Administrators)\] ", re.I | re.M), "high"),
    # SCCM client task sequences / credentials path (common but high-value)
    (re.compile(r"\\CCM\\Logs\\.*PasswordHash|naa[_-]?credential", re.I),       "high"),

    # ---- MEDIUM ----
    # SE* privileges that are present but disabled — operator can enable some
    # (Invoke-PrivEscEnum.ps1 prints `(disabled — can still be enabled)`)
    (re.compile(r"\bSe(Impersonate|AssignPrimaryToken|Debug|Backup|Restore|TakeOwnership)Privilege\s*\(disabled"), "medium"),
    # Lateral-movement-only group memberships
    (re.compile(r"^\[\+\] Member of (Remote Desktop Users|Remote Management Users)", re.I | re.M), "medium"),
    # Plaintext-secret patterns in user files (the script greps for these in
    # Documents / wwwroot / etc.)
    (re.compile(r"(?:password|passwd|secret|api[_-]?key|token=)\s*[=:]\s*\S{4,}", re.I), "medium"),
    # End-of-life Windows builds (Win7, Server 2008, 2008R2, 2012, 2012R2)
    (re.compile(r"OS:\s+Microsoft Windows (7|Server 2008|Server 2012)\b", re.I),"medium"),
    # THICK-CLIENT / WORKSTATION app enumeration (ADR-006 1d — Get-ThickClientEnum.ps1
    # markers, shared with the Linux list). Keys/creds/sessions at rest = high.
    (re.compile(r"\bTHICKCLIENT-(SSHKEY-AT-REST|SAVED-SESSION|CRED-AT-REST|CONFIG-SECRET):", re.I), "high"),
    (re.compile(r"\bTHICKCLIENT-(RDP-CREDS|VPN-PROFILE|BROWSER-LOGINDB):", re.I), "medium"),
    (re.compile(r"\bTHICKCLIENT-(KEYRING|ELECTRON|APP):", re.I),                 "low"),
]


# ---------------------------------------------------- AD-depth signal rules (D1.5)
# These layer on top of the default rules and apply to auto-enum.sh output
# tree files (enum-ldap.sh / enum-smb.sh / enum-kerberos.sh produce them).
# Anchored on the literal strings the D1.0-D1.4 commits emit.
_AD_DEPTH_RULES_RAW: list = [
    # --- Certipy AD CS ---
    # Certipy's "ESCN (Vulnerable)" header is the canonical hit — and our
    # ADSI-based Get-ADCSMisconfig.ps1 mirrors that format for parity.
    (re.compile(r"ESC([1-9]|1[0-6])\s*\(Vulnerable\)", re.I),                    "critical"),
    # --- Invoke-PrivEscEnum.ps1 registry/AD-depth posture (REVIEW-004) ---
    (re.compile(r"\bWSUS over HTTP:", re.I),                                     "high"),
    (re.compile(r"\bLocalAccountTokenFilterPolicy=1\b", re.I),                   "high"),
    (re.compile(r"\bWDigest UseLogonCredential=1\b", re.I),                      "medium"),
    (re.compile(r"\bSCCM client present\b", re.I),                              "medium"),
    (re.compile(r"\bms-DS-MachineAccountQuota=\d", re.I),                        "medium"),
    (re.compile(r"\bLAPS: \d+ computer object\(s\) expose\b", re.I),             "critical"),
    (re.compile(r"\bWebClient service running — coercion\b", re.I),              "high"),
    # --- BloodHound collection presence — informational HIGH (signals to the
    # operator that a graph file exists worth importing into BloodHound CE)
    (re.compile(r"^BLOODHOUND_ZIP:", re.M),                                       "high"),
    # --- GPP cpassword (Group Policy Preferences AES-known cleartext) ---
    (re.compile(r"\bcpassword\s*=\s*['\"][^'\"]+['\"]"),                          "critical"),
    (re.compile(r"GPP cpassword= in ", re.I),                                     "critical"),
    # --- LAPS readable ---
    (re.compile(r"READABLE \(LAPSv[12]", re.I),                                   "critical"),
    (re.compile(r"ENCRYPTED \(LAPSv2\)", re.I),                                   "high"),
    # --- AD delegation findings (enum-ldap.sh §6) ---
    # Match either word order — dispatcher emits "N account(s) with UNCONSTRAINED DELEGATION"
    (re.compile(r"\bUNCONSTRAINED DELEGATION\b", re.I),                            "high"),
    (re.compile(r"\bmsDS-AllowedToActOnBehalfOfOtherIdentity", re.I),             "high"),
    # --- Kerberoast / AS-REP roast bulk findings (enum-kerberos.sh §3/§4) ---
    (re.compile(r"kerberoastable hash\(es\) captured", re.I),                     "critical"),
    (re.compile(r"AS-REP-roastable hash\(es\) captured", re.I),                   "critical"),
    # --- PetitPotam coerce viability (enum-smb.sh §7) ---
    (re.compile(r"PetitPotam coerce chain available", re.I),                      "high"),
    (re.compile(r"lsarpc anonymous reachable on DC", re.I),                       "critical"),
    # --- Pre-2000 computer-account candidates ---
    (re.compile(r"^objectClass:\s*computer$", re.M),                              "low"),
    # --- PrintNightmare exploitable config ---
    (re.compile(r"PrintNightmare configuration is exploitable", re.I),            "critical"),
    # --- Test-CoercedAuth local primitives ---
    (re.compile(r"SeImpersonate \+ Spooler running.*PrintSpoofer", re.I),         "critical"),
    (re.compile(r"SeImpersonate \+ DCOM reachable.*RoguePotato", re.I),           "high"),
    # --- Named pipe writable to current user (Get-NamedPipes.ps1) ---
    # Get-NamedPipes emits via Hit(), which prepends "[+] ", so a "^"-anchored
    # pattern never matched. Match the marker anywhere on the (per-line) input.
    (re.compile(r"WRITABLE PIPE:", re.I),                                         "high"),
    # --- D2.1 Linux CVE-check outputs ---
    # pwnkit: polkit < 0.120 banner. HIGH (not critical): version-only detection
    # can't distinguish a distro backport-patched revision from a vulnerable one.
    (re.compile(r"polkit\s+\S+\s+<\s+0\.120\s+—\s+PwnKit (?:vulnerable|candidate)", re.I), "high"),
    # looney: glibc in 2.34-2.38 banner (same version-only backport caveat → HIGH).
    (re.compile(r"glibc\s+\S+\s+in vulnerable window\s+2\.34-2\.38\s+—\s+Looney", re.I), "high"),
    # overlayfs: Ubuntu HWE vulnerable range banner
    (re.compile(r"kernel\s+\S+\s+in Ubuntu HWE.*CVE-2023-0386 vulnerable", re.I),  "critical"),
    # io_uring + namespaces — HIGH-tier "user-can-reach-kernel-CVE-surface" signals
    (re.compile(r"io_uring reachable to current user\s+—\s+known CVE surface", re.I), "high"),
    (re.compile(r"unshare -rU succeeded\s+—\s+unprivileged userns creation works", re.I), "high"),
    # apt-source writable hook surface
    (re.compile(r"WRITABLE.*root runs scripts from here on apt operations", re.I),  "critical"),
    (re.compile(r"/etc/apt/sources\.list WRITABLE", re.I),                          "critical"),
]

# Patterns whose rule is legitimately emitted through a dispatcher miss/log
# marker (so _classify_line must NOT suppress a line that matches one). Seeded
# with the disabled-privilege hit (Invoke-PrivEscEnum.ps1 prints it via Miss);
# the D1.1 corpus-classification sweep (tests/test_findings_fidelity.py) is the
# authority on the full set.
_MISS_OK_PATTERNS: tuple = (
    r"\bSe(Impersonate|AssignPrimaryToken|Debug|Backup|Restore|TakeOwnership)Privilege\s*\(disabled",
)

# Build the Rule lists from the raw 2-tuple literals above, assigning a stable
# derived rule_id to each and flagging miss_ok where applicable.
_DEFAULT_RULES: "list[Rule]" = _build_rules(_DEFAULT_RULES_RAW, miss_ok_patterns=_MISS_OK_PATTERNS)
_BULK_RULES: "list[Rule]" = _build_rules(_BULK_RULES_RAW, miss_ok_patterns=_MISS_OK_PATTERNS)
_BULK_RULES_WIN: "list[Rule]" = _build_rules(_BULK_RULES_WIN_RAW, miss_ok_patterns=_MISS_OK_PATTERNS)
_AD_DEPTH_RULES: "list[Rule]" = _build_rules(_AD_DEPTH_RULES_RAW, miss_ok_patterns=_MISS_OK_PATTERNS)
# Generic last-resort fallbacks (REVIEW #1): built from the SAME pattern objects
# as the _classify_line floor markers, so their derived ids equal
# _GENERIC_FALLBACK_IDS. Every walker appends this list AFTER its specific rules
# and the AD-depth rules, so a generic can never win first-match over — and so
# can never steal the rule_id of — a specific rule. Critical fallbacks precede
# the high ones so a line matching both grades critical even before the floor.
_GENERIC_FALLBACK_RULES: "list[Rule]" = _build_rules(
    [(m, "critical") for m in _CRITICAL_FLOOR_MARKERS]
    + [(p, "high") for p in _GENERIC_HIGH_PATTERNS],
    miss_ok_patterns=_MISS_OK_PATTERNS,
)
_GENERIC_FALLBACK_RULE_IDS: frozenset = frozenset(r.rule_id for r in _GENERIC_FALLBACK_RULES)


def _compose_rules(*rule_lists) -> "list[Rule]":
    """Concatenate the given specific-rule lists and append the generic
    fallbacks LAST (REVIEW #1), so a generic can never win first-match over —
    and so can never steal the rule_id of — a specific rule, including the
    AD-depth rules. Idempotent: any generic fallback already present in the
    inputs is dropped before the single trailing copy is appended, so callers
    can compose pre-composed lists without double-appending or re-shadowing."""
    out: list = []
    for rl in rule_lists:
        out.extend(rl)
    out = [r for r in out if r.rule_id not in _GENERIC_FALLBACK_RULE_IDS]
    return out + list(_GENERIC_FALLBACK_RULES)


# ---------------------------------------------------- layout detector
def _is_bulk_enum_dir(out_dir: Path) -> bool:
    """Return True iff out_dir looks like a bulk-enum output tree.
    Heuristic: at least one direct subdir contains a `_meta.json` AND either
    a `linenum.txt` (Linux side, J) or a `winenum.txt` (Windows side, K).
    auto-enum.sh subdirs are service names containing host subdirs — they
    never contain a top-level linenum.txt/winenum.txt."""
    for sub in out_dir.iterdir():
        if not sub.is_dir() or sub.is_symlink():
            continue
        if (sub / "_meta.json").is_file():
            if (sub / "linenum.txt").is_file() or (sub / "winenum.txt").is_file():
                return True
    return False


BULK_ROOT_MARKER = "_aranum_bulk_root"


def _bulk_roots(out_dir: Path) -> "list[Path]":
    """Top-level dirs local-enum.py marked as a bulk root (S4/D5). Each holds
    the bulk layout one level down: <root>/<host>/{_meta.json, linenum|winenum}.
    A marker makes the OS roots unambiguous, so a mixed tree never mistakes
    `linux/`/`windows/` for a service directory (and vice versa)."""
    roots = []
    for sub in sorted(out_dir.iterdir()):
        if sub.is_dir() and not sub.is_symlink() and (sub / BULK_ROOT_MARKER).is_file():
            roots.append(sub)
    return roots


def _is_generated_dashboard_dir(path: Path) -> bool:
    """Detect report-dashboard.py output so regenerated dashboards do not
    ingest their own static HTML/CSS/JS as service evidence."""
    return (
        path.is_dir()
        and (path / "index.html").is_file()
        and (path / "assets" / "dashboard.css").is_file()
        and (path / "assets" / "dashboard.js").is_file()
    )


def _inventory_endpoints(out_dir: Path) -> list[dict]:
    """Return canonical endpoint records available beside a run."""
    candidates = [out_dir / "inventory.json", out_dir / "raw" / "inventory.json"]
    records: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    for path in candidates:
        if not path.is_file():
            continue
        try:
            doc = json.loads(path.read_text(errors="replace"))
        except Exception:
            continue
        for entry in doc.get("entries", []) if isinstance(doc, dict) else []:
            if not isinstance(entry, dict):
                continue
            host = str(entry.get("ip", "")).strip()
            port = str(entry.get("port", "")).strip()
            protocol = str(entry.get("proto", "")).strip().lower()
            services = entry.get("categories") or [entry.get("service", "")]
            for service in services:
                service = str(service).strip().lower()
                if not host or not port or not service:
                    continue
                key = (host, port, protocol, service)
                if key not in seen:
                    seen.add(key)
                    records.append({"host": host, "port": port, "protocol": protocol,
                                    "service": service})
        break
    # Older/evidence-only runs may lack inventory.json. Preserve their assessed
    # coverage from explicit target lists and endpoint directories.
    target_re = re.compile(r"^\[([^]]+)\]:(\d+)$|^(.+):(\d+)$")
    for target_file in out_dir.glob("_targets_*.txt"):
        service = target_file.stem.removeprefix("_targets_")
        try:
            lines = target_file.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            match = target_re.match(line.strip())
            if not match:
                continue
            host, port = ((match.group(1), match.group(2)) if match.group(1)
                          else (match.group(3), match.group(4)))
            if any(r["host"] == host and r["port"] == port and r["service"] == service
                   for r in records):
                continue
            key = (host, port, "", service)
            if key not in seen:
                seen.add(key)
                records.append({"host": host, "port": port, "protocol": "",
                                "service": service})
    for svc_dir in out_dir.iterdir():
        if (not svc_dir.is_dir() or svc_dir.name.startswith((".", "_"))
                or _is_generated_dashboard_dir(svc_dir)):
            continue
        for host_dir in svc_dir.iterdir():
            if not host_dir.is_dir():
                continue
            context_path = host_dir / "_task-context.json"
            if context_path.is_file():
                try:
                    context = json.loads(context_path.read_text(errors="replace"))
                    target = context.get("target") or {}
                    host = str(target.get("ip", "")).strip()
                    port = str(target.get("port", "")).strip()
                    protocol = str(target.get("proto", "")).strip().lower()
                except Exception:
                    host = port = protocol = ""
                if host and port and protocol in {"tcp", "udp"}:
                    key = (host, port, protocol, svc_dir.name)
                    if key not in seen:
                        seen.add(key)
                        records.append({"host": host, "port": port,
                                        "protocol": protocol, "service": svc_dir.name})
                # A task directory without a valid dispatcher-authored context
                # is not an endpoint and must not become synthetic coverage.
                continue
            name = host_dir.name
            if "_" in name and name.rsplit("_", 1)[1].isdigit():
                host, port = name.rsplit("_", 1)
            else:
                host, port = name, ""
            if any(r["host"] == host and r["port"] == port and r["service"] == svc_dir.name
                   for r in records):
                continue
            key = (host, port, "", svc_dir.name)
            if key not in seen:
                seen.add(key)
                records.append({"host": host, "port": port, "protocol": "",
                                "service": svc_dir.name})
    # D1.3 — fold a port-less record into its port-specific siblings. A bare
    # (host, "", svc) record (from a port-less target list or host dir) would
    # only ever yield host-level attribution; if any port-specific record
    # exists for the same (host, service), drop the port-less one so a line is
    # attributed to the real endpoint instead of falling back to host level.
    ported = {(r["host"], r["service"]) for r in records if r["port"]}
    records = [r for r in records
               if r["port"] or (r["host"], r["service"]) not in ported]
    return records


def _line_mentions_endpoint(line: str, host: str, port: str) -> bool:
    """Return true only for a structurally delimited endpoint mention.

    Matching known strings with ``in`` is unsafe here: ``10.0.0.1`` is a
    substring of ``10.0.0.10``.  Build address-family-aware token patterns and
    require an exact port when the line includes one.  Bare IPv6 host:port is
    supported because the inventory supplies the split unambiguously.
    """
    escaped_host = re.escape(host)
    escaped_port = re.escape(port)
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        address = None

    if isinstance(address, ipaddress.IPv6Address):
        address_chars = r"0-9A-Za-z_.:%"
        patterns = [
            rf"(?<![{address_chars}])\[{escaped_host}\]:{escaped_port}(?![{address_chars}])",
            rf"(?<![{address_chars}]){escaped_host}:{escaped_port}(?![{address_chars}])",
            rf"(?<![{address_chars}])\[{escaped_host}\](?!:\d)",
            rf"(?<![{address_chars}]){escaped_host}(?![{address_chars}]|:\d)",
        ]
        flags = re.IGNORECASE
    elif isinstance(address, ipaddress.IPv4Address):
        address_chars = r"0-9A-Za-z_.-"
        patterns = [
            rf"(?<![{address_chars}]){escaped_host}:{escaped_port}(?![{address_chars}])",
            rf"(?<![{address_chars}]){escaped_host}(?![{address_chars}]|:\d)",
        ]
        flags = 0
    else:
        # Hostnames are DNS-like tokens.  The same delimiter rule prevents a
        # known ``db1`` endpoint from matching ``db10`` or ``db1.example``.
        patterns = [
            rf"(?<![A-Za-z0-9_.-]){escaped_host}:{escaped_port}(?![A-Za-z0-9_.-])",
            rf"(?<![A-Za-z0-9_.-]){escaped_host}(?![A-Za-z0-9_.-]|:\d)",
        ]
        flags = re.IGNORECASE
    return any(re.search(pattern, line, flags) for pattern in patterns)


_SCHEME_DEFAULT_PORTS = {"http": "80", "https": "443", "ldap": "389",
                         "ldaps": "636", "ftp": "21"}
_SCHEME_URL_RE = re.compile(
    r"(?P<scheme>https?|ldaps?|ftp)://(?P<host>\[[^\]]+\]|[^/:\s?#]+)", re.I)


def _normalize_scheme_default_ports(line: str) -> str:
    """Return the line with ``scheme://host`` URLs that carry no explicit port
    rewritten to ``scheme://host:<default>`` for MATCHING ONLY (http 80,
    https 443, ldap 389, ldaps 636, ftp 21). A URL that already names a port is
    left untouched. The stored evidence text is never changed — only the string
    handed to the token matcher — so ``https://10.0.0.30`` can attribute to the
    known 443 endpoint instead of falling back to host level."""
    def repl(m: "re.Match") -> str:
        default = _SCHEME_DEFAULT_PORTS.get(m.group("scheme").lower())
        end = m.end()
        # Leave a URL that already has an explicit :port alone.
        if not default or line[end:end + 1] == ":":
            return m.group(0)
        return f"{m.group(0)}:{default}"
    return _SCHEME_URL_RE.sub(repl, line)


def _endpoint_in_text(line: str, endpoints: list[dict], service: str) -> dict | None:
    """Resolve one exact known endpoint from structured address tokens.

    Falls back to a host-level record ``{host, port="", ...}`` when the matches
    are ambiguous on port but share a single host — one known host is better
    than ``(dispatcher)`` (D1.3)."""
    match_line = _normalize_scheme_default_ports(line)
    matches: list[dict] = []
    for endpoint in endpoints:
        if endpoint["service"] != service:
            continue
        host, port = endpoint["host"], endpoint["port"]
        if _line_mentions_endpoint(match_line, host, port):
            matches.append(endpoint)
    unique = {(m["host"], m["port"], m["protocol"]): m for m in matches}
    if len(unique) == 1:
        return next(iter(unique.values()))
    if unique:
        # REVIEW #5: before falling back to a host-only record, collapse on
        # (host, port). If every match shares a single host AND port and only
        # the protocol is ambiguous (e.g. the same service seen as tcp and
        # udp), the port is NOT ambiguous — keep it. Dropping it here is what
        # lost ports to the host-level fallback.
        host_port = {(m["host"], m["port"]) for m in unique.values()}
        if len(host_port) == 1:
            host, port = next(iter(host_port))
            return {"host": host, "port": port,
                    "protocol": "", "service": service}
        hosts = {m["host"] for m in unique.values()}
        if len(hosts) == 1:
            return {"host": next(iter(hosts)), "port": "",
                    "protocol": "", "service": service}
    return None


def _refresh_finding_identity(finding: dict) -> None:
    seed = "|".join(str(finding.get(k, "")) for k in
                    ("service", "host", "port", "protocol", "severity",
                     "evidence_identity", "user", "key", "artifact_id"))
    finding["finding_id"] = f"{_FINDING_ID_PREFIX}-{hashlib.sha1(seed.encode()).hexdigest()[:14]}"


# ---------------------------------------------------- echo dedup (D1.4, G06)
_ECHO_JACCARD_MIN = 0.5
_PROSE_STOPWORDS = frozenset(
    {"at", "on", "the", "is", "to", "of", "a", "an", "via", "for", "and", "with"})
# A file whose name starts with "_" directly under a service dir is a dispatcher
# summary (``<svc>/_dispatcher.log``, ``_findings.txt``, ``_hints.txt``). A
# per-host finding lives one level deeper (``<svc>/<host>/<file>``).


def _is_dispatcher_echo(finding: dict) -> bool:
    parts = Path(str(finding.get("evidence_path", ""))).parts
    return len(parts) == 2 and parts[-1].startswith("_")


def _protected_tokens(line: str, host: str = "", port: str = "") -> frozenset:
    """Load-bearing tokens whose difference means a DIFFERENT fact: addresses,
    ports, filesystem/UNC paths, admin/hidden shares, credential pairs, and
    secret/hash blobs. Equality of this set is a hard gate for echo dedup, so
    two distinct dispatcher facts about one host never merge.

    The attributed endpoint (host, port) is folded in as a canonical token and
    the line's own copy of that address/port is removed first, so a terse
    per-host echo ("Jenkins API exposed") and its verbose dispatcher twin
    ("UNAUTH: Jenkins API exposed: http://10.0.0.20:8080") — same endpoint —
    carry the same protected set, while a different port or path still differs.
    """
    s = _clean_line(line)
    toks: set = set()
    toks.update(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s))
    toks.update(m.group(0) for m in re.finditer(
        r"(?<![:.\w])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![:.\w])", s))
    toks.update("port:" + p for p in re.findall(r":(\d{1,5})(?!\d)", s))
    toks.update("port:" + p for p in re.findall(r"\bport\s+(\d{1,5})\b", s, re.I))
    # Paths with at least one alphabetic segment (so a URL authority like
    # //10.0.0.20:8080 is not mistaken for a path).
    toks.update(re.findall(r"(?:[A-Za-z]:\\|\\\\|/)(?=[^\s]*[A-Za-z])[\w$.\\/-]+", s))
    toks.update(t.rstrip(",.;") for t in re.findall(r"\b\w+\$", s))          # IPC$, C$
    toks.update(m.group(1).lower() for m in re.finditer(                      # user:pass
        r"\b([A-Za-z][\w.-]*:[\w.$!@#%^&*+-]+)\b(?=\s+(?:auth|works|succeed|valid|login|logon|cred))",
        s, re.I))
    toks.update(re.findall(r"\b[0-9A-Fa-f]{12,}\b", s))                       # hex blobs
    toks.update(re.findall(r"\b[A-Za-z0-9+/]{20,}={0,2}\b", s))               # base64 blobs
    toks.update(t.upper() for t in re.findall(r"\bCVE-\d{4}-\d+\b", s, re.I))
    # Enumerated list items (REVIEW #2): a run of 2+ comma-separated items is a
    # load-bearing enumeration — shares, users, accounts, hashes. Folding each
    # item into the protected set makes echo dedup conservative: a multi-item
    # enumeration can only merge with a line carrying the SAME set, never with a
    # different or subset list (which would silently drop the extra items). A
    # terse single-item line has no comma run, so true verbose/terse echoes that
    # carry no list are unaffected and still collapse.
    for run_items in _ENUM_RUN_RE.findall(s):
        # The whole run is an opaque token: any membership difference changes it,
        # so a multi-value summary never merges with a subset per-host line.
        toks.add("enumrun:" + re.sub(r"\s+", " ", run_items).strip())
        for item in run_items.split(","):
            item = re.sub(r"\s+", " ", item).strip().rstrip(".;:")
            if item:
                toks.add("enum:" + item)
    norm = {t.lower() for t in toks}
    # Fold the attributed endpoint in and drop the line's own copy of it, so an
    # address-asymmetric echo pair on the same endpoint matches.
    if host:
        norm.discard(host.lower())
        norm.add("host:" + host.lower())
    if port:
        norm.discard("port:" + str(port))
        norm.add("port:" + str(port))
    return frozenset(norm)


def _prose_tokens(line: str) -> frozenset:
    """Alphabetic words only, markers/addresses/stopwords stripped — the prose
    of a finding, used by Jaccard to confirm (never to decide) an echo match."""
    s = _clean_line(line).lower()
    return frozenset(w for w in re.findall(r"[a-z]{2,}", s) if w not in _PROSE_STOPWORDS)


def _jaccard(a: frozenset, b: frozenset) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _merge_echo_pair(a: dict, b: dict) -> dict:
    """Return one finding from an echo pair: the higher-severity grading wins
    (per-host breaks a tie), the per-host evidence file stays the primary link,
    and both findings' evidence paths are unioned."""
    a_rank = (_SEV_ORDER.get(a["severity"], 9), 0 if not _is_dispatcher_echo(a) else 1)
    b_rank = (_SEV_ORDER.get(b["severity"], 9), 0 if not _is_dispatcher_echo(b) else 1)
    winner, loser = (a, b) if a_rank <= b_rank else (b, a)
    survivor = dict(winner)
    paths: list = []
    for src in (winner, loser):
        for p in src.get("evidence_paths") or ([src.get("evidence_path")] if src.get("evidence_path") else []):
            if p and p not in paths:
                paths.append(p)
    survivor["evidence_paths"] = paths
    # Prefer a per-host file as the clickable primary over a dispatcher summary.
    if _is_dispatcher_echo(survivor):
        per_host = next((p for p in paths if not Path(p).parts[-1].startswith("_")), "")
        if per_host:
            survivor["evidence_path"] = per_host
    _refresh_finding_identity(survivor)
    return survivor


def _dedup_echoes(findings: list[dict]) -> list[dict]:
    """Collapse a dispatcher summary line into the per-host finding it echoes —
    across that boundary ONLY. Hard gates: same host+service, compatible
    port/protocol, and EQUAL protected-token sets. Among the survivors, prose
    Jaccard >= _ECHO_JACCARD_MIN confirms the match and one-to-one greedy
    assignment (best prose first) prevents any fan-in/fan-out collapse. Two
    per-host lines are never merged, so SUID / share enumerations are safe."""
    groups: dict = defaultdict(lambda: {"echo": [], "host": []})
    passthrough: list = []
    for f in findings:
        host = str(f.get("host", ""))
        if host == "(dispatcher)" or not f.get("service"):
            passthrough.append(f)
            continue
        groups[(host, str(f.get("service", "")))]["echo" if _is_dispatcher_echo(f) else "host"].append(f)

    result: list = []
    for (_h, _svc), bucket in groups.items():
        echoes, hosts = bucket["echo"], bucket["host"]
        if not echoes or not hosts:
            result.extend(echoes)
            result.extend(hosts)
            continue
        host_tok = {id(hf): _protected_tokens(hf.get("line", ""), hf.get("host", ""), hf.get("port", ""))
                    for hf in hosts}
        host_prose = {id(hf): _prose_tokens(hf.get("line", "")) for hf in hosts}
        pairs: list = []
        for ef in echoes:
            et = _protected_tokens(ef.get("line", ""), ef.get("host", ""), ef.get("port", ""))
            ep = _prose_tokens(ef.get("line", ""))
            for hf in hosts:
                if not _ports_compatible(ef, hf) or not _protocols_compatible(ef, hf):
                    continue
                if et != host_tok[id(hf)]:
                    continue
                score = _jaccard(ep, host_prose[id(hf)])
                if score >= _ECHO_JACCARD_MIN:
                    pairs.append((score, ef, hf))
        pairs.sort(key=lambda t: t[0], reverse=True)
        used_echo: set = set()
        used_host: dict = {}
        merged_for: dict = {}
        for score, ef, hf in pairs:
            if id(ef) in used_echo or id(hf) in used_host:
                continue
            used_echo.add(id(ef))
            used_host[id(hf)] = True
            merged_for[id(hf)] = _merge_echo_pair(ef, hf)
        for hf in hosts:
            result.append(merged_for.get(id(hf), hf))
        for ef in echoes:
            if id(ef) not in used_echo:
                result.append(ef)
    result.extend(passthrough)
    return result


def _ports_compatible(a: dict, b: dict) -> bool:
    pa, pb = str(a.get("port", "")), str(b.get("port", ""))
    return not pa or not pb or pa == pb


def _protocols_compatible(a: dict, b: dict) -> bool:
    pa, pb = str(a.get("protocol", "")), str(b.get("protocol", ""))
    return not pa or not pb or pa == pb


def finalize_findings(out_dir: Path, findings: Iterable[dict]) -> list[dict]:
    """Attribute dispatcher evidence, preserve protocol, and deduplicate it."""
    endpoints = _inventory_endpoints(out_dir)
    kb = _load_finding_kb()
    credentialed = _credentialed_dispatchers()
    run_invocation = _stage_invocation(out_dir, "run")
    run_account_label = _stage_account_label(out_dir, "run")
    # host -> set of open ports, for the smb relay-vs-fileservice KB split.
    host_ports: dict[str, set[str]] = defaultdict(set)
    for e in endpoints:
        if e.get("host") and e.get("port"):
            host_ports[str(e["host"])].add(str(e["port"]))
    deduped: dict[tuple[str, ...], dict] = {}
    for original in findings:
        finding = dict(original)
        service = str(finding.get("service", "")).lower()
        endpoint: dict | None = None
        host = str(finding.get("host", ""))
        port = str(finding.get("port", ""))
        if service == "posture":
            # S3 — posture is host- or domain-level evidence from a collector,
            # never an endpoint line; it is not re-attributed.
            endpoint = None
        elif host == "(dispatcher)":
            endpoint = _endpoint_in_text(str(finding.get("line", "")), endpoints, service)
        else:
            possible = [e for e in endpoints if e["service"] == service and e["host"] == host
                        and (not port or e["port"] == port)]
            unique = {(e["host"], e["port"], e["protocol"]): e for e in possible}
            if len(unique) == 1:
                endpoint = next(iter(unique.values()))
            elif not endpoint:
                endpoint = _endpoint_in_text(str(finding.get("line", "")), endpoints, service)
        if endpoint:
            # REVIEW #5: never overwrite a value the finding already carries
            # with an emptier one. A host-only fallback (port="") must promote
            # the host without erasing a port the finding already resolved.
            for k, v in endpoint.items():
                if not v and finding.get(k):
                    continue
                finding[k] = v
        finding.setdefault("protocol", "")
        # D1.3 — additive scope label. A line we could not attribute keeps
        # host="(dispatcher)" and is run-scoped; the dashboard collapses these
        # into an Unattributed panel and excludes them from host tables and
        # severity KPIs. An attributed line is endpoint-scoped when it carries a
        # port, host-scoped when only the host is known.
        if finding.get("posture_scope") == "domain":
            # S3/D3.3 — one canonical finding per (domain, check); host is the
            # domain identity, so it is kept out of per-host tables.
            finding["scope"] = "domain"
        elif finding.get("host") == "(dispatcher)":
            finding["scope"] = "run"
        elif finding.get("port"):
            finding["scope"] = "endpoint"
        else:
            finding["scope"] = "host"
        finding["attribution"] = finding["scope"]
        # S2/D2.1 — additive KB keys (category / kb_id / kb_match). The smb
        # special case keys on this host's other open ports.
        _attach_kb(finding, kb, host_ports.get(str(finding.get("host", "")), set()))
        if "auth_context" not in finding:
            if service in credentialed:
                finding["auth_context"] = _auth_context(
                    run_invocation,
                    account_label=str(finding.get("user", "") or run_account_label),
                    host=str(finding.get("host", "")),
                    domain=str(run_invocation.get("domain_arg", "")),
                    dispatcher=service)
            else:
                finding["auth_context"] = None
        identity = str(finding.get("evidence_identity", ""))
        if not identity:
            identity = hashlib.sha256(str(finding.get("line", "")).encode()).hexdigest()
            finding["evidence_identity"] = identity
        finding["logical_id"] = _logical_finding_id(
            finding.get("rule_id"), identity, finding.get("host"),
            finding.get("port"), finding.get("service"),
            (finding.get("auth_context") or {}).get("account_label", ""), "")
        _refresh_finding_identity(finding)
        key = tuple(str(finding.get(k, "")) for k in
                    ("host", "port", "protocol", "service", "severity",
                     "evidence_identity", "user", "key", "artifact_id"))
        path = str(finding.get("evidence_path", ""))
        finding["evidence_paths"] = [p for p in finding.get("evidence_paths", [path]) if p]
        prior = deduped.get(key)
        if prior is None:
            deduped[key] = finding
            continue
        for evidence_path in finding["evidence_paths"]:
            if evidence_path not in prior["evidence_paths"]:
                prior["evidence_paths"].append(evidence_path)
        # Prefer endpoint-specific evidence as the primary link, while retaining
        # dispatcher stdout as secondary provenance.
        if "_dispatcher.log" in str(prior.get("evidence_path", "")) and path:
            prior["evidence_path"] = path
    # D1.4 — after exact-identity dedup, collapse dispatcher summary lines into
    # the per-host finding they echo (token-safe, one-to-one, boundary-only).
    collapsed = _dedup_echoes(list(deduped.values()))
    # S2/F4 — cross-source dedup: collapse the text-rule ESC finding and the
    # coarse class dispatcher summaries into the structured per-entity promoter
    # findings when those exist (no-op when no promoter findings are present).
    return _dedup_cross_source(collapsed)


def _coverage(out_dir: Path, findings: list[dict]) -> list[dict]:
    endpoints = _inventory_endpoints(out_dir)
    states: dict[tuple[str, str, str, str], tuple[str, str]] = {}
    queue_authoritative = False
    current_run_id = ""
    declared_queue_authority: bool | None = None
    try:
        run_state = json.loads((out_dir / "run-state.json").read_text(errors="replace"))
        current_run_id = str(run_state.get("run_id", ""))
        if isinstance(run_state.get("queue_authoritative"), bool):
            declared_queue_authority = run_state["queue_authoritative"]
    except (OSError, ValueError, TypeError):
        pass

    # Output-local state is the sole primary authority. The parent location is
    # retained only for pre-R1/external-queue compatibility and is considered
    # only when the local snapshot is absent. Never merge the two campaigns.
    local_state = out_dir / "queue.state.jsonl"
    parent_state = out_dir.parent / "queue.state.jsonl"
    state_path = local_state if local_state.is_file() else (
        parent_state if parent_state.is_file() else None)
    if state_path is not None and declared_queue_authority is not False:
        raw_lines: list[str] = []
        try:
            raw_lines = [line for line in state_path.read_text(errors="replace").splitlines()
                         if line.strip()]
            matched_current_run = False
            for line in raw_lines:
                try:
                    state = json.loads(line)
                except (ValueError, TypeError):
                    continue
                # New queue records are inseparable from the run-state snapshot
                # that published them. Legacy records remain usable only when
                # no current run ID exists to disambiguate campaigns.
                if current_run_id and str(state.get("run_id", "")) != current_run_id:
                    continue
                matched_current_run = True
                target = state.get("target") or {}
                key = (str(target.get("ip", "")), str(target.get("port", "")),
                       str(target.get("proto", "")), str(state.get("service", "")))
                if all(key):
                    status = str(state.get("status", "unassessed")).lower()
                    if status == "done":
                        status = "assessed_clean"
                    if status == "skip":
                        status = "skipped"
                    # Any incomplete task for an endpoint is authoritative:
                    # a stale success marker or evidence from another phase
                    # cannot turn an incomplete endpoint into clean coverage.
                    prior = states.get(key)
                    rank = {"failed": 4, "skipped": 3, "unassessed": 2,
                            "assessed_clean": 1, "confirmed": 1, "ok": 1}
                    if prior is None or rank.get(status, 0) > rank.get(prior[0], 0):
                        states[key] = (status, str(state.get("reason", "")))
            if declared_queue_authority is True:
                queue_authoritative = True
            elif not current_run_id:
                queue_authoritative = True
            elif not raw_lines:
                # Legacy priority-filtered queue runs published an intentionally
                # empty file before run-state carried an explicit mode marker.
                queue_authoritative = True
            elif matched_current_run:
                queue_authoritative = True
        except OSError:
            pass
    finding_keys = {(str(f.get("host", "")), str(f.get("port", "")),
                     str(f.get("protocol", "")), str(f.get("service", ""))) for f in findings}
    coverage: list[dict] = []
    for endpoint in endpoints:
        key = (endpoint["host"], endpoint["port"], endpoint["protocol"], endpoint["service"])
        queue_state = states.get(key)
        status, reason = queue_state or ("unassessed", "no execution record")
        svc_dir = out_dir / endpoint["service"]
        authoritative_incomplete = queue_state is not None and status in {"failed", "skipped", "unassessed"}
        if authoritative_incomplete:
            pass
        elif queue_authoritative and queue_state is None:
            # No selected task means no assessment.  Service-wide artifacts,
            # stale markers, and findings from a different endpoint cannot
            # grant completion outside the authoritative queue scope.
            status, reason = "unassessed", "endpoint not selected by authoritative queue"
        elif key in finding_keys:
            status, reason = "confirmed", "finding evidence recorded"
        elif queue_state is not None and status != "unassessed":
            pass
        elif (svc_dir / ".done").is_file():
            status, reason = "assessed_clean", "dispatcher completed without a matched finding"
        elif (svc_dir / ".rc").is_file():
            try:
                rc = int((svc_dir / ".rc").read_text().strip())
            except (OSError, ValueError):
                rc = -1
            status, reason = (("assessed_clean", "dispatcher rc=0") if rc == 0
                              else ("failed", f"dispatcher rc={rc}"))
        elif svc_dir.is_dir() and any(p.is_file() and p.stat().st_size for p in svc_dir.rglob("*")
                                      if p.name not in {".rc"}):
            status, reason = "assessed_clean", "evidence recorded without matched finding"
        record = {**endpoint, "status": status, "reason": reason}
        skipped: list[dict] = []
        candidates = [svc_dir / endpoint["host"] / "_skipped-checks.json"]
        for skipped_path in candidates:
            if not skipped_path.is_file():
                continue
            try:
                values = json.loads(skipped_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                continue
            if not isinstance(values, list):
                continue
            for value in values:
                if (isinstance(value, dict) and value.get("check") and value.get("reason")
                        and value not in skipped):
                    skipped.append({"check": str(value["check"]),
                                    "reason": str(value["reason"])})
        if skipped:
            record["skipped_checks"] = skipped
        if queue_authoritative:
            record["execution_authority"] = "queue"
        coverage.append(record)
    return coverage


# ---------------------------------------------------- structured AD promoters
# S2 (ST-1..4, RC-1, QT-2): the dispatchers persist STRUCTURED artifacts
# (certipy JSON, _relay_candidates.txt, kerberoast/asrep hashes, coercion probe
# result, shadow-creds hint) alongside their coarse `[!] CRITICAL:`/`[!] HIGH:`
# stdout summaries. The line-scan walker only grades the coarse summaries (and
# skips `.json` entirely, _SKIP_SCAN_SUFFIXES), so AD recall "to the class" looks
# fine while recall "to the entity" (which ESC template, which relay host, which
# SPN/user) and host attribution are poor, and shadow_creds falls through. These
# promoters read the structured artifacts directly and emit typed, per-entity
# findings through the canonical `_structured_finding` constructor so they flow
# through finalize_findings (KB attach / identity / dedup) unchanged.
#
# Each promoter: (a) reads its artifact inside the scan tree, (b) try/excepts a
# malformed/empty artifact to [] without crashing the report, and (c) passes a
# NON-comment, NON-empty `line` so S1's walker-call-site noise guard never
# applies and the finding survives.

# ESCs that are directly escalation-exploitable grade critical; the rest high.
# Unified across CA and template (plan S2, supersedes the reference impl's two
# separate per-source ESC sets).
_ADCS_CRITICAL_ESCS = frozenset({"ESC1", "ESC2", "ESC3", "ESC4", "ESC6", "ESC8", "ESC11"})

_KRB5TGS_ACCOUNT_RE = re.compile(r"\$krb5tgs\$\d+\$\*([^$*]+)", re.I)
_KRB5ASREP_USER_RE = re.compile(r"\$krb5asrep\$\d+\$([^@:$]+)", re.I)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# F5 + Review round 2 F1: _petitpotam_signal.txt is `rpcclient -U '' -N <DC>
# -c enumprinters` stdout (enum-smb.sh:155-160). Severity keys on the dispatcher's
# OWN result tokens: a positive anonymous-lsarpc reachability prints the printer
# enumeration (`flags:` / `printers:` — enum-smb.sh:159) -> HIGH; a denied probe
# prints `NT_STATUS_ACCESS_DENIED` / `NT_STATUS_LOGON_FAILURE` (enum-smb.sh:157),
# and anything else, -> INFO. The static _petitpotam_hint.txt boilerplate is
# NEVER read here, only the actual signal file.
_COERCE_POSITIVE_RE = re.compile(r"flags:|printers:", re.I)


def _adcs_severity(esc: str) -> str:
    return "critical" if esc.strip().upper() in _ADCS_CRITICAL_ESCS else "high"


def _safe_read_text(fp: Path, root: Path) -> str:
    """Read a text artifact inside the scan tree. Containment (OPSEC §9): never
    read a file that resolves outside `root` (symlink/`..` escape). Empty / absent
    / unreadable -> ""."""
    try:
        if root not in fp.resolve().parents:
            return ""
        if not fp.is_file() or fp.stat().st_size == 0:
            return ""
        return fp.read_text(errors="replace")
    except OSError:
        return ""


def _promote_adcs(out_dir: Path, service_metadata: dict) -> list[dict]:
    """ST-1 — AD CS / ESC from certipy JSON (the walker skips `.json`). One typed
    finding per CA-vuln and per vulnerable template. Real host = CA DNS name;
    template host resolved via its referenced CA where known."""
    findings: list[dict] = []
    root = out_dir.resolve()
    for jp in sorted(out_dir.glob("ldap/**/certipy_Certipy.json")):
        txt = _safe_read_text(jp, root)
        if not txt.strip():
            continue
        try:
            doc = json.loads(txt)
        except (ValueError, TypeError):
            continue
        if not isinstance(doc, dict):
            continue
        rel = str(jp.relative_to(out_dir))
        cas = doc.get("Certificate Authorities")
        ca_dns: dict[str, str] = {}
        if isinstance(cas, dict):
            for ca in cas.values():
                if isinstance(ca, dict) and ca.get("CA Name"):
                    ca_dns[str(ca["CA Name"])] = str(ca.get("DNS Name", "") or "")
        # per CA-vuln
        if isinstance(cas, dict):
            for ca in cas.values():
                if not isinstance(ca, dict):
                    continue
                name = str(ca.get("CA Name", "") or "CA")
                dns = str(ca.get("DNS Name", "") or "")
                vulns = ca.get("[!] Vulnerabilities")
                for esc, desc in (vulns.items() if isinstance(vulns, dict) else []):
                    esc_s = str(esc).strip()
                    if not re.match(r"ESC\d", esc_s, re.I):
                        continue
                    where = f" ({dns})" if dns else ""
                    line = (f"{esc_s} (Vulnerable) on AD CS CA {name}{where}: "
                            f"{str(desc)[:120]}")
                    findings.append(_structured_finding(
                        dns, "", "ldap", _adcs_severity(esc_s), line, rel,
                        service_metadata, rule_id="promoted-adcs-ca"))
        # per vulnerable template
        tpls = doc.get("Certificate Templates")
        if isinstance(tpls, dict):
            for tpl in tpls.values():
                if not isinstance(tpl, dict):
                    continue
                tname = str(tpl.get("Template Name", "") or "template")
                vulns = tpl.get("[!] Vulnerabilities")
                host = ""
                tpl_cas = tpl.get("Certificate Authorities")
                if isinstance(tpl_cas, list):
                    for cn in tpl_cas:
                        if ca_dns.get(str(cn)):
                            host = ca_dns[str(cn)]
                            break
                for esc, desc in (vulns.items() if isinstance(vulns, dict) else []):
                    esc_s = str(esc).strip()
                    if not re.match(r"ESC\d", esc_s, re.I):
                        continue
                    line = (f"{esc_s} (Vulnerable) on AD CS template {tname}: "
                            f"{str(desc)[:120]}")
                    findings.append(_structured_finding(
                        host, "", "ldap", _adcs_severity(esc_s), line, rel,
                        service_metadata, rule_id="promoted-adcs-tpl"))
    return findings


def _promote_relay(out_dir: Path, service_metadata: dict) -> list[dict]:
    """ST-2 — one HIGH per signing-disabled relay candidate IP, host = that IP
    (fixes QT-2 host attribution)."""
    findings: list[dict] = []
    root = out_dir.resolve()
    seen: set[str] = set()
    for fp in sorted(out_dir.glob("smb/_relay_candidates.txt")):
        txt = _safe_read_text(fp, root)
        if not txt.strip():
            continue
        rel = str(fp.relative_to(out_dir))
        for raw in txt.splitlines():
            ip = raw.strip()
            if not _IPV4_RE.match(ip) or ip in seen:
                continue
            seen.add(ip)
            line = f"SMB signing not required — NTLM relay target {ip}"
            findings.append(_structured_finding(
                ip, "445", "smb", "high", line, rel, service_metadata,
                protocol="tcp", rule_id="promoted-relay-candidate"))
    return findings


def _promote_coerce(out_dir: Path, service_metadata: dict) -> list[dict]:
    """coerce (QT-2 class) — severity keyed on the REAL enumprinters result in
    _petitpotam_signal.txt (enum-smb.sh:155-160): a positive anonymous-lsarpc
    probe prints the printer enumeration (`flags:`/`printers:`) -> HIGH; a denied
    probe (`NT_STATUS_ACCESS_DENIED`/`NT_STATUS_LOGON_FAILURE`), and anything else,
    -> INFO. The static _petitpotam_hint.txt boilerplate is NEVER read here."""
    findings: list[dict] = []
    root = out_dir.resolve()
    for fp in sorted(out_dir.glob("smb/_petitpotam_signal.txt")):
        txt = _safe_read_text(fp, root)
        if not txt.strip():
            continue
        rel = str(fp.relative_to(out_dir))
        body = txt.strip()
        sev = "high" if _COERCE_POSITIVE_RE.search(body) else "info"
        first = next((ln.strip() for ln in body.splitlines() if ln.strip()), body)
        line = f"Coercion probe result (PetitPotam/spoolss/lsarpc): {first[:160]}"
        findings.append(_structured_finding(
            "", "", "smb", sev, line, rel, service_metadata,
            rule_id="promoted-coerce-signal"))
    return findings


def _promote_shadow_creds(out_dir: Path, service_metadata: dict) -> list[dict]:
    """RC-1 — the only fully-missing class. The hint file is all `#`-comments, so
    emit a synthesized non-comment INFO finding framed as a viability hint
    (operator ACL confirmation required), not a confirmed finding."""
    findings: list[dict] = []
    root = out_dir.resolve()
    for fp in sorted(out_dir.glob("smb/_shadow_creds_hint.txt")):
        txt = _safe_read_text(fp, root)
        if not txt.strip():
            continue
        rel = str(fp.relative_to(out_dir))
        line = ("Shadow-credentials viability hint collected "
                "(msDS-KeyCredentialLink write path; operator ACL confirmation required)")
        findings.append(_structured_finding(
            "", "", "smb", "info", line, rel, service_metadata,
            rule_id="promoted-shadow-creds"))
    return findings


def _promote_kerberoast(out_dir: Path, service_metadata: dict) -> list[dict]:
    """ST-3 — per-SPN/account `$krb5tgs$` hashes, HIGH. Deduped by account across
    _kerberoast_hashcat.txt, ldap/impacket_spns.txt and spns_*.txt (the same hash
    set is captured in more than one artifact)."""
    findings: list[dict] = []
    root = out_dir.resolve()
    paths = sorted(set(
        list(out_dir.glob("**/_kerberoast_hashcat.txt"))
        + list(out_dir.glob("ldap/impacket_spns.txt"))
        + list(out_dir.glob("**/spns_*.txt"))))
    seen: set[str] = set()
    unparsed = 0
    unparsed_rel = ""
    for fp in paths:
        txt = _safe_read_text(fp, root)
        if not txt:
            continue
        rel = str(fp.relative_to(out_dir))
        for ln in txt.splitlines():
            if "$krb5tgs$" not in ln.lower():
                continue
            m = _KRB5TGS_ACCOUNT_RE.search(ln)
            if m and m.group(1).strip():
                acct = m.group(1).strip()
                if acct.lower() in seen:
                    continue
                seen.add(acct.lower())
                line = (f"Kerberoastable SPN account {acct}: "
                        f"$krb5tgs$ hash captured (hashcat -m 13100)")
                findings.append(_structured_finding(
                    "", "", "kerberos", "high", line, rel, service_metadata,
                    rule_id="promoted-kerberoast-spn"))
            else:
                unparsed += 1
                unparsed_rel = unparsed_rel or rel
    if not findings and unparsed:
        line = f"Kerberoastable SPN hash(es) captured: {unparsed} (hashcat -m 13100)"
        findings.append(_structured_finding(
            "", "", "kerberos", "high", line, unparsed_rel, service_metadata,
            rule_id="promoted-kerberoast-spn"))
    return findings


def _promote_asrep(out_dir: Path, service_metadata: dict) -> list[dict]:
    """ST-4 — per-user `$krb5asrep$` hashes -> HIGH, deduped by user across the
    two asrep files (hashcat + bulk). No hash anywhere but an enumerated userlist
    -> one INFO (candidates only)."""
    findings: list[dict] = []
    root = out_dir.resolve()
    seen: set[str] = set()
    unparsed = 0
    unparsed_rel = ""
    userlist_n = 0
    userlist_rel = ""
    for fp in sorted(set(out_dir.glob("**/*asrep*"))):
        if not fp.is_file():
            continue
        txt = _safe_read_text(fp, root)
        if not txt:
            continue
        rel = str(fp.relative_to(out_dir))
        file_has_hash = False
        for ln in txt.splitlines():
            if "$krb5asrep$" not in ln.lower():
                continue
            file_has_hash = True
            m = _KRB5ASREP_USER_RE.search(ln)
            if m and m.group(1).strip():
                user = m.group(1).strip()
                if user.lower() in seen:
                    continue
                seen.add(user.lower())
                line = (f"AS-REP-roastable account {user}: "
                        f"$krb5asrep$ hash captured (hashcat -m 18200)")
                findings.append(_structured_finding(
                    "", "", "kerberos", "high", line, rel, service_metadata,
                    rule_id="promoted-asrep-user"))
            else:
                unparsed += 1
                unparsed_rel = unparsed_rel or rel
        if not file_has_hash and "userlist" in fp.name.lower():
            cand = [l.strip() for l in txt.splitlines()
                    if l.strip() and not l.strip().startswith("#")]
            if len(cand) > userlist_n:
                userlist_n = len(cand)
                userlist_rel = rel
    if not findings and unparsed:
        line = f"AS-REP-roastable hash(es) captured: {unparsed} (hashcat -m 18200)"
        findings.append(_structured_finding(
            "", "", "kerberos", "high", line, unparsed_rel, service_metadata,
            rule_id="promoted-asrep-user"))
    if not findings and userlist_n:
        line = (f"AS-REP candidate users enumerated "
                f"(no pre-auth-disabled hash captured yet): {userlist_n}")
        findings.append(_structured_finding(
            "", "", "kerberos", "info", line, userlist_rel, service_metadata,
            rule_id="promoted-asrep-userlist"))
    return findings


_AD_PROMOTERS = (
    _promote_adcs, _promote_relay, _promote_coerce,
    _promote_shadow_creds, _promote_kerberoast, _promote_asrep,
)


def _promote_ad_signals(out_dir: Path, service_metadata: dict) -> Iterable[dict]:
    """Yield typed per-entity AD findings from the structured artifacts. Each
    promoter is isolated: a malformed/empty artifact yields [] and never crashes
    the report."""
    for promoter in _AD_PROMOTERS:
        try:
            yield from promoter(out_dir, service_metadata)
        except Exception:
            continue


# ---------------------------------------------------- cross-source dedup (F4)
# Map a finding to the AD class it structurally represents (promoter findings
# only — identified by the stable rule_id the promoter stamped). All of these are
# recognized as promoter findings and are ALWAYS kept; only the subset in
# _SUBSUMABLE_CLASSES participates in coarse-summary subsumption.
_PROMOTED_CLASS_BY_RULE = {
    "promoted-adcs-ca": "adcs",
    "promoted-adcs-tpl": "adcs",
    "promoted-relay-candidate": "relay",
    "promoted-kerberoast-spn": "kerberoast",
    "promoted-asrep-user": "asrep",
    "promoted-asrep-userlist": "asrep",
    # coerce + shadow_creds are recognized promoters (always kept) but are NOT
    # subsumable — their coarse dispatcher lines describe a DIFFERENT fact
    # (Review round 2, F2: `[!] HIGH: PetitPotam coerce chain available`,
    # enum-smb.sh:193, fires on DC-set + relay-candidates-present, not on the
    # probe RESULT my promoter reads), so both are kept.
    "promoted-coerce-signal": "coerce",
    "promoted-shadow-creds": "shadow",
}

# Classes whose coarse dispatcher summary may be subsumed into their structured
# per-entity findings. coerce is deliberately EXCLUDED (F2); shadow has no coarse
# summary rule.
_SUBSUMABLE_CLASSES = ("adcs", "relay", "kerberoast", "asrep")

# Line signatures of the coarse dispatcher `[!] CRITICAL:` summaries, per
# subsumable class, taken verbatim from the real dispatcher `err` emit strings
# (enum-smb.sh:144, enum-kerberos.sh:63/107, ldap Certipy summary). A non-promoter
# finding whose line matches is the coarse representation of that class (its host
# may already have been re-attributed off "(dispatcher)" by finalize, so match on
# the line, not the host). The coerce `PetitPotam coerce chain available` line is
# intentionally absent (F2).
_COARSE_CLASS_SIGNATURES = (
    ("adcs", re.compile(r"Certipy found AD CS|AD CS misconfiguration", re.I)),
    ("relay", re.compile(r"NTLM[- ]relay candidate", re.I)),
    ("kerberoast", re.compile(r"kerberoastable hash\(es\) captured", re.I)),
    ("asrep", re.compile(r"AS-REP-roastable hash\(es\) captured", re.I)),
)


def _promoted_class(finding: dict) -> "str | None":
    return _PROMOTED_CLASS_BY_RULE.get(str(finding.get("rule_id", "")))


def _coarse_class(line: str) -> "str | None":
    for cls, rx in _COARSE_CLASS_SIGNATURES:
        if rx.search(line):
            return cls
    return None


def _absorb_evidence(target: dict, dropped: dict) -> None:
    """Retain the subsumed finding's evidence path(s) as secondary provenance on
    the surviving structured finding."""
    paths = target.setdefault("evidence_paths", [])
    for p in (dropped.get("evidence_paths")
              or ([dropped.get("evidence_path")] if dropped.get("evidence_path") else [])):
        if p and p not in paths:
            paths.append(p)


def _sev_order(finding: dict) -> int:
    # Smaller == more severe. "info" (and any unknown) sorts least-severe.
    return _SEV_ORDER.get(str(finding.get("severity", "")), 9)


def _dedup_cross_source(findings: list[dict]) -> list[dict]:
    """F4 — collapse cross-source duplicates that evidence-identity dedup cannot,
    LOSSLESSLY (Review round 2, F3 + owner "never lose findings"): a coarse
    summary is subsumed ONLY when the surviving structured per-entity findings
    already carry a severity >= the summary's; otherwise the coarse summary is
    KEPT alongside them (so a CRITICAL class summary is never downgraded to the
    per-entity HIGH). This rule is applied uniformly to all four subsumable
    classes and to the ADCS text/JSON collapse.

    (A) a text-rule `ESC\\d (Vulnerable)` finding and a certipy-JSON promoter
    finding for the same ESC are the same AD CS fact (different evidence_identity,
    so never deduped upstream) — collapse to the JSON finding when that does not
    downgrade severity. (B) class subsumption for adcs/relay/kerberoast/asrep —
    the coarse `[!] CRITICAL:` dispatcher summary is collapsed into its structured
    per-entity findings under the same no-downgrade rule (summary path kept as
    secondary evidence). coerce is excluded entirely (F2). No-op when no promoter
    findings are present, so non-AD trees are untouched."""
    promoted: dict[str, list[dict]] = {c: [] for c in _SUBSUMABLE_CLASSES}
    any_promoter = False
    for f in findings:
        cls = _promoted_class(f)
        if cls is not None:
            any_promoter = True
        if cls in promoted:
            promoted[cls].append(f)
    if not any_promoter:
        return findings

    # Most-severe (smallest order) surviving promoter severity per class.
    best_order = {c: min((_sev_order(x) for x in fs), default=9)
                  for c, fs in promoted.items()}

    # (A) first promoter ADCS finding per ESC number, for the text-rule collapse.
    adcs_by_esc: dict[str, dict] = {}
    for f in promoted["adcs"]:
        m = re.search(r"ESC(\d+)", str(f.get("line", "")))
        if m:
            adcs_by_esc.setdefault(m.group(1), f)

    out: list[dict] = []
    for f in findings:
        if _promoted_class(f) is not None:
            out.append(f)                         # a promoter finding: always kept
            continue
        line = str(f.get("line", ""))
        f_order = _sev_order(f)
        # (A) text-rule ESCn (Vulnerable) collapsed into the JSON ESCn promoter —
        # only when the JSON finding is at least as severe (no downgrade).
        if promoted["adcs"]:
            m = re.search(r"ESC(\d+)\s*\(Vulnerable\)", line, re.I)
            if m and m.group(1) in adcs_by_esc:
                target = adcs_by_esc[m.group(1)]
                if _sev_order(target) <= f_order:
                    _absorb_evidence(target, f)
                    continue
                # else: would downgrade — keep the text finding too.
        # (B) coarse class summary collapsed into its per-entity findings — only
        # when a survivor is at least as severe; else keep the summary (lossless).
        cls = _coarse_class(line)
        if cls and promoted.get(cls) and best_order[cls] <= f_order:
            _absorb_evidence(promoted[cls][0], f)
            continue
        out.append(f)
    return out


# ---------------------------------------------------- walker
def walk_findings(out_dir: Path, rules, service_metadata: dict | None = None,
                  exclude: "set | None" = None) -> Iterable[dict]:
    """Yield finding dicts. Each finding has:
        host, port, service, severity, line, evidence_path plus
        structured fields for schema v2.

    `exclude` names top-level dirs to skip — the mixed-tree collector passes
    the bulk roots so they are walked by walk_findings_bulk, not mistaken for
    service directories.
    """
    if service_metadata is None:
        service_metadata = _load_service_metadata(out_dir)
    exclude = exclude or set()
    _root = out_dir.resolve()
    for svc_dir in sorted(p for p in out_dir.iterdir()
                          if p.is_dir() and not _is_generated_dashboard_dir(p)
                          and p.name not in exclude):
        service = svc_dir.name
        # Two layouts in use across the toolkit:
        #   $OUT/$service/<ip>/<file>          (most dispatchers)
        #   $OUT/$service/<ip>_<port>/<file>   (enum-jabber, enum-docker, ...)
        for host_dir in sorted(p for p in svc_dir.iterdir() if p.is_dir()):
            context_path = host_dir / "_task-context.json"
            protocol = ""
            if context_path.is_file():
                try:
                    context = json.loads(context_path.read_text(errors="replace"))
                    target = context.get("target") or {}
                    host = str(target.get("ip", "")).strip()
                    port = str(target.get("port", "")).strip()
                    protocol = str(target.get("proto", "")).strip().lower()
                except Exception:
                    continue
                if not host or not port or protocol not in {"tcp", "udp"}:
                    continue
            else:
                name = host_dir.name
                if "_" in name and name.rsplit("_", 1)[-1].isdigit():
                    host, port = name.rsplit("_", 1)
                else:
                    host, port = name, ""
            for fp in sorted(host_dir.rglob("*")):
                # Containment (OPSEC §9): never read/report a file that resolves
                # outside the scan tree — a symlink or .. inside an untrusted
                # scan dir must not leak host filesystem content into findings.
                # Resolve BEFORE stat/read so a symlink target is never touched.
                try:
                    if _root not in fp.resolve().parents:
                        continue
                except OSError:
                    continue
                if not fp.is_file() or fp.stat().st_size == 0:
                    continue
                # Only scan text-ish files. Skip structured evidence (JSON/XML/PEM):
                # these are machine-readable artifacts (nxc --jsonl, nuclei -json,
                # default-creds.json, _meta.json), not finding text — line-scanning
                # them inflates/duplicates findings against their sibling .txt and
                # makes the broad LOW banner rule fire on JSON keys. (This is what
                # the walker always claimed to do; the filter was missing.)
                if fp.suffix.lower() in _SKIP_SCAN_SUFFIXES:
                    continue
                if fp.name in _SKIP_SCAN_NAMES:
                    continue
                try:
                    text = fp.read_text(errors="replace")
                except Exception:
                    continue
                for line in text.splitlines():
                    if _is_noise_line(line):
                        continue
                    matched = _classify_line(line, rules)
                    if matched is None:
                        continue
                    yield _structured_finding(
                        host,
                        port,
                        service,
                        matched.severity,
                        line,
                        str(fp.relative_to(out_dir)),
                        service_metadata,
                        protocol,
                        rule_id=matched.rule_id,
                    )
        # Also scan top-level dispatcher output (_dispatcher.log / _findings.txt).
        # _hints.txt (operator hints/guidance) and _nmap_commands.log (command
        # journal) are runner metadata, not detections, and are skipped via
        # _SKIP_SCAN_NAMES.
        for top_fp in sorted(svc_dir.glob("_*")):
            if not top_fp.is_file():
                continue
            # Command/metadata journals (e.g. _nmap_commands.log) and structured
            # artifacts are runner provenance, not finding text — their echoed
            # commands can incidentally match a severity rule (V-FINDING-3).
            if (top_fp.name in _SKIP_SCAN_NAMES
                    or top_fp.suffix.lower() in _SKIP_SCAN_SUFFIXES):
                continue
            try:
                text = top_fp.read_text(errors="replace")
            except Exception:
                continue
            for line in text.splitlines():
                if _is_noise_line(line):
                    continue
                matched = _classify_line(line, rules)
                if matched is None:
                    continue
                yield _structured_finding(
                    "(dispatcher)",
                    "",
                    service,
                    matched.severity,
                    line,
                    str(top_fp.relative_to(out_dir)),
                    service_metadata,
                    rule_id=matched.rule_id,
                )
    # S2 — promote the dispatchers' STRUCTURED artifacts into typed per-entity
    # findings (ST-1..4, RC-1, QT-2). yield-from on the auto-enum/walk_findings
    # path so they flow through finalize_findings (KB attach / identity / dedup)
    # exactly like line-scanned findings. A pure bulk-enum tree never calls
    # walk_findings, so these never fire there.
    yield from _promote_ad_signals(out_dir, service_metadata)


# ---------------------------------------------------- bulk-enum walker
def _bulk_identity(host_dir: Path) -> tuple[dict, dict[str, str]]:
    """Load one bulk artifact's canonical endpoint identity.

    Authorized-pair directory names are opaque collision-resistant storage
    keys. They must never become reported hosts; their user/host/port/key
    identity comes only from validated metadata.
    """
    meta_path = host_dir / "_meta.json"
    try:
        obj = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot parse canonical metadata: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("canonical metadata root must be a JSON object")

    is_pair = host_dir.name.startswith("pair-")
    raw_host = obj.get("host")
    host = raw_host if isinstance(raw_host, str) and raw_host else host_dir.name
    raw_user = obj.get("user", "")
    user = raw_user if isinstance(raw_user, str) else ""
    raw_key = obj.get("key", obj.get("key_used", ""))
    key = raw_key if isinstance(raw_key, str) else ""
    raw_port = obj.get("port", obj.get("ssh_port", ""))
    artifact_id = obj.get("artifact_id", host_dir.name)
    raw_protocol = obj.get("protocol", "tcp")

    if any(ord(ch) < 32 for value in (host, user, key) for ch in value):
        raise ValueError("canonical host/user/key contains a control character")
    if raw_port == "":
        port = ""
    elif isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535:
        port = str(raw_port)
    else:
        raise ValueError("canonical port must be an integer in 1..65535")
    if not isinstance(artifact_id, str) or not artifact_id:
        raise ValueError("canonical artifact_id must be a nonempty string")
    if not isinstance(raw_protocol, str) or raw_protocol.lower() not in {"tcp", "udp"}:
        raise ValueError("canonical protocol must be tcp or udp")
    protocol = raw_protocol.lower()

    if is_pair:
        if not all((host, user, key, port)):
            raise ValueError("authorized-pair metadata requires user, host, port, and key")
        identity_bytes = json.dumps(
            [key, user, host, int(port)], ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        expected_id = "pair-" + hashlib.sha256(identity_bytes).hexdigest()
        if artifact_id != expected_id or host_dir.name != expected_id:
            raise ValueError("authorized-pair artifact_id does not match canonical identity")

    return obj, {
        "host": host,
        "port": port,
        "user": user,
        "key": key,
        "artifact_id": artifact_id,
        "protocol": protocol,
        "auth_context": _auth_context(
            obj.get("invocation", {}), account_label=user, host=host,
            domain=str(obj.get("domain", "")),
            dispatcher=str(obj.get("transport", ""))),
    }


def _with_bulk_identity(finding: dict, identity: dict) -> dict:
    finding.update({
        "user": identity["user"],
        "key": identity["key"],
        "artifact_id": identity["artifact_id"],
        "auth_context": identity.get("auth_context"),
    })
    return finding


_AUTH_OUTCOME_BY_STATUS = {
    "OK": "success",
    "AUTH_LOCKOUT": "lockout",
    "AUTH_FAIL": "failure",
    "UNREACHABLE": "error",
    "TIMEOUT": "error",
    "HOST_TIMEOUT": "error",
    "REMOTE_ERR": "error",
    "DEP_MISSING": "error",
    "COLLECTOR_ERR": "error",
}


def _auth_outcomes(out_dir: Path) -> list[dict]:
    """Derive one auth result per attempted bulk-host artifact.

    Marked mixed trees contain one or more bulk roots; a legacy/pure bulk tree
    contains the host directories directly. Malformed metadata is ignored here
    because the findings walker already emits the canonical diagnostic.
    """
    roots = _bulk_roots(out_dir) or [out_dir]
    outcomes = []
    for root in roots:
        for host_dir in sorted(
                p for p in root.iterdir() if p.is_dir() and not p.is_symlink()):
            if not (host_dir / "_meta.json").is_file():
                continue
            try:
                obj, identity = _bulk_identity(host_dir)
            except ValueError:
                continue
            auth_context = identity.get("auth_context")
            if not isinstance(auth_context, dict):
                continue
            status = str(obj.get("status", "")).upper()
            if status == "SKIPPED":
                continue
            method = auth_context.get("auth_method")
            if method in {"anonymous", "null-session"}:
                outcome = method
            else:
                outcome = _AUTH_OUTCOME_BY_STATUS.get(status)
            if outcome is None:
                continue
            outcomes.append({
                "host": identity["host"],
                "transport": str(obj.get("transport", "")),
                "outcome": outcome,
                "auth_context": auth_context,
            })
    return sorted(outcomes, key=lambda item: (
        item["host"], item["transport"],
        str(item["auth_context"].get("account_label", "")),
    ))


def walk_findings_bulk(
    out_dir: Path,
    extra_rules,
    service_metadata: dict | None = None,
    diagnostics: list[dict] | None = None,
    posture: dict | None = None,
    rel_base: Path | None = None,
) -> Iterable[dict]:
    """Walk a bulk-enum output tree. Each top-level subdir is one host. The
    host's output file selects the rule set + service label:
        linenum.txt  -> _BULK_RULES     + service='linenum'  (Linux, J)
        winenum.txt  -> _BULK_RULES_WIN + service='winenum'  (Windows, K)
    A single $OUT can hold both — report.py rolls them up into ONE per-host
    verdict table so a mixed-OS engagement gets one prioritized view.

    S3/D3.3: `POSTURE|…` lines bypass the regex rules entirely and go to the
    strict posture parser; host FAIL/WARN become findings here, everything
    else (and every domain-scope observation) lands in the `posture` sink
    (see _new_posture_sink)."""
    if service_metadata is None:
        service_metadata = _load_service_metadata(out_dir)
    if posture is None:
        posture = _new_posture_sink()
    if rel_base is None:
        rel_base = out_dir
    kb = _load_finding_kb()
    extras = list(extra_rules or [])
    # Fold in the AD-depth / CVE-signal rules so bulk (winenum/linenum) findings —
    # LAPS, ADCS/ESC, PrintNightmare, writable pipes, coercion primitives — actually
    # get graded. They were only wired into the auto-enum classifier path, so a
    # bulk-windows sweep produced ungraded (LOW-looking) AD-depth signals.
    linux_rules = _compose_rules(_BULK_RULES, _AD_DEPTH_RULES, extras)
    win_rules   = _compose_rules(_BULK_RULES_WIN, _AD_DEPTH_RULES, extras)
    for host_dir in sorted(p for p in out_dir.iterdir() if p.is_dir() and not p.is_symlink()):
        meta = host_dir / "_meta.json"
        if not meta.is_file():
            continue
        metadata_error = ""
        try:
            _meta_obj, identity = _bulk_identity(host_dir)
        except ValueError as exc:
            metadata_error = str(exc)
            _meta_obj = {}
            identity = {
                "host": "(metadata-error)",
                "port": "",
                "user": "",
                "key": "",
                "artifact_id": host_dir.name,
                "protocol": "tcp",
                "auth_context": _auth_context({}, account_label="",
                                              host="(metadata-error)"),
            }
            diagnostic = {
                "type": "invalid_bulk_metadata",
                "artifact_id": host_dir.name,
                "path": str(meta.relative_to(rel_base)),
                "error": metadata_error,
            }
            if diagnostics is not None:
                diagnostics.append(diagnostic)
            _svc = "linenum" if (host_dir / "linenum.txt").is_file() else "winenum"
            yield _with_bulk_identity(_structured_finding(
                identity["host"], identity["port"], _svc, "medium",
                f"[bulk-enum] PARTIAL: invalid canonical metadata ({metadata_error})",
                str(meta.relative_to(rel_base)), service_metadata,
                identity["protocol"]), identity)
        # ADR-006 D1a-2 integration: a host that AUTH_FAIL'd / was UNREACHABLE /
        # timed out did NOT produce clean enumeration. Without surfacing the
        # per-host status, an empty linenum.txt reads as "no findings = clean",
        # hiding a whole failed sweep. Emit a synthetic finding so the operator
        # sees the host was not (fully) enumerated.
        _status = str(_meta_obj.get("status", "")).upper()
        if _status and _status != "OK":
            _reason = str(_meta_obj.get("fail_reason", "") or _status)
            _svc = "linenum" if (host_dir / "linenum.txt").is_file() else "winenum"
            _sev = "medium" if _status in (
                "AUTH_FAIL", "UNREACHABLE", "TIMEOUT", "HOST_TIMEOUT") else "low"
            yield _with_bulk_identity(_structured_finding(
                identity["host"], identity["port"], _svc, _sev,
                f"[bulk-enum] host NOT fully enumerated — status={_status} ({_reason})",
                str(meta.relative_to(rel_base)), service_metadata,
                identity["protocol"]), identity)
        for fname, rules, svc in (
            ("linenum.txt", linux_rules, "linenum"),
            ("winenum.txt", win_rules,   "winenum"),
        ):
            evidence = host_dir / fname
            if not evidence.is_file():
                continue
            try:
                text = evidence.read_text(errors="replace")
            except Exception:
                continue
            rel = str(evidence.relative_to(rel_base))
            for line in text.splitlines():
                if "POSTURE|" in line[:16]:
                    pf = _ingest_posture_line(
                        line, identity["host"], svc, rel, posture, diagnostics,
                        service_metadata, kb, identity.get("auth_context"))
                    if pf is not None:
                        yield _with_bulk_identity(pf, identity)
                    continue
                matched = _classify_line(line, rules)
                if matched is None:
                    continue
                yield _with_bulk_identity(_structured_finding(
                    identity["host"],
                    identity["port"],
                    svc,
                    matched.severity,
                    line,
                    str(evidence.relative_to(rel_base)),
                    service_metadata,
                    identity["protocol"],
                    rule_id=matched.rule_id,
                ), identity)


# ---------------------------------------------------- host posture (S3/D3.3)
# Strict, anchored framing (D3.1): id and status are [A-Z0-9-]; the parser
# splits on the first three `|` only, so a `|` surviving inside the detail
# stays in the detail and can never inject a field.
_POSTURE_RE = re.compile(r"^POSTURE\|[A-Z0-9-]+\|(PASS|FAIL|WARN|INFO|NA|ERR)\|")
_POSTURE_STATUSES = ("PASS", "FAIL", "WARN", "INFO", "NA", "ERR")
# Determined statuses, worst first; ERR/NA are undetermined and never outrank one.
_POSTURE_DETERMINED_RANK = {"FAIL": 0, "WARN": 1, "PASS": 2, "INFO": 3}
_POSTURE_DOMAIN_TAG = re.compile(r"^domain=([a-z0-9][a-z0-9.-]*)(?:\s|$)")
_POSTURE_DETAIL_MAX = 400
_POSTURE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _new_posture_sink() -> dict:
    """Mutable accumulator the bulk walker fills:
    hosts       {host: {os, source, checks: {id: {status, detail}},
                        domain_observations: {id: {status, detail}}}}
    domain_obs  {domain: {id: [{host, status, detail, evidence_path}]}}
    domains     filled by _posture_domain_findings once the walk is consumed."""
    return {"hosts": {}, "domain_obs": {}, "domains": {}}


def _parse_posture_line(line: str) -> "tuple[str, str, str] | None":
    """(check_id, status, detail) for a well-formed POSTURE line, else None."""
    line = _clean_line(line).rstrip("\r\n").lstrip("\ufeff")
    if not _POSTURE_RE.match(line):
        return None
    _, check_id, status, detail = line.split("|", 3)
    detail = _POSTURE_CTRL_RE.sub(" ", detail).strip()[:_POSTURE_DETAIL_MAX]
    return check_id, status, detail


def _posture_severity(check: dict, status: str) -> str:
    sev = check.get("sev_fail") if status == "FAIL" else check.get("sev_warn")
    if sev in _KB_SEVERITIES:
        return str(sev)
    return "medium" if status == "FAIL" else "low"


def _posture_finding(host: str, check_id: str, status: str, detail: str, check: dict,
                     scope: str, evidence_path: str, service_metadata: dict) -> dict:
    line = f"POSTURE|{check_id}|{status}|{detail}"
    f = _structured_finding(host, "", "posture", _posture_severity(check, status), line,
                            evidence_path, service_metadata, "", rule_id=check_id)
    title = str(check.get("title") or check_id)
    f["title"] = f"{title}: {detail}"[:200] if detail else title
    f.update({
        "posture_check": check_id,
        "posture_status": status,
        "posture_detail": detail,
        "posture_scope": scope,
        "posture_os": str(check.get("os", "")),
        "posture_group": str(check.get("group", "")),
    })
    return f


def _ingest_posture_line(line: str, host: str, svc: str, evidence_path: str, sink: dict,
                         diagnostics: "list[dict] | None", service_metadata: dict,
                         kb: dict, auth_context: "dict | None" = None) -> "dict | None":
    """Parse one POSTURE line into the sink. Returns a host-scope finding for
    FAIL/WARN, else None. A malformed line, an unknown id, a repeated id on
    the same host, or a determined domain check without a `domain=` tag is
    quarantined as a `posture_quarantine` diagnostic — never a finding, never
    dropped silently."""
    def _quarantine(reason: str) -> None:
        if diagnostics is not None:
            diagnostics.append({
                "type": "posture_quarantine",
                "host": host,
                "path": evidence_path,
                "error": reason,
                "line": _POSTURE_CTRL_RE.sub(" ", _clean_line(line)).strip()[:200],
            })
        return None

    parsed = _parse_posture_line(line)
    if parsed is None:
        return _quarantine("malformed POSTURE line (fails the strict anchor)")
    check_id, status, detail = parsed
    check = kb.get("checks", {}).get(check_id)
    if not isinstance(check, dict):
        return _quarantine(f"unknown posture check id {check_id}")
    rec = sink["hosts"].setdefault(host, {
        "os": "linux" if svc == "linenum" else "windows",
        "source": evidence_path, "checks": {}, "domain_observations": {},
        "auth_context": auth_context})
    if check_id in rec["checks"] or check_id in rec["domain_observations"]:
        return _quarantine(f"duplicate posture check id {check_id} for host")
    if check.get("scope") == "domain":
        m = _POSTURE_DOMAIN_TAG.match(detail)
        if not m and status in _POSTURE_DETERMINED_RANK:
            return _quarantine(f"domain check {check_id} {status} without a domain= tag")
        rec["domain_observations"][check_id] = {"status": status, "detail": detail}
        if m:
            sink["domain_obs"].setdefault(m.group(1), {}).setdefault(check_id, []).append(
                {"host": host, "status": status, "detail": detail,
                 "evidence_path": evidence_path, "auth_context": auth_context})
        return None
    rec["checks"][check_id] = {"status": status, "detail": detail}
    if status not in ("FAIL", "WARN"):
        return None
    return _posture_finding(host, check_id, status, detail, check, "host",
                            evidence_path, service_metadata)


def _posture_canonical(observations: "list[dict]") -> "tuple[str, str, dict]":
    """Total status lattice for one (domain, check) across observers (D3.3):
    the worst determined status (FAIL > WARN > PASS > INFO) if any observer
    determined it, else ERR if any observer errored, else NA. Disagreement
    among determined statuses is recorded as a `conflict:` prefix."""
    determined = [o for o in observations if o["status"] in _POSTURE_DETERMINED_RANK]
    if determined:
        worst = min(determined, key=lambda o: _POSTURE_DETERMINED_RANK[o["status"]])
        detail = worst["detail"]
        if len({o["status"] for o in determined}) > 1:
            pairs = " ".join(f"{o['host']}={o['status']}" for o in determined)
            detail = f"conflict: {pairs}; {detail}"
        return worst["status"], detail, worst
    status = "ERR" if any(o["status"] == "ERR" for o in observations) else "NA"
    worst = next(o for o in observations if o["status"] == status) \
        if any(o["status"] == status for o in observations) else observations[0]
    return status, worst["detail"], worst


def _posture_domain_findings(sink: dict, kb: dict, service_metadata: dict) -> Iterable[dict]:
    """Roll domain observations up into `sink["domains"]` and yield one
    canonical finding per FAIL/WARN (domain, check). A generator, so chaining
    it after the walker runs it only once every host has been read."""
    checks = kb.get("checks", {})
    domains: dict = {}
    for domain in sorted(sink["domain_obs"]):
        dchecks: dict = {}
        for check_id in sorted(sink["domain_obs"][domain]):
            obs = sink["domain_obs"][domain][check_id]
            status, detail, worst = _posture_canonical(obs)
            observed = [{"host": o["host"], "status": o["status"], "detail": o["detail"]}
                        for o in obs]
            dchecks[check_id] = {"status": status, "detail": detail, "observed_from": observed}
            if status in ("FAIL", "WARN") and isinstance(checks.get(check_id), dict):
                f = _posture_finding(domain, check_id, status, detail, checks[check_id],
                                     "domain", worst["evidence_path"], service_metadata)
                f["evidence_paths"] = sorted({o["evidence_path"] for o in obs if o["evidence_path"]})
                f["observed_from"] = observed
                f.update({"user": "", "key": "", "artifact_id": ""})
                f["auth_context"] = worst.get("auth_context")
                yield f
        contexts = [o.get("auth_context") for values in sink["domain_obs"][domain].values()
                    for o in values if o.get("auth_context") is not None]
        domains[domain] = {"checks": dchecks,
                           "auth_context": contexts[0] if contexts else None}
    sink["domains"] = domains


def _posture_summary(posture: dict) -> "tuple[dict, dict]":
    """(summary.posture, summary.domains). Host counts cover host-scope checks
    only; domain checks are counted once per domain in summary.domains."""
    hosts = posture.get("hosts", {}) or {}
    counts = {s.lower(): 0 for s in _POSTURE_STATUSES}
    for rec in hosts.values():
        for c in rec.get("checks", {}).values():
            counts[c["status"].lower()] += 1
    domains = posture.get("domains", {}) or {}
    worst = {d: {cid: c["status"] for cid, c in v.get("checks", {}).items()}
             for d, v in domains.items()}
    return {"hosts": len(hosts), **counts}, {"count": len(domains), "worst_by_check": worst}


_POSTURE_IDENTITY_RE = re.compile(r"(?:^|\s)(?:domain|realm|observer)=([^\s,;|]+)", re.I)
_POSTURE_TRUSTS_RE = re.compile(r"(?:^|\s)trusts=(\S+)")


def _posture_identities(posture: "dict | None", quarantined: "list[dict]") -> "list[str]":
    """Every host/domain identity posture text can carry, for --redact seeding:
    the canonical domain keys plus each `domain=` / `realm=` / `observer=` value
    and each AD-TRUSTS partner name found in any check, observation, observer
    record, or quarantined line. Metadata hosts alone miss observers (ws01),
    Kerberos realms, and trust partners."""
    found: set[str] = set()

    def scan(text: str) -> None:
        for m in _POSTURE_IDENTITY_RE.finditer(text or ""):
            if m.group(1).lower() not in ("", "unknown"):
                found.add(m.group(1))
        for m in _POSTURE_TRUSTS_RE.finditer(text or ""):
            for item in m.group(1).split(","):
                name = item.split(":", 1)[0].strip()
                if name:
                    found.add(name)

    posture = posture or {}
    for rec in (posture.get("hosts") or {}).values():
        for section in ("checks", "domain_observations"):
            for c in (rec.get(section) or {}).values():
                scan(str(c.get("detail", "")))
    for dom, rec in (posture.get("domains") or {}).items():
        found.add(dom)
        for c in (rec.get("checks") or {}).values():
            scan(str(c.get("detail", "")))
            for o in c.get("observed_from") or []:
                scan(str(o.get("detail", "")))
    for q in quarantined:
        scan(str(q.get("line", "")))
    return sorted(found)


def _redact_auth_context(value: object, redactor: "Redactor") -> object:
    if not isinstance(value, dict):
        return value
    out = dict(value)
    for key in ("account_label", "domain", "local_host"):
        if out.get(key):
            out[key] = redactor(str(out[key]))
    inv = dict(out.get("invocation") or {})
    if inv.get("domain_arg"):
        inv["domain_arg"] = redactor(str(inv["domain_arg"]))
    out["invocation"] = inv
    return out


def _redact_posture(posture: dict, redactor: "Redactor") -> dict:

    hosts = {}
    for h, rec in (posture.get("hosts") or {}).items():
        hosts[redactor(h)] = {
            "os": rec.get("os", ""),
            "source": redactor(rec.get("source", "")),
            "checks": {cid: {"status": c["status"], "detail": redactor(c["detail"])}
                       for cid, c in rec.get("checks", {}).items()},
            "domain_observations": {cid: {"status": c["status"], "detail": redactor(c["detail"])}
                                    for cid, c in rec.get("domain_observations", {}).items()},
            "auth_context": _redact_auth_context(rec.get("auth_context"), redactor),
        }
    domains = {}
    for d, v in (posture.get("domains") or {}).items():
        domains[redactor(d)] = {"checks": {
            cid: {"status": c["status"], "detail": redactor(c["detail"]),
                  "observed_from": [{"host": redactor(o["host"]), "status": o["status"],
                                     "detail": redactor(o["detail"])}
                                    for o in c.get("observed_from", [])]}
            for cid, c in v.get("checks", {}).items()},
            "auth_context": _redact_auth_context(v.get("auth_context"), redactor)}
    return {"hosts": hosts, "domains": domains}


# ---------------------------------------------------- renderers
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _per_host_verdicts(findings: list[dict]) -> dict[str, dict]:
    """Compute per-host verdict (max severity across findings) for bulk-enum
    reports. Each host's verdict considers both linenum AND winenum findings;
    mixed-OS estates produce a single prioritized table. Returns
    {host: {verdict, n_critical, n_high, n_medium, n_low, os}}."""
    per: dict[str, dict] = {}
    for f in findings:
        if f["service"] == "posture":
            # S3 — host-scope posture counts toward the host's verdict; a
            # domain-scope canonical finding (host = domain name) does not.
            if f.get("posture_scope") != "host":
                continue
            new_os = str(f.get("posture_os") or "")
        elif f["service"] in ("linenum", "winenum"):
            new_os = "linux" if f["service"] == "linenum" else "windows"
        else:
            continue
        h = f["host"]
        if h not in per:
            per[h] = {"n_critical": 0, "n_high": 0, "n_medium": 0, "n_low": 0,
                      "verdict": "low", "os": ""}
        per[h][f"n_{f['severity']}"] += 1
        if _SEV_ORDER[f["severity"]] < _SEV_ORDER[per[h]["verdict"]]:
            per[h]["verdict"] = f["severity"]
        # Track OS — if both surfaces produced findings, label "mixed"
        if not new_os:
            continue
        if not per[h]["os"]:
            per[h]["os"] = new_os
        elif per[h]["os"] != new_os:
            per[h]["os"] = "mixed"
    return per


def _summary(findings: list[dict], out_dir: Path | None = None) -> dict:
    counts = defaultdict(int)
    by_service = defaultdict(lambda: defaultdict(int))
    hosts = set()
    services = set()
    for f in findings:
        counts[f["severity"]] += 1
        by_service[f["service"]][f["severity"]] += 1
        if f["host"] != "(dispatcher)" and f.get("scope") != "domain":
            hosts.add(f["host"])
        services.add(f["service"])
    hosts_with_findings = set(hosts)
    services_with_findings = set(services)
    coverage = _coverage(out_dir, findings) if out_dir is not None else []
    hosts.update(c["host"] for c in coverage if c.get("host"))
    services.update(c["service"] for c in coverage if c.get("service"))
    coverage_counts: dict[str, int] = defaultdict(int)
    for record in coverage:
        coverage_counts[str(record.get("status", "unassessed"))] += 1
    summary = {
        "hosts": sorted(hosts),
        "services": sorted(services),
        "hosts_assessed": sorted({c["host"] for c in coverage
                                  if c.get("status") in {"confirmed", "assessed_clean"}}),
        "hosts_with_findings": sorted(hosts_with_findings),
        "services_attempted": sorted({c["service"] for c in coverage
                                      if c.get("status") != "unassessed"}),
        "services_with_findings": sorted(services_with_findings),
        "coverage_counts": dict(coverage_counts),
        "coverage": coverage,
        "counts": dict(counts),
        "by_service": {s: dict(v) for s, v in by_service.items()},
    }
    if out_dir is not None:
        sweep = _load_sweep_summary(out_dir)
        if sweep is not None:
            summary["sweep"] = sweep
    return summary


def _load_sweep_summary(out_dir: Path) -> dict | None:
    """Read the small recursion summary defensively for report rendering."""
    path = out_dir / "sweep-summary.json"
    if not path.is_file():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict) or value.get("schema") != "sweep-summary-1":
        return None
    if (not isinstance(value.get("waves"), int) or isinstance(value["waves"], bool)
            or value["waves"] < 0):
        return None
    if (not isinstance(value.get("propagated_cred_count"), int)
            or isinstance(value["propagated_cred_count"], bool)
            or value["propagated_cred_count"] < 0):
        return None
    owned_per_wave = value.get("owned_per_wave")
    halted = value.get("lockout_halted_accounts")
    if not isinstance(owned_per_wave, list) or not isinstance(halted, list):
        return None
    for row in owned_per_wave:
        if (not isinstance(row, dict) or not isinstance(row.get("wave"), int)
                or not isinstance(row.get("hosts"), list)
                or not all(isinstance(host, str) for host in row["hosts"])):
            return None
    for account in halted:
        if (not isinstance(account, dict)
                or not isinstance(account.get("auth_scope"), str)
                or not isinstance(account.get("account"), str)):
            return None
    return value


def _md_text(s: object) -> str:
    """Flatten an untrusted value to a single safe markdown-inline fragment: no
    CR/LF (so it cannot forge a heading or section), angle brackets escaped (so
    it cannot inject raw HTML in renderers that pass HTML through). Used for
    every interpolated title / why / label / fix-text in the Top-risks section,
    where a value can originate from a matched engagement line or an override
    KB."""
    s = str(s).replace("\r", " ").replace("\n", " ")
    return s.replace("<", "&lt;").replace(">", "&gt;")


def _md_code(s: object) -> str:
    """Render a command as a backtick-safe inline code span. Picks a backtick
    fence longer than any run inside the value so a backtick in the command can
    never break out of the span; newlines are flattened."""
    s = str(s).replace("\r", " ").replace("\n", " ")
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if (s.startswith("`") or s.endswith("`")) else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _render_top_risks(findings: list[dict], kb: dict, redactor: Redactor) -> list[str]:
    """S2/D2.2 — a 'Top risks by category' section. Non-low findings are grouped
    by KB category (category `order`), then by finding class; each class shows
    Why / How to test / How to fix drawn from the rule's KB class. Classes
    without KB content (custom rules, service-default fallback) are listed by
    title with their affected hosts but no test/fix block."""
    categories = kb.get("categories", {})
    classes = kb.get("classes", {})
    risk = [f for f in findings if f.get("severity") in ("critical", "high", "medium")]
    if not risk:
        return []
    # group: category -> class_key -> {rule_id, sev, title, hosts}
    by_cat: "dict[str, dict]" = defaultdict(dict)
    for f in risk:
        cat = str(f.get("category") or "network")
        rule_id = str(f.get("rule_id", ""))
        has_cls = f.get("kb_match") == "rule" and rule_id in classes
        class_key = rule_id if has_cls else ("title:" + str(f.get("title", "")))
        slot = by_cat[cat].setdefault(class_key, {
            "rule_id": rule_id if has_cls else "",
            "sev": f.get("severity", ""),
            "title": _md_text(classes[rule_id]["title"]) if has_cls
                     else _md_text(f.get("title", "finding")),
            "hosts": set()})
        if _SEV_ORDER.get(f.get("severity", "low"), 9) < _SEV_ORDER.get(slot["sev"], 9):
            slot["sev"] = f.get("severity", "")
        host = str(f.get("host", ""))
        if host and host != "(dispatcher)":
            slot["hosts"].add(redactor(host))
    out = ["## Top risks by category", ""]
    ordered_cats = sorted(by_cat, key=lambda c: (categories.get(c, {}).get("order", 99), c))
    for cat in ordered_cats:
        title = categories.get(cat, {}).get("title", cat)
        out.append(f"### {title}")
        out.append("")
        slots = sorted(by_cat[cat].values(),
                       key=lambda s: (_SEV_ORDER.get(s["sev"], 9), s["title"].lower()))
        for s in slots:
            n = len(s["hosts"])
            affected = f" — {n} host{'s' if n != 1 else ''} affected" if n else ""
            out.append(f"#### {s['title']} ({s['sev']}){affected}")
            out.append("")
            cls = classes.get(s["rule_id"]) if s["rule_id"] else None
            if not isinstance(cls, dict):
                out.append("_No remediation guidance in the knowledge base for this class yet._")
                out.append("")
                continue
            if cls.get("why"):
                out.append(f"**Why:** {_md_text(cls['why'])}")
                out.append("")
            tests = [t for t in cls.get("test", []) if isinstance(t, dict)]
            if tests:
                out.append("**How to test:**")
                out.append("")
                for t in tests:
                    label = _md_text(str(t.get("label", "")).strip())
                    cmd = str(t.get("cmd", "")).strip()
                    out.append(f"- {label}: {_md_code(cmd)}" if cmd else f"- {label}")
                out.append("")
            fixes = [x for x in cls.get("fix", []) if isinstance(x, dict)]
            if fixes:
                out.append("**How to fix:**")
                out.append("")
                for x in fixes:
                    label = _md_text(str(x.get("label", "")).strip())
                    if x.get("cmd"):
                        out.append(f"- {label}: {_md_code(str(x['cmd']).strip())}")
                    else:
                        out.append(f"- {label}: {_md_text(str(x.get('text', '')).strip())}")
                out.append("")
            refs = [r for r in cls.get("refs", []) if isinstance(r, str)]
            if refs:
                out.append("**References:** " + ", ".join(_md_text(r) for r in refs))
                out.append("")
    return out


def render_markdown(findings: list[dict], summary: dict, run_label: str,
                    redactor: Redactor, per_host: dict | None = None) -> str:
    out = [f"# Findings report — {run_label}", ""]
    out.append(f"_Generated {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}_")
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append(f"- **Hosts**: {len(summary['hosts'])}")
    out.append(f"- **Services**: {len(summary['services'])}")
    out.append("- **Findings by severity**:")
    for sev in ("critical", "high", "medium", "low"):
        n = summary["counts"].get(sev, 0)
        out.append(f"  - {sev}: {n}")
    out.append("")

    sweep = summary.get("sweep")
    if isinstance(sweep, dict):
        out.append("## Sweep recursion")
        out.append("")
        out.append(f"- **Waves completed**: {sweep.get('waves', 0)}")
        out.append(
            f"- **Credentials propagated**: {sweep.get('propagated_cred_count', 0)}"
        )
        out.append(
            "- **Lockout-halted accounts**: "
            f"{len(sweep.get('lockout_halted_accounts', []))}"
        )
        out.append("- **Newly owned hosts by wave**:")
        for row in sweep.get("owned_per_wave", []):
            hosts = ", ".join(redactor(str(host)) for host in row.get("hosts", [])) or "none"
            out.append(f"  - wave {row.get('wave', '?')}: {hosts}")
        out.append("")

    # Per-host verdict table — bulk-enum mode only. Shown BEFORE the
    # service breakdown because for bulk-enum the operator's first question
    # is "which hosts should I focus on?".
    if per_host:
        out.append("## Per-host privesc verdict (bulk-enum)")
        out.append("")
        out.append("| Host | OS | Verdict | Critical | High | Medium | Low |")
        out.append("|---|---|---|---:|---:|---:|---:|")
        # Sort: critical hosts first, then high, etc.; alpha within tier.
        ordered = sorted(per_host.items(),
                         key=lambda kv: (_SEV_ORDER[kv[1]["verdict"]], kv[0]))
        for host, v in ordered:
            out.append(f"| {redactor(host)} | {v.get('os', '')} | **{v['verdict']}** | "
                       f"{v['n_critical']} | {v['n_high']} | {v['n_medium']} | {v['n_low']} |")
        out.append("")

    out.append("## Findings by service")
    out.append("")
    out.append("| Service | Critical | High | Medium | Low |")
    out.append("|---|---:|---:|---:|---:|")
    for svc in sorted(summary["by_service"]):
        c = summary["by_service"][svc]
        out.append(f"| {svc} | {c.get('critical',0)} | {c.get('high',0)} | {c.get('medium',0)} | {c.get('low',0)} |")
    out.append("")

    # S2/D2.2 — Top risks by category, with Why / How to test / How to fix
    # drawn from the finding knowledge base (keyed on each finding's rule_id).
    out.extend(_render_top_risks(findings, _load_finding_kb(), redactor))

    out.append("## Findings detail (CRITICAL + HIGH only)")
    out.append("")
    bucket = defaultdict(list)
    for f in findings:
        if f["severity"] in ("critical", "high"):
            bucket[f["host"]].append(f)
    for host in sorted(bucket):
        out.append(f"### {redactor(host)}")
        out.append("")
        out.append("| Service | Port | Sev | Line | Evidence |")
        out.append("|---|---|---|---|---|")
        for f in sorted(bucket[host], key=lambda x: (_SEV_ORDER[x["severity"]], x["service"])):
            line = redactor(f["line"]).replace("|", "\\|")
            out.append(f"| {f['service']} | {f['port']} | **{f['severity']}** | {line} | `{f['evidence_path']}` |")
        out.append("")
    return "\n".join(out) + "\n"


_HTML_STYLE = """
body { font-family: -apple-system, sans-serif; max-width: 1200px; margin: 2em auto; padding: 0 1em; color:#222; }
h1, h2, h3, h4 { color: #111; }
h1 { border-bottom: 2px solid #444; padding-bottom: 0.2em; }
h2 { border-bottom: 1px solid #aaa; padding-bottom: 0.1em; margin-top: 2em; }
h4 { margin: 1em 0 0.3em 0; font-size: 1.02em; }
table { border-collapse: collapse; width: 100%; margin: 0.5em 0 1em 0; font-size: 0.92em; }
th, td { border: 1px solid #ccc; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #f4f4f4; }
td.critical, td .critical { color: #c00; font-weight: 600; }
td.high, td .high { color: #d80; font-weight: 600; }
td.medium, td .medium { color: #a60; }
td.low, td .low { color: #060; }
.verdict-critical { background: #fee; }
.verdict-high { background: #ffe; }
.verdict-medium { background: #ffd; }
.verdict-low { background: #efe; }
code { background: #f4f4f4; padding: 1px 4px; border-radius: 3px; }
"""


def render_html(md_text: str) -> str:
    """Trivial Markdown -> HTML for the subset we emit. We don't pull in a
    Markdown library — operators may need to drop this on a stripped jump
    box. Supported: H1-H3, tables, lists, **bold**, `code`, paragraphs."""
    lines = md_text.splitlines()
    out = []
    in_table = False
    in_list = False
    in_para = False

    def close_para():
        nonlocal in_para
        if in_para:
            out.append("</p>"); in_para = False

    def close_list():
        nonlocal in_list
        if in_list:
            out.append("</ul>"); in_list = False

    def close_table():
        nonlocal in_table
        if in_table:
            out.append("</table>"); in_table = False

    for raw in lines:
        line = html.escape(raw)
        # Headings
        m = re.match(r"^(#{1,6}) (.+)$", line)
        if m:
            close_para(); close_list(); close_table()
            level = len(m.group(1))
            out.append(f"<h{level}>{m.group(2)}</h{level}>")
            continue
        # Table separator row
        if re.match(r"^\|[-:| ]+\|$", line):
            continue
        # Table row
        if line.startswith("|") and line.endswith("|"):
            close_para(); close_list()
            cells = [c.strip() for c in line[1:-1].split("|")]
            if not in_table:
                out.append('<table><tr>' + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr>")
                in_table = True
            else:
                out.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells) + "</tr>")
            continue
        close_table()
        # List item
        if re.match(r"^\s*-\s+", line):
            close_para()
            if not in_list:
                out.append("<ul>"); in_list = True
            txt = re.sub(r"^\s*-\s+", "", line)
            out.append(f"<li>{_inline(txt)}</li>")
            continue
        close_list()
        # Italic-emphasis line
        if line.startswith("_") and line.endswith("_") and len(line) > 2:
            close_para()
            out.append(f"<p><i>{_inline(line[1:-1])}</i></p>")
            continue
        # Blank line
        if line.strip() == "":
            close_para()
            continue
        # Paragraph
        if not in_para:
            out.append("<p>"); in_para = True
        out.append(_inline(line))
    close_para(); close_list(); close_table()

    return (f"<!doctype html><html><head><meta charset='utf-8'><title>aranum report</title>"
            f"<style>{_HTML_STYLE}</style></head><body>" + "\n".join(out) + "</body></html>")


def _inline(s: str) -> str:
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return s


# ---------------------------------------------------- main
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _to_sarif(findings: list[dict], label: str) -> dict:
    """Return SARIF 2.1.0 with KB rule metadata and endpoint locations."""
    results = []
    rule_ids: list[str] = []
    seen_rule_ids: set[str] = set()
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        rule_id = str(f.get("rule_id") or f.get("kb_id") or f.get("service") or "finding")
        if rule_id not in seen_rule_ids:
            seen_rule_ids.add(rule_id)
            rule_ids.append(rule_id)
        location = {
            "logicalLocations": [{
                "fullyQualifiedName": f"{f.get('host') or ''}:{f.get('port') or ''}",
            }],
        }
        ev = f.get("evidence_path")
        if ev:
            location["physicalLocation"] = {"artifactLocation": {"uri": str(ev)}}
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": (f.get("title") or f.get("line", "")).strip()[:400]},
            "locations": [location],
            "properties": {
                "host": f.get("host", ""), "port": f.get("port", ""),
                "severity": sev, "finding_id": f.get("finding_id", ""),
                "category": f.get("category", ""), "kb_id": f.get("kb_id", ""),
                "confidence": f.get("confidence"), "scope": f.get("scope"),
            },
        })

    kb = _load_finding_kb()
    descriptors = []
    for rule_id in rule_ids:
        entry = kb.get("classes", {}).get(rule_id)
        if not isinstance(entry, dict):
            entry = kb.get("checks", {}).get(rule_id)
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title") or rule_id)
        fixes = []
        for fix in entry.get("fix", []):
            if not isinstance(fix, dict):
                continue
            fix_label = str(fix.get("label") or "").strip()
            fix_text = str(fix.get("text") or "").strip()
            if fix_label and fix_text:
                fixes.append(f"{fix_label}: {fix_text}")
            elif fix_label or fix_text:
                fixes.append(fix_label or fix_text)
        descriptor = {
            "id": rule_id,
            "name": title,
            "shortDescription": {"text": title},
            "fullDescription": {"text": str(entry.get("why") or "")},
            "help": {"text": "\n".join(fixes)},
        }
        refs = entry.get("refs", [])
        if isinstance(refs, list) and refs:
            descriptor["helpUri"] = str(refs[0])
        descriptors.append(descriptor)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "aranum", "informationUri": "https://github.com/aradex-io/aranum",
                                "version": _tool_version(), "rules": descriptors}},
            "properties": {"label": label},
            "results": results,
        }],
    }


# ---------------------------------------------------- shared collector (D1.6)
class Collection(NamedTuple):
    """The one structured result both report.main and report-dashboard render
    from, so neither re-implements collection and they cannot diverge.

    S1 populates `findings`, `per_host`, `mode`, and `diagnostics`. `posture`
    and `domains` are filled by S3 (host posture + AD rollups); `layout` carries
    the mixed-tree sub-counts (S4/D4.4). The field list never changes — a later
    sprint constructs a Collection with a field S1 leaves `None`; consumers read
    `collection.posture or {}`. (A NamedTuple, like Rule, so the module loads
    cleanly however a test imports it.)"""
    findings: "list[dict]"
    per_host: "dict | None"
    mode: str                                        # auto-enum | bulk-enum | mixed
    layout: "dict | None" = None
    posture: "dict | None" = None
    domains: "dict | None" = None
    diagnostics: "list[dict] | None" = None


def collect(out_dir: Path, rules, service_metadata: "dict | None" = None,
            *, diagnostics: "list[dict] | None" = None) -> Collection:
    """Walk, grade, attribute, and dedup one output tree into a Collection.

    This is the single collection path. `report.main` and
    `report-dashboard.build_index` both call it; neither detects bulk layout or
    walks findings on its own."""
    diags = diagnostics if diagnostics is not None else []
    if service_metadata is None:
        service_metadata = _load_service_metadata(out_dir)

    roots = _bulk_roots(out_dir)
    if roots:
        # S4/D5 marked tree. Each root is walked one level down with evidence
        # paths rebased onto out_dir (so they keep the `<os>/<host>/…` prefix);
        # any non-root top-level dir is still a service dir. "mixed" when both
        # kinds coexist, else "bulk-enum". per_host is the unified table filtered
        # to the bulk hosts (service findings have no bulk per-host verdict).
        # Propagation cells are an append-only audit tree.  Only their single
        # owned-host copies under the marked OS roots are report evidence; if
        # the raw cell tree were treated as a service directory, failed/retried
        # cells would be double-ingested under a fake "propagation" service.
        exclude = {r.name for r in roots} | {"propagation", "rediscovery"}
        service_dirs = [p for p in out_dir.iterdir()
                        if p.is_dir() and not p.is_symlink()
                        and p.name not in exclude
                        and not _is_generated_dashboard_dir(p)]
        sink = _new_posture_sink()
        bulk_hosts: set = set()

        def _bulk_chain():
            for root in roots:
                for f in walk_findings_bulk(root, rules, service_metadata, diags,
                                            posture=sink, rel_base=out_dir):
                    bulk_hosts.add(f.get("host", ""))
                    yield f
            yield from _posture_domain_findings(sink, _load_finding_kb(), service_metadata)

        bulk_findings = list(_bulk_chain())
        service_findings = list(walk_findings(out_dir, rules, service_metadata, exclude=exclude))
        findings = finalize_findings(out_dir,
                                     itertools.chain(bulk_findings, service_findings))
        posture = {"hosts": sink["hosts"], "domains": sink["domains"]} if sink["hosts"] else None
        all_per_host = _per_host_verdicts(findings)
        per_host = {h: v for h, v in all_per_host.items() if h in bulk_hosts} or None
        mode = "mixed" if service_dirs else "bulk-enum"
        layout = {"service_findings": sum(1 for f in findings if f.get("host") not in bulk_hosts),
                  "bulk_hosts": sorted(h for h in bulk_hosts if h)}
        return Collection(findings=findings, per_host=per_host, mode=mode, layout=layout,
                          posture=posture, domains=sink["domains"] or None, diagnostics=diags)

    if _is_bulk_enum_dir(out_dir):
        sink = _new_posture_sink()
        walked = walk_findings_bulk(out_dir, rules, service_metadata, diags, posture=sink)
        # The domain generator runs only after the walk is exhausted (chain is
        # lazy), so every host's observations are in the sink before rollup.
        domain_findings = _posture_domain_findings(sink, _load_finding_kb(), service_metadata)
        findings = finalize_findings(out_dir, itertools.chain(walked, domain_findings))
        posture = {"hosts": sink["hosts"], "domains": sink["domains"]} if sink["hosts"] else None
        return Collection(findings=findings, per_host=_per_host_verdicts(findings),
                          mode="bulk-enum", posture=posture,
                          domains=sink["domains"] or None, diagnostics=diags)
    findings = finalize_findings(out_dir, walk_findings(out_dir, rules, service_metadata))
    return Collection(findings=findings, per_host=None, mode="auto-enum", diagnostics=diags)


def main() -> int:
    ap = argparse.ArgumentParser(prog=os.environ.get("ARANUM_PROG") or "report.py",
                                 description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out_dir", help="auto-enum output directory (the one passed to -o)")
    ap.add_argument("--label", default="", help="run label (default: dir name)")
    ap.add_argument("--severity-rules", help="one JSON object per line — adds custom severity rules")
    ap.add_argument("--redact", action="store_true",
                    help="replace IP addresses with <TARGET-N> for shareable output")
    ap.add_argument("--no-html", action="store_true", help="skip report.html")
    ap.add_argument("--findings-only", action="store_true",
                    help="just write findings.json (no .md or .html)")
    ap.add_argument("--sarif", action="store_true",
                    help="also write findings.sarif (SARIF 2.1.0 for CI / code-scanning)")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    if not out_dir.is_dir():
        print(_c(f"[!] not a directory: {out_dir}", "R"), file=sys.stderr)
        return 2
    run_id = _report_run_id(out_dir)
    MANIFEST.stage_begin(out_dir, "report", run_id)

    rules = _load_rules(Path(args.severity_rules) if args.severity_rules else None)
    # D1.5: layer the AD-depth rules on top of the default + operator rules.
    # _compose_rules keeps the generic fallbacks LAST (REVIEW #1) so they never
    # shadow a specific rule — including the AD-depth rules layered in here.
    rules = _compose_rules(rules, _AD_DEPTH_RULES)
    service_metadata = _load_service_metadata(out_dir)
    redactor = Redactor(args.redact)
    label = args.label or out_dir.name

    # Single shared collection path (D1.6): collect() detects layout, walks,
    # grades, attributes, and dedups into one structured result.
    report_diagnostics: list[dict] = []
    collection = collect(out_dir, rules, service_metadata, diagnostics=report_diagnostics)
    findings = collection.findings
    auth_outcomes = _auth_outcomes(out_dir)
    per_host = collection.per_host
    bulk_mode = collection.mode == "bulk-enum"
    if bulk_mode:
        print(_c("[+] bulk-enum layout detected — using linenum-fast.sh rules", "G"))

    summary = _summary(findings, out_dir)
    posture = collection.posture
    if posture:
        summary["posture"], summary["domains"] = _posture_summary(posture)
        # A host that reported only PASS/INFO posture was still assessed; it
        # must be a known host (it also seeds --redact for posture.json).
        summary["hosts"] = sorted(set(summary["hosts"]) | set(posture["hosts"]))
    # S3 — a quarantined POSTURE line is a data-quality diagnostic, not a
    # failed collection: it is reported but does not mark the run partial.
    partial_diagnostics = [d for d in report_diagnostics if d.get("type") != "posture_quarantine"]
    quarantined = [d for d in report_diagnostics if d.get("type") == "posture_quarantine"]

    # Always emit findings.json (machine-readable)
    findings_json = {
        "schema_version": _FINDINGS_SCHEMA_VERSION,
        "run_id":        run_id,
        "label":         label,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "redacted":      args.redact,
        "mode":          collection.mode,
        "summary":       summary,
        "findings":      findings,
        "kb":            _kb_subset(findings),
        "auth_outcomes": auth_outcomes,
    }
    if quarantined:
        findings_json["posture_quarantine"] = quarantined
        for diagnostic in quarantined:
            print(_c(f"[!] posture line quarantined: {diagnostic['path']}: {diagnostic['error']}",
                     "Y"), file=sys.stderr)
    if partial_diagnostics:
        findings_json["partial"] = True
        findings_json["errors"] = partial_diagnostics
        for diagnostic in partial_diagnostics:
            print(
                _c(
                    f"[!] partial report: {diagnostic['path']}: {diagnostic['error']}",
                    "R",
                ),
                file=sys.stderr,
            )
    if per_host:
        # Sort by verdict (worst first), then host name
        findings_json["per_host"] = {
            h: v for h, v in sorted(per_host.items(),
                                    key=lambda kv: (_SEV_ORDER[kv[1]["verdict"]], kv[0]))
        }
    if args.redact:
        # Seed hostname redaction from the discovered scan hosts (pre-redaction),
        # plus any domain identities the posture rollup established.
        outcome_identities = []
        for item in auth_outcomes:
            context = item.get("auth_context") or {}
            outcome_identities.extend(
                str(context.get(key, "")) for key in ("account_label", "domain", "local_host")
                if context.get(key))
        redactor.set_known_hosts(list(summary.get("hosts", []))
                                 + _posture_identities(posture, quarantined)
                                 + [str(item.get("host", "")) for item in auth_outcomes]
                                 + [str(host) for host in summary.get("sweep", {}).get(
                                     "discovered", [])]
                                 + outcome_identities)
        for f in findings_json["findings"]:
            f["host"] = redactor(f["host"])
            f["line"] = redactor(f["line"])
            f["evidence_path"] = redactor(f["evidence_path"])
            f["evidence_paths"] = [redactor(p) for p in f.get("evidence_paths", [])]
            f["title"] = redactor(f["title"])
            if "posture_detail" in f:
                f["posture_detail"] = redactor(f["posture_detail"])
            if "observed_from" in f:
                f["observed_from"] = [{"host": redactor(o["host"]), "status": o["status"],
                                       "detail": redactor(o["detail"])}
                                      for o in f["observed_from"]]
            if isinstance(f.get("auth_context"), dict):
                f["auth_context"] = _redact_auth_context(f["auth_context"], redactor)
        for item in findings_json["auth_outcomes"]:
            item["host"] = redactor(str(item["host"]))
            item["auth_context"] = _redact_auth_context(item.get("auth_context"), redactor)
        for d in quarantined:
            for k in ("host", "path"):
                d[k] = redactor(str(d.get(k, "")))
            # A quarantined line failed the contract, so its identities cannot be
            # located reliably: drop the untrusted text entirely, keep the reason.
            d["line"] = f"<redacted untrusted line: {len(str(d.get('line', '')))} chars>"
        if "domains" in findings_json["summary"]:
            findings_json["summary"]["domains"]["worst_by_check"] = {
                redactor(d): v for d, v in findings_json["summary"]["domains"]["worst_by_check"].items()}
        for field in ("hosts", "hosts_assessed", "hosts_with_findings"):
            findings_json["summary"][field] = [redactor(h) for h in summary.get(field, [])]
        for record in findings_json["summary"].get("coverage", []):
            record["host"] = redactor(str(record.get("host", "")))
        sweep_summary = findings_json["summary"].get("sweep")
        if isinstance(sweep_summary, dict):
            for field in ("owned", "discovered", "rediscovery_rejected"):
                sweep_summary[field] = [
                    redactor(str(host)) for host in sweep_summary.get(field, [])
                ]
            for row in sweep_summary.get("owned_per_wave", []):
                if isinstance(row, dict):
                    row["hosts"] = [
                        redactor(str(host)) for host in row.get("hosts", [])
                    ]
        if per_host:
            findings_json["per_host"] = {redactor(h): v for h, v in findings_json["per_host"].items()}
    (out_dir / "findings.json").write_text(json.dumps(findings_json, indent=2))
    print(_c(f"[+] findings.json written ({len(findings)} findings)", "G"))
    if posture:
        posture_out = _redact_posture(posture, redactor) if args.redact else {
            "hosts": posture["hosts"], "domains": posture["domains"]}
        posture_json = {
            "schema_version": "1",
            "run_id": run_id,
            "label": label,
            "generated_utc": findings_json["generated_utc"],
            "redacted": args.redact,
            **posture_out,
        }
        (out_dir / "posture.json").write_text(json.dumps(posture_json, indent=2))
        print(_c(f"[+] posture.json written ({len(posture['hosts'])} hosts, "
                 f"{len(posture['domains'])} domains)", "G"))

    if args.sarif:
        (out_dir / "findings.sarif").write_text(
            json.dumps(_to_sarif(findings_json["findings"], label), indent=2))
        print(_c("[+] findings.sarif written (SARIF 2.1.0)", "G"))

    result_rc = 1 if partial_diagnostics else 0
    if args.findings_only:
        MANIFEST.stage_end(out_dir, "report", result_rc,
                           status="complete" if result_rc == 0 else "partial")
        return result_rc

    md = render_markdown(findings, summary, label, redactor, per_host)
    (out_dir / "report.md").write_text(md)
    print(_c(f"[+] report.md written", "G"))

    if not args.no_html:
        (out_dir / "report.html").write_text(render_html(md))
        print(_c(f"[+] report.html written", "G"))

    MANIFEST.stage_end(out_dir, "report", result_rc,
                       status="complete" if result_rc == 0 else "partial")
    return result_rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr); sys.exit(130)

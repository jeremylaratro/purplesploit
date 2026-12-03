"""Private aranum artifacts -> bounded reads and a coded public projection.

Like the registry aranum provider, no runner text, argv, evidence, filenames,
provider IDs, or diagnostic messages cross the public boundary. IP addresses,
numeric ports and fixed codes are public; other target identities are opaque.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 16 * 1024 * 1024
MAX_ITERATIVE_FILES = 1024
MAX_ITERATIVE_BYTES = 32 * 1024 * 1024
SERVICES = frozenset("smb ldap ldaps kerberos dns http https ssh winrm rpc msrpc ftp smtp "
                     "imap pop3 nfs snmp rdp mssql mysql postgres redis docker unknown".split())
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
REASONS = frozenset({"aranum_error", "aranum_timeout", "aranum_invalid_timeout",
                     "aranum_input_required", "aranum_resource_unavailable", "aranum_not_authorized",
                     "aranum_auth_unsupported", "aranum_findings_partial"}
                    | {f"aranum_{stage}_{cause}" for stage in
                       ("auto", "report", "iterative", "iterative_report") for cause in ("exit", "timeout")}
                    | {f"aranum_{kind}_{cause}" for kind in ("findings", "inventory", "iterative")
                       for cause in ("missing", "empty", "too_large", "malformed")})


class AranumFailure(Exception):
    """Only call with a fixed code, never exception/provider text."""

    def __init__(self, code):
        super().__init__(code if code in REASONS else "aranum_error")


def read_text(path: Path, kind: str) -> str:
    if not path.is_file() or path.is_symlink():
        raise AranumFailure(f"aranum_{kind}_missing")
    size = path.stat().st_size
    if not size:
        raise AranumFailure(f"aranum_{kind}_empty")
    if size > MAX_BYTES:
        raise AranumFailure(f"aranum_{kind}_too_large")
    with path.open(encoding="utf-8") as stream:
        text = stream.read(MAX_BYTES + 1)
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise AranumFailure(f"aranum_{kind}_too_large")
    if not text.strip():
        raise AranumFailure(f"aranum_{kind}_empty")
    return text


def read_json(path: Path, kind: str):
    try:
        return json.loads(read_text(path, kind))
    except (ValueError, UnicodeError, RecursionError):
        raise AranumFailure(f"aranum_{kind}_malformed") from None


def read_findings(path: Path) -> list[dict]:
    doc = read_json(path, "findings")
    if isinstance(doc, dict) and doc.get("partial") is True:
        raise AranumFailure("aranum_findings_partial")
    rows = doc.get("findings") if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        raise AranumFailure("aranum_findings_malformed")
    for row in rows:
        if (not isinstance(row, dict) or not row
                or not any(row.get(k) for k in ("host", "rule_id", "line"))
                or any(not isinstance(row[k], str) for k in (
                    "host", "service", "severity", "rule_id", "line", "category") if k in row)
                or ("port" in row and (isinstance(row["port"], bool)
                                      or not isinstance(row["port"], (str, int))))):
            raise AranumFailure("aranum_findings_malformed")
    return rows


def read_inventory(path: Path) -> dict:
    doc = read_json(path, "inventory")
    if (not isinstance(doc, dict) or not isinstance(doc.get("entries"), list)
            or not isinstance(doc.get("hosts", []), list)
            or any(not isinstance(row, dict) for row in doc["entries"] + doc.get("hosts", []))):
        raise AranumFailure("aranum_inventory_malformed")
    for row in doc["entries"] + doc.get("hosts", []):
        if (not isinstance(row.get("ip"), str) or not row["ip"]
                or any(not isinstance(row[k], str) for k in ("service", "proto") if k in row)
                or ("port" in row and port(row["port"]) is None)):
            raise AranumFailure("aranum_inventory_malformed")
    return doc


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode()).hexdigest()[:24]


def target(raw, config) -> str:
    if not isinstance(raw, str) or not raw or raw == "(dispatcher)":
        return "unattributed"
    secrets = (config.password, config.nt_hash, config.aes_key)
    if "%" not in raw and not any(secret and secret in raw for secret in secrets):
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            pass
    return "unattributed"


def host_key(raw) -> str:
    if not isinstance(raw, str) or not raw or raw == "(dispatcher)":
        return ""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return raw.casefold().rstrip(".")


def port(raw) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, (str, int)):
        return None
    try:
        value = int(raw)
        return value if 0 < value < 65536 else None
    except ValueError:
        return None


def entity_key(entity) -> str:
    # Host fields repeat the finding's host; entity selectors distinguish two
    # SPNs/templates/shares on that same host. This key stays PRIVATE; even a
    # digest of a provider-emitted password could serve as a password verifier.
    return json.dumps({k: v for k, v in entity.items() if k not in {"host", "ca_host"}},
                      sort_keys=True, separators=(",", ":"))


def section(findings, inventory, native, config, *, status="complete", reason="aranum_complete"):
    if status != "complete" and (not isinstance(reason, str) or reason not in REASONS):
        reason = "aranum_error"
    result = {"label": "aranum enumeration", "status": status, "reason": reason,
              "hosts": [], "services": [], "findings": [], "duplicates": 0}
    if status != "complete":
        return result
    raw_hosts = [row.get("ip") for row in inventory.get("hosts", []) + inventory.get("entries", [])]
    raw_hosts += [f.host for f in findings] + [v.host for v in native]
    opaque = sorted({host_key(h) for h in raw_hosts
                     if host_key(h) and target(h, config) == "unattributed"})
    labels = {key: f"host-{i:04d}" for i, key in enumerate(opaque, 1)}

    def public_target(raw):
        public = target(raw, config)
        return labels.get(host_key(raw), public) if public == "unattributed" else public

    hosts, services, unique = {}, {}, {}
    for row in inventory.get("hosts", []) + inventory.get("entries", []):
        host = public_target(row.get("ip"))
        if host == "unattributed":
            continue
        hosts[host] = {"host": host, "source": "aranum"}
        p = port(row.get("port"))
        if p is not None:
            svc = row.get("service")
            svc = svc if svc in SERVICES else "unknown"
            proto = row.get("proto") if row.get("proto") in {"tcp", "udp"} else "unknown"
            key = (host, p, proto)
            old = services.get(key)
            if old is None or (svc == "unknown", svc) < (old["service"] == "unknown", old["service"]):
                services[key] = {"host": host, "port": p, "protocol": proto,
                                 "service": svc, "source": "aranum"}
    native_keys = {(host_key(v.host), v.technique, entity_key(v.entity))
                   for v in native if v.viable and not v.unknown}
    for finding in findings:
        host = public_target(finding.host)
        entity = entity_key(finding.entity)
        if (host_key(finding.host), finding.technique, entity) in native_keys:
            result["duplicates"] += 1
            continue
        code = finding.technique or {
            "recursive-smb-listing": "recursive_smb_listing",
            "http-source-product": "http_source_product",
        }.get(finding.rule_id, "aranum_observation")
        svc = finding.service if finding.service in SERVICES else "unknown"
        proto = finding.source.get("protocol")
        proto = proto if isinstance(proto, str) and proto in {"tcp", "udp"} else "unknown"
        # The discriminator is PRIVATE. Public IDs use coded metadata + an
        # ordinal, never a hash of provider text/credentials/entity selectors.
        base = (host, port(finding.port), svc, code, proto)
        key = (base, entity, "" if finding.technique else finding.line)
        if key in unique:
            result["duplicates"] += 1
            rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            if rank.get(finding.severity, 0) > rank[unique[key]["severity"]]:
                unique[key]["severity"] = finding.severity
            continue
        unique[key] = {"host": host, "port": port(finding.port), "service": svc,
                       "code": code, "severity": finding.severity if finding.severity in SEVERITIES else "info",
                       "source": "aranum"}
        if host != "unattributed":
            hosts[host] = {"host": host, "source": "aranum"}
    result["hosts"] = [hosts[k] for k in sorted(hosts)]
    result["services"] = [services[k] for k in sorted(services)]
    # JSON ordering avoids comparing None and int ports. Each identity ordinal
    # is stable under input reordering and independent of private run paths.
    for index, key in enumerate(sorted(unique, key=lambda k: json.dumps(k)), 1):
        result["findings"].append({"id": "aranum-" + digest((key[0], index)), **unique[key]})
    return result


def iterative_report_tree(iterative: Path, view: Path, inventory: dict) -> list[dict]:
    """Adapt flat iterative SMB output to the vendored report walker's layout.

    Multi-host nxc output stays dispatcher-scoped; report.py attributes it from
    inventory. Only a genuine smbclient success trailer adds a listing record;
    empty/error-only files never imply successful recursion or a vulnerability.
    All copied bytes and report.py output remain private.
    """
    view.mkdir(mode=0o700)
    (view / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
    smb = view / "smb"
    smb.mkdir()
    total_bytes = total_files = 0

    def bounded_text(path):
        nonlocal total_bytes, total_files
        total_files += 1
        if total_files > MAX_ITERATIVE_FILES:
            raise AranumFailure("aranum_iterative_too_large")
        text = read_text(path, "iterative")
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > MAX_ITERATIVE_BYTES:
            raise AranumFailure("aranum_iterative_too_large")
        return text

    dispatcher = []
    for name in ("nxc_shares_users.txt", "nxc_rid_brute.txt", "nxc_spider_plus.txt"):
        path = iterative / "smb" / name
        if path.is_file() and path.stat().st_size:
            dispatcher.append(bounded_text(path))
    (smb / "_findings.txt").write_text("\n".join(dispatcher), encoding="utf-8")
    extra = []
    ips = set()
    for row in inventory["entries"]:
        ip = row.get("ip", "")
        if not isinstance(ip, str) or "%" in ip:
            continue  # scoped IPv6 suffixes are untrusted names, never paths
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        ips.add(ip)
    for count, path in enumerate((iterative / "smb").glob("*_recursive_ls.txt"), 1):
        if count > MAX_ITERATIVE_FILES:
            raise AranumFailure("aranum_iterative_too_large")
        ip = path.name.partition("_")[0]
        if ip not in ips or not path.stat().st_size:
            continue
        text = bounded_text(path)
        host_dir = smb / ip
        host_dir.mkdir(exist_ok=True)
        (host_dir / path.name).write_text(text, encoding="utf-8")
        if re.search(r"^\s*\d+ blocks of size \d+\. \d+ blocks available\s*$", text, re.M):
            extra.append({"host": ip, "service": "smb", "severity": "info",
                          "rule_id": "recursive-smb-listing", "line": "recursive SMB listing observed"})
    products = iterative / "http" / "source_products.tsv"
    if products.is_file() and products.stat().st_size:
        for line in bounded_text(products).splitlines():
            fields = line.split("\t")
            if len(fields) != 3:
                continue
            try:
                url = urlsplit(fields[0])
                if url.scheme not in {"http", "https"} or url.hostname not in ips or url.username:
                    continue
                p = url.port or (443 if url.scheme == "https" else 80)
            except ValueError:
                continue
            # This is an observed fingerprint, not proof of a vulnerability.
            # The product text only contributes to the opaque finding identity.
            extra.append({"host": url.hostname, "port": p, "service": url.scheme,
                          "severity": "info", "rule_id": "http-source-product", "line": fields[1]})
    return extra

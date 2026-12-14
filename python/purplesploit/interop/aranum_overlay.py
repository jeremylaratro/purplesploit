"""aranum network-enum -> AD graph host/service overlay (design G3; diff review HIGH 5).

`import_aranum_bundle` yields observations/findings but NO graph nodes, so aranum's view
of a Windows/AD host never reaches the attack graph. This overlay attaches aranum service
observations to the *canonical* computer (via `IdentityIndex`, joining the BloodHound/
ldapdomaindump principal) and derives the host/service facts the S2 relay/ADCS/coercion
predicates need: SMB signing, LDAP/LDAPS channel binding, ADCS HTTP web enrollment (ESC8),
MSSQL, Kerberos, WebClient/coercion reachability.

Facts are derived from the observation's merged view -- aranum keeps the original record
(with ``state`` and tool fields) under ``raw`` and the resolved hostname/URL under
``attributes.subject`` -- and are gated on an OPEN port: a closed/unknown service never
produces a positive fact. A fact aranum did not collect stays ``unknown`` (never "safe").
All stored attribute values are redacted (design F9).
"""
from __future__ import annotations

import ipaddress
from typing import Any, Optional

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from .ad_identity import IdentityIndex, normalize_fqdn
from .ad_redaction import redact

_SMB_PORTS = {445, 139}
_LDAP_PORTS = {389, 3268}
_LDAPS_PORTS = {636, 3269}
_MSSQL_PORTS = {1433}
_KERBEROS_PORTS = {88}


def _is_ip(value: Optional[str]) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _obs_dict(item: Any) -> dict:
    return item.to_dict() if hasattr(item, "to_dict") else dict(item)


def _combined(obs: dict) -> dict:
    """Merge raw (original record incl. state/signing) + attributes + subject.
    raw takes precedence for tool fields; subject supplies hostname/url."""
    raw = obs.get("raw") if isinstance(obs.get("raw"), dict) else {}
    attrs = obs.get("attributes") if isinstance(obs.get("attributes"), dict) else {}
    subject = attrs.get("subject") if isinstance(attrs.get("subject"), dict) else {}
    merged = {}
    merged.update(attrs)
    merged.update({k: v for k, v in subject.items() if v is not None})
    merged.update({k: v for k, v in raw.items() if v is not None})
    return merged


def _host_identity(obs: dict, merged: dict) -> tuple[Optional[str], Optional[str]]:
    target = obs.get("target") or merged.get("ip") or merged.get("host")
    fqdn = (merged.get("hostname")
            or (target if (isinstance(target, str) and not _is_ip(target) and "." in target) else None))
    ip = target if _is_ip(target) else (merged.get("ip") if _is_ip(merged.get("ip")) else None)
    return normalize_fqdn(fqdn), (str(ip) if ip else None)


def _fact(value: Any, *, source="aranum", confidence="observed") -> dict:
    return {"value": value, "source": source, "confidence": confidence}


def _derive_open_service_facts(props: dict, *, port, service, merged) -> None:
    """Set AD-relevant facts for an OPEN service; absent data stays 'unknown'."""
    svc = (service or "").lower()

    def setfact(key, value, conf="observed"):
        cur = props.get(key)
        if isinstance(cur, dict) and cur.get("value") not in (None, "unknown"):
            return  # never downgrade an observed positive
        props[key] = _fact(value, confidence=conf)

    if port in _SMB_PORTS or "smb" in svc or "microsoft-ds" in svc:
        signing = merged.get("smb_signing", merged.get("signing"))
        setfact("smb_present", True)
        setfact("smb_signing", signing if signing is not None else "unknown",
                conf="observed" if signing is not None else "inferred")
    if port in _LDAP_PORTS or svc == "ldap":
        setfact("ldap_present", True)
        setfact("ldap_signing", merged.get("ldap_signing", "unknown"), conf="inferred")
    if port in _LDAPS_PORTS or svc in ("ldaps", "ldapssl"):
        setfact("ldaps_present", True)
        setfact("ldaps_channel_binding", merged.get("channel_binding", merged.get("epa", "unknown")),
                conf="inferred")
    if port in _MSSQL_PORTS or "ms-sql" in svc or svc == "mssql":
        setfact("mssql_present", True)
    if port in _KERBEROS_PORTS or svc == "kerberos":
        setfact("kerberos_present", True)
    cats = [str(c).lower() for c in (merged.get("categories") or [])]
    url = str(merged.get("url") or merged.get("path") or "").lower()
    if "certsrv" in url or "certenroll" in url or "adcs" in cats or "web-enrollment" in cats:
        setfact("adcs_web_enrollment", True)
        setfact("adcs_web_epa", merged.get("epa", "unknown"), conf="inferred")
    if "webdav" in svc or "webclient" in cats or merged.get("webclient") is not None:
        setfact("webclient", merged.get("webclient", True))


def overlay_aranum(graph: AttackGraph, bundle: Any,
                   index: Optional[IdentityIndex] = None) -> dict:
    """Merge aranum host/service observations into ``graph`` as the AD overlay."""
    index = index or IdentityIndex(graph)
    observations = getattr(bundle, "observations", None)
    if observations is None and isinstance(bundle, dict):
        observations = bundle.get("observations", [])
    observations = observations or []

    hosts, services, skipped_closed = 0, 0, 0
    seen_hosts: set[str] = set()
    for item in observations:
        obs = _obs_dict(item)
        if obs.get("kind") not in ("service", "host"):
            continue
        merged = _combined(obs)
        fqdn, ip = _host_identity(obs, merged)
        if not fqdn and not ip:
            continue
        computer = index.resolve_computer(
            fqdn=fqdn, ip=ip, properties={"source_aranum": True},
            metadata={"source_format": "aranum"})
        if computer.id not in seen_hosts:
            seen_hosts.add(computer.id)
            hosts += 1
        if obs.get("kind") != "service":
            continue
        port, service = obs.get("port"), obs.get("service")
        if not (port or service):
            continue
        state = str(merged.get("state") or "").lower()  # no default-to-open
        svc_id = f"{computer.label}:{port or ''}/{service or ''}"
        # Store ONLY an allowlisted safe subset -- NOT the raw merged attribute bag, which
        # can carry value-borne secrets (URL userinfo, banners, GPP cpassword, finding
        # `line`s) under non-secret keys that key-based redaction won't catch (Claude audit A/14).
        svc_node = graph.add_node(
            NodeType.SERVICE, f"{service or 'service'} ({port})", identifier=svc_id,
            properties=redact({"port": port, "protocol": obs.get("protocol"), "service": service,
                               "state": state or "unknown", "source": "aranum",
                               "categories": merged.get("categories"), "product": merged.get("product")}),
            metadata={"source_format": "aranum"})
        graph.add_edge(computer.id, svc_node.id, EdgeType.HAS_SERVICE, properties={"source": "aranum"})
        services += 1
        if state == "open":
            _derive_open_service_facts(computer.properties, port=port, service=service, merged=merged)
        else:
            skipped_closed += 1
    return {"hosts": hosts, "services": services, "non_open_services": skipped_closed}

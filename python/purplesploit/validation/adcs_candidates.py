"""Bind observed ADCS CA/template facts to BloodHound DA users for autopwn."""
from __future__ import annotations

import re

from . import discovery, probes
from .bloodhound_rank import BloodHoundRanker
from .executors import get_executor
from .executors.adcs_esc7_officer import _ca_role_members, _has_direct_member
from .findings import NormalizedFinding


_FIELD = re.compile(r"^\s*([^:]+?)\s*:\s*(.*?)\s*$")


def _account_priority(ctx, principal, admission):
    """Prefer a currently zero-lockout DA; retain unknown/nonzero as fallback."""
    safe = re.sub(r"([\\()*\x00])", lambda m: f"\\{ord(m[1]):02x}", principal)
    admission.check()
    try:
        result = probes._ldap_query(
            ctx, f"(sAMAccountName={safe})",
            ["sAMAccountName", "userAccountControl", "lockoutTime"])
    except Exception:
        return 1
    admission.check()
    output = probes._text(result)
    if (result.returncode != 0 or probes._tool_errored(result)
            or not re.search(r"Response for object", output, re.I)):
        return 1
    try:
        uac = int(probes._extract_attr(output, "userAccountControl") or "")
        lockout = int(probes._extract_attr(output, "lockoutTime") or "-1")
    except ValueError:
        return 1
    if uac & 2:  # ACCOUNTDISABLE: no PKINIT route through this principal.
        return 3
    return 0 if lockout == 0 else 2 if lockout > 0 else 1


def parse_esc_templates(text, esc):
    """Return confirmed ``(template, CA, CA DNS)`` tuples for one ESC marker.

    Template names alone are not evidence. Require the explicit ESC finding
    within that template block and an issuing CA whose DNS appeared in the CA
    section. The raw tool output stays in memory and is never audited.
    """
    if esc not in {"ESC1", "ESC2", "ESC3", "ESC4"}:
        return []
    authorities = {}
    ca_counts = {}
    templates = []
    section = ""
    ca = None
    template = None
    issuers = []
    vulnerable = False

    def finish_template():
        if template and vulnerable:
            for issuer in issuers:
                key = issuer.casefold()
                dns = authorities.get(key) if ca_counts.get(key) == 1 else None
                if dns:
                    templates.append((template, issuer, dns))

    for line in (text or "").splitlines():
        heading = line.strip()
        if heading == "Certificate Authorities":
            finish_template()
            section, template, issuers, vulnerable = "ca", None, [], False
            continue
        if heading == "Certificate Templates":
            finish_template()
            section, template, issuers, vulnerable = "template", None, [], False
            continue
        match = _FIELD.match(line)
        if not match:
            continue
        name, value = match[1].strip().casefold(), match[2].strip()
        if section == "ca":
            if name == "ca name":
                ca = value
                key = ca.casefold()
                ca_counts[key] = ca_counts.get(key, 0) + 1
                if ca_counts[key] > 1:
                    authorities.pop(key, None)
            elif name == "dns name" and ca and value:
                key = ca.casefold()
                if ca_counts[key] == 1:
                    authorities[key] = value.rstrip('.').lower()
        elif section == "template":
            if name == "template name":
                finish_template()
                template, issuers, vulnerable = value, [], False
            elif name == "certificate authorities":
                issuers = [item.strip() for item in value.split(',') if item.strip()]
            elif name == esc.casefold() and value:
                vulnerable = True
    finish_template()
    return list(dict.fromkeys(templates))


def parse_esc1(text):
    """Compatibility entry point for the established ESC1 projection."""
    return parse_esc_templates(text, "ESC1")


def parse_esc3_pairs(vulnerable_text, full_text):
    """Pair an observed agent template with a published on-behalf template.

    The second template must require one authorized signature, allow client
    authentication, and issue without manager approval. A template name or
    the conventional ``User`` default alone never qualifies a pair.
    """
    agents = parse_esc_templates(vulnerable_text, "ESC3")
    if not agents:
        return []
    templates = []
    current = None
    section = ""

    def finish():
        if current is not None:
            templates.append(current)

    for line in (full_text or "").splitlines():
        heading = line.strip()
        if heading == "Certificate Authorities":
            finish()
            current, section = None, "ca"
            continue
        if heading == "Certificate Templates":
            finish()
            current, section = None, "template"
            continue
        match = _FIELD.match(line)
        if not match or section != "template":
            continue
        name, value = match[1].strip().casefold(), match[2].strip()
        if name == "template name":
            finish()
            current = {"name": value, "issuers": [], "eku": "", "signatures": "",
                       "approval": "", "enrollment_rights": ""}
        elif current is not None:
            if name == "certificate authorities":
                current["issuers"] = [item.strip().casefold() for item in value.split(",")
                                      if item.strip()]
            elif name in {"extended key usage", "authorized signatures required",
                          "requires manager approval", "enrollment rights"}:
                key = {"extended key usage": "eku",
                       "authorized signatures required": "signatures",
                       "requires manager approval": "approval",
                       "enrollment rights": "enrollment_rights"}[name]
                current[key] = value
    finish()
    out = []
    for agent, ca, ca_host in agents:
        for template in templates:
            if (template["name"] and template["name"].casefold() != agent.casefold()
                    and ca.casefold() in template["issuers"]
                    and template["signatures"] == "1"
                    and template["approval"].casefold() == "false"
                    and "client authentication" in template["eku"].casefold()
                    and template["enrollment_rights"]
                    and sum(item["name"].casefold() == template["name"].casefold()
                            for item in templates) == 1):
                out.append((agent, ca, ca_host, template["name"]))
    return list(dict.fromkeys(out))


def parse_esc7_officer(text, account, template_name=None):
    """Return uniquely identified CAs where this account can self-add officer.

    The selected template must be explicitly published by that CA. `SubCA` is
    the ordinary pending-request choice when the operator supplies no template;
    it is accepted only when it appears in the observed CA's published list.
    """
    authorities = []
    templates = []
    section = ""
    ca = None
    template = None
    issuers = []

    def finish_template():
        if template:
            templates.append((template, tuple(issuers)))

    for line in (text or "").splitlines():
        heading = line.strip()
        if heading == "Certificate Authorities":
            section, template, issuers = "ca", None, []
            continue
        if heading == "Certificate Templates":
            finish_template()
            section, template, issuers = "template", None, []
            continue
        match = _FIELD.match(line)
        if not match:
            continue
        name, value = match[1].strip().casefold(), match[2].strip()
        if section == "ca":
            if name == "ca name":
                ca = {"name": value, "host": None}
                authorities.append(ca)
            elif name == "dns name" and ca is not None and value:
                ca["host"] = value.rstrip('.').lower()
        elif section == "template":
            if name == "template name":
                finish_template()
                template, issuers = value, []
            elif name == "certificate authorities":
                issuers = [item.strip() for item in value.split(',') if item.strip()]
    finish_template()

    selected = template_name or "SubCA"
    out = []
    for authority in authorities:
        name, host = authority["name"], authority["host"]
        if not name or not host or sum(
                item["name"].casefold() == name.casefold() for item in authorities) != 1:
            continue
        managers = _ca_role_members(text, name, "ManageCa")
        officers = _ca_role_members(text, name, "ManageCertificates")
        if (managers is None or officers is None
                or not _has_direct_member(managers, account)
                or _has_direct_member(officers, account)):
            continue
        matching = [t for t, issuers in templates if t.casefold() == selected.casefold()
                    and name.casefold() in {issuer.casefold() for issuer in issuers}]
        if len(matching) == 1:
            out.append((name, host, matching[0]))
    return out


def _project_request_verdicts(ctx, graph, cfg, fence, params, admission,
                              technique, esc, limit=8, require_auto=True):
    """Produce only fully observed, in-fence template-request candidates."""
    if not cfg.username or graph is None:
        return []
    ranker = BloodHoundRanker(graph, cfg.domain)
    # Preserve collector order among DA members; it is the stable tie-breaker
    # for equally short (zero-hop) identities. Leave the built-in account last.
    da_users = list(dict.fromkeys(
        node.label.split('@', 1)[0].lower()
        for node in ranker.users.values() if ranker._is_da(node.id)))
    da_users.sort(key=lambda name: name == "administrator")
    operator = params.get(technique) or {}
    if not isinstance(operator, dict):
        return []
    if operator.get("impersonate"):
        da_users = [name for name in da_users
                    if name.casefold() == str(operator["impersonate"]).casefold()]
    if not da_users:
        return []
    admission.check()
    probe_ctx = discovery._probe_ctx(ctx, 30)
    try:
        result = probes._certipy_find(probe_ctx, vulnerable=True)
    except Exception:
        return []
    admission.check()
    if result.returncode != 0 or probes._tool_errored(result):
        return []
    if esc == "ESC3":
        admission.check()
        try:
            full = probes._certipy_find(probe_ctx, vulnerable=False)
        except Exception:
            return []
        admission.check()
        if full.returncode != 0 or probes._tool_errored(full):
            return []
        observed = parse_esc3_pairs(probes._text(result), probes._text(full))
    else:
        observed = parse_esc_templates(probes._text(result), esc)
    priorities = {name: _account_priority(probe_ctx, name, admission)
                  for name in da_users}
    da_users.sort(key=lambda name: (priorities[name], name == "administrator"))
    da_users = [name for name in da_users if priorities[name] != 3]
    executor = get_executor(technique)
    if executor is None:
        return []
    out = []
    for item in observed:
        template, ca, ca_host = item[:3]
        on_behalf_template = item[3] if esc == "ESC3" else None
        if (not fence.contains(ca_host)
                or any(operator.get(key) and str(operator[key]).casefold() != value.casefold()
                       for key, value in (("template", template), ("ca", ca),
                                          ("ca_host", ca_host)))
                or (on_behalf_template is not None and operator.get("on_behalf_template")
                    and str(operator["on_behalf_template"]).casefold()
                    != on_behalf_template.casefold())):
            continue
        for principal in da_users:
            if len(out) >= limit:
                return out
            target_host = operator.get("target_host") or ca_host
            if not fence.contains(target_host):
                continue
            bound = {"template": template, "ca": ca, "ca_host": ca_host,
                     "target_host": target_host, "impersonate": principal,
                     "ldap_scheme": operator.get("ldap_scheme", "ldap")}
            entity = {"template": template, "ca": ca, "ca_host": ca_host}
            if on_behalf_template is not None:
                bound["on_behalf_template"] = on_behalf_template
                entity["on_behalf_template"] = on_behalf_template
            finding = NormalizedFinding(
                source={}, finding_id="autopwn-observed-" + esc.casefold(), host=ca_host,
                technique=technique, technique_class=executor.technique_class,
                entity=entity)
            verdict = discovery._make_verdict(
                ctx, finding, True, False, "observed_" + esc.casefold() + "_template_and_ca",
                {esc.casefold() + "_confirmed": True}, require_auto,
                {**operator, **bound})
            verdict.candidate_params = bound
            verdict.entity = entity
            if not require_auto or verdict.eligible_for_autoexploit:
                out.append(verdict)
    return out


def project_esc1_verdicts(ctx, graph, cfg, fence, params, admission, limit=8):
    return _project_request_verdicts(ctx, graph, cfg, fence, params, admission,
                                     "ADCS-ESC1", "ESC1", limit)


def project_esc2_verdicts(ctx, graph, cfg, fence, params, admission, limit=8):
    return _project_request_verdicts(ctx, graph, cfg, fence, params, admission,
                                     "ADCS-ESC2", "ESC2", limit)


def project_esc3_verdicts(ctx, graph, cfg, fence, params, admission, limit=8):
    return _project_request_verdicts(ctx, graph, cfg, fence, params, admission,
                                     "ADCS-ESC3", "ESC3", limit)


def project_esc4_verdicts(ctx, graph, cfg, fence, params, admission, limit=8,
                          require_auto=True):
    return _project_request_verdicts(ctx, graph, cfg, fence, params, admission,
                                     "ADCS-ESC4", "ESC4", limit, require_auto)


def project_esc7_officer_verdicts(ctx, graph, cfg, fence, params, admission, limit=8):
    """Project a direct ManageCA -> officer -> DA identity route from CA facts."""
    if not cfg.username or graph is None:
        return []
    operator = params.get("ADCS-ESC7-OFFICER") or {}
    if not isinstance(operator, dict):
        return []
    ranker = BloodHoundRanker(graph, cfg.domain)
    da_users = list(dict.fromkeys(
        node.label.split('@', 1)[0].lower()
        for node in ranker.users.values() if ranker._is_da(node.id)))
    if operator.get("impersonate"):
        da_users = [name for name in da_users
                    if name.casefold() == str(operator["impersonate"]).casefold()]
    if not da_users:
        return []
    admission.check()
    probe_ctx = discovery._probe_ctx(ctx, 30)
    try:
        result = probes._certipy_find(probe_ctx)
    except Exception:
        return []
    admission.check()
    if result.returncode != 0 or probes._tool_errored(result):
        return []
    account = cfg.username.rsplit("\\", 1)[-1].split("@", 1)[0]
    observed = parse_esc7_officer(probes._text(result), account, operator.get("template"))
    priorities = {name: _account_priority(probe_ctx, name, admission) for name in da_users}
    da_users.sort(key=lambda name: (priorities[name], name == "administrator"))
    da_users = [name for name in da_users if priorities[name] != 3]
    executor = get_executor("ADCS-ESC7-OFFICER")
    if executor is None:
        return []
    out = []
    for ca, ca_host, template in observed:
        target_host = operator.get("target_host") or cfg.dc_ip
        if (not fence.contains(ca_host) or not fence.contains(target_host)
                or any(operator.get(key) and str(operator[key]).casefold() != value.casefold()
                       for key, value in (("ca", ca), ("ca_host", ca_host)))):
            continue
        for principal in da_users:
            if len(out) >= limit:
                return out
            bound = {"ca": ca, "ca_host": ca_host, "template": template,
                     "impersonate": principal, "target_host": target_host,
                     "ldap_scheme": operator.get("ldap_scheme", "ldap")}
            entity = {"ca": ca, "ca_host": ca_host, "template": template}
            finding = NormalizedFinding(
                source={}, finding_id="autopwn-observed-esc7-officer", host=ca_host,
                technique=executor.technique, technique_class=executor.technique_class,
                entity=entity)
            verdict = discovery._make_verdict(
                ctx, finding, True, False, "observed_direct_manage_ca_and_published_template",
                {"manage_ca_direct": True, "officer_present": False}, True,
                {**operator, **bound})
            verdict.candidate_params = bound
            verdict.entity = entity
            if verdict.eligible_for_autoexploit:
                out.append(verdict)
    return out

"""Bind operator inputs once for standalone dispatch and composed planning.

Values stay in the finding's private overrides; only identity fields enter its
public entity. Validation messages name parameter keys, never their values.
"""
from __future__ import annotations

from .findings import NormalizedFinding
from .recommend import resolve_params


class InputError(ValueError):
    """A public, payload-free dispatch error."""


# --target is a principal/group/object for these techniques, not a generic host.
TARGET_PARAM = {
    "ADD-MEMBER": "group", "TARGETED-KERBEROAST": "victim",
    "WRITE-DACL": "target", "WRITE-OWNER": "target", "GENERIC-ALL": "target",
    "FORCE-CHANGE-PASSWORD": "victim", "DCSYNC": "dc_host",
    "NTDS-DUMP": "dc_host", "DPAPI-BACKUP-KEY": "dc_host",
    "GMSA-READ": "dc_host",
    "SAM-DUMP": "target_host",
    "LSA-DUMP": "target_host",
    "PASS-THE-HASH": "target_host",
    "PASSWORD-SPRAY": "target_host",
    "KERBEROAST": "principal", "ASREP": "principal", "SHADOW-CREDS": "account",
    "LAPS": "target_host", "RBCD": "delegate_to",
    "CONSTRAINED-DELEG-PT": "target_host", "OPENSHARES-WRITE": "share",
    "ADCS-ESC1": "ca_host", "ADCS-ESC2": "ca_host", "ADCS-ESC3": "ca_host",
    "ADCS-ESC4": "ca_host", "ADCS-ESC5": "pki_object_dn",
    "ADCS-ESC5-CA-COMPUTER": "ca_host", "ADCS-ESC6": "ca_host", "ADCS-ESC7": "ca_host",
    "ADCS-ESC7-PENDING": "ca_host",
    "ADCS-ESC7-OFFICER": "ca_host",
    "ADCS-ESC9": "ca_host", "ADCS-ESC9-ACCOUNT-REWRITE": "ca_host",
    "ADCS-ESC10": "ca_host",
    "ADCS-ESC10-ACCOUNT-REWRITE": "ca_host",
    "ADCS-ESC16": "ca_host", "ADCS-ESC13": "ca_host", "ADCS-ESC15": "ca_host",
    "ADCS-ESC15-CLIENT-AUTH": "ca_host",
    "ESC8": "ca_host", "ESC11": "ca_host",
    "CERTIFRIED": "ca_host", "COERCION": "victim_dc",
    "UNCONSTRAINED-DELEG": "victim_dc", "NTLM-RELAY": "relay_target",
    "GPO-ABUSE": "gpo_guid",
    # T4 ticket forging: --target is the host to authenticate against (Silver: the
    # service host). Signing keys are NEVER params (supplied out-of-band).
    "GOLDEN-TICKET": "reauth_target", "SILVER-TICKET": "service_host",
    "GOLDEN-CERT": "reauth_target",
    "DIAMOND-TICKET": "reauth_target", "SAPPHIRE-TICKET": "reauth_target",
    # SHARE-LOOT: --target is the host scope to enumerate shares on (comma-separated
    # for several, or repeat via --param hosts=h1,h2). Discovery/crawl, not a principal.
    "SHARE-LOOT": "hosts",
    # T6 delegation extras: --target is the host accessed with the impersonation ticket.
    "BRONZE-BIT": "target_host", "S4U2SELF": "self_host",
    # SIGNING-RELAY: --target is the host scope to assess signing posture on (like SHARE-LOOT).
    "SIGNING-RELAY": "hosts",
    "TIMEROAST": "dc_host",
    "HOST-FILE-SEARCH": "target_host",
    "CA-KEY-BACKUP": "ca_host",
    "ADCS-ESC14": "ca_host", "ADCS-ESC14-B": "ca_host",
    "ADCS-ESC14-C": "ca_host", "ADCS-ESC14-D": "ca_host",
    "ADCS-ESC14-C-USER": "ca_host", "ADCS-ESC14-D-USER": "ca_host",
}

# Param -> finding entity aliases used by existing executors' defaults/identity.
ENTITY_ALIAS = {"account": "victim", "delegate_to": "host", "dc_host": "host",
                "victim": "principal"}
PUBLIC_ENTITY = frozenset({
    "target", "trustee", "rights", "group", "member", "victim", "principal",
    "spn", "pivot", "host", "ca_host", "ca", "template", "pki_object_dn", "gpo_guid", "linked_host",
    "share", "hosts", "account", "target_host", "self_host", "victim_dc", "relay_target",
    # T4 ticket-forging public params (never the signing key).
    "reauth_target", "service_host", "forged_user", "groups", "user_id", "ca_config",
    "domain_sid", "user_sid", "impersonate", "target_account", "ldap_scheme",
    "deleg_principal", "target_spn",
    "delegate_to",
    "computer_name", "new_computer", "unconstrained_host",
    "method", "listener_host", "mode", "delegate_from", "callback_name",
    "http_port",
})


def finding_from_inputs(ctx, edge, target=None, params=None):
    """Return a complete, validated binding, or fail before any tools execute."""
    overrides = dict(params or {})
    target_param = TARGET_PARAM[edge.technique]
    if target is not None:
        overrides.setdefault(target_param, target)
    if edge.technique in {"DCSYNC", "NTDS-DUMP", "DPAPI-BACKUP-KEY"}:
        overrides.setdefault("dc_host", ctx.config.dc_ip)
    host = overrides.get(target_param) or ""
    entity = {}
    for key, value in overrides.items():
        if key in PUBLIC_ENTITY:
            entity[key] = value
            entity[ENTITY_ALIAS.get(key, key)] = value
    finding = NormalizedFinding(
        source={}, finding_id="operator-" + edge.technique,
        host=host, technique=edge.technique, technique_class=edge.technique_class,
        entity=entity, _overrides=overrides)
    specs = edge.param_specs(ctx, finding)
    known = {s.name for s in specs}
    if set(overrides) - known:
        raise InputError("unknown_parameter")
    missing = [s.name for s in specs if s.required
               and overrides.get(s.name, s.recommended) in (None, "")]
    if missing:
        raise InputError("missing_required_params: " + ", ".join(sorted(missing)))
    try:
        resolve_params(specs, overrides)
    except Exception as exc:
        ctx._private_errors.append(str(exc))
        raise InputError("invalid_parameter") from None
    return finding

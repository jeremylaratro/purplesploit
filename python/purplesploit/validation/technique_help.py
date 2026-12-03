"""Offline, secret-free metadata for the validate technique help surface."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import textwrap

from .config import ValidationConfig
from .executors import IMPLEMENTED, get_executor
from .findings import NormalizedFinding
from .inputs import TARGET_PARAM


_PURPOSES = {
    "KERBEROAST": "Request service tickets and optionally prove recovered credentials.",
    "ASREP": "Request AS-REP material and optionally prove recovered credentials.",
    "LAPS": "Read an authorized LAPS password and verify local access.",
    "GMSA-READ": "Read a managed service-account password and verify authentication.",
    "DCSYNC": "Prove replication access by retrieving the krbtgt secret.",
    "NTDS-DUMP": "Validate full-domain credential replication.",
    "DPAPI-BACKUP-KEY": "Retrieve domain DPAPI backup material with replication authority.",
    "SAM-DUMP": "Read local SAM hashes with administrative access.",
    "LSA-DUMP": "Read LSA secrets and independently verify recovered credentials.",
    "PASS-THE-HASH": "Verify host access using an NT hash.",
    "PASSWORD-SPRAY": "Try one private password against a bounded account list.",
    "TIMEROAST": "Validate unauthenticated MS-SNTP hash collection.",
    "HOST-FILE-SEARCH": "Search a bounded Windows directory through WinRM.",
    "SHARE-LOOT": "Inventory shares and search bounded content for usable credentials.",
    "OPENSHARES-WRITE": "Prove share write access with a temporary test file.",
    "SIGNING-RELAY": "Assess SMB/LDAP signing posture and relay exposure.",
    "RBCD": "Validate resource-based constrained delegation with rollback.",
    "CONSTRAINED-DELEG-PT": "Validate constrained-delegation service impersonation.",
    "S4U2SELF": "Prove service access with an S4U2Self ticket.",
    "BRONZE-BIT": "Validate delegation exposure to the Bronze Bit variant.",
    "SHADOW-CREDS": "Validate account key-credential takeover with rollback.",
    "COERCION": "Validate coerced authentication to a controlled listener.",
    "NTLM-RELAY": "Validate a scoped NTLM relay recipe.",
    "UNCONSTRAINED-DELEG": "Validate ticket capture through unconstrained delegation.",
    "WRITE-DACL": "Validate an object DACL write with rollback.",
    "WRITE-OWNER": "Validate object ownership control with rollback.",
    "ADD-MEMBER": "Validate group-membership control with rollback.",
    "TARGETED-KERBEROAST": "Validate targeted SPN writing and ticket recovery with rollback.",
    "FORCE-CHANGE-PASSWORD": "Validate password-reset rights on a selected account.",
    "GENERIC-ALL": "Validate full control over a selected directory object.",
    "GPO-ABUSE": "Validate a scoped GPO control path.",
    "GOLDEN-TICKET": "Forge a krbtgt-signed ticket and verify authentication.",
    "SILVER-TICKET": "Forge a service-scoped ticket and verify service access.",
    "DIAMOND-TICKET": "Modify a legitimate TGT and verify authentication.",
    "SAPPHIRE-TICKET": "Validate the Sapphire ticket-forging recipe.",
    "GOLDEN-CERT": "Validate authentication with a CA-signed forged certificate.",
    "CA-KEY-BACKUP": "Validate authorized CA private-key backup.",
    "CERTIFRIED": "Validate the Certifried machine-certificate path with rollback.",
    "ESC8": "Validate HTTP certificate enrollment relay.",
    "ESC11": "Validate RPC certificate enrollment relay.",
    "ADCS-ESC1": "Validate a supplied-subject authentication template.",
    "ADCS-ESC2": "Validate an any-purpose certificate template.",
    "ADCS-ESC3": "Validate enrollment-agent certificate impersonation.",
    "ADCS-ESC4": "Validate certificate-template write control with rollback.",
    "ADCS-ESC5": "Validate forest PKI object write control with rollback.",
    "ADCS-ESC5-CA-COMPUTER": "Validate control of a CA computer account.",
    "ADCS-ESC6": "Validate CA-level supplied-subject enrollment.",
    "ADCS-ESC7": "Validate CA management control with rollback.",
    "ADCS-ESC7-PENDING": "Validate approval of a pending certificate request.",
    "ADCS-ESC7-OFFICER": "Validate certificate-manager approval rights.",
    "ADCS-ESC9": "Validate weak certificate mapping without the SID extension.",
    "ADCS-ESC9-ACCOUNT-REWRITE": "Validate ESC9 account rewriting with rollback.",
    "ADCS-ESC10": "Validate weak certificate mapping policy.",
    "ADCS-ESC10-ACCOUNT-REWRITE": "Validate ESC10 account rewriting with rollback.",
    "ADCS-ESC13": "Validate certificate issuance-policy group access.",
    "ADCS-ESC14": "Validate explicit weak certificate mapping.",
    "ADCS-ESC14-B": "Validate email-based weak certificate mapping.",
    "ADCS-ESC14-C": "Validate issuer/subject mapping through a computer DNS name.",
    "ADCS-ESC14-D": "Validate subject-only mapping through a computer DNS name.",
    "ADCS-ESC14-C-USER": "Validate issuer/subject mapping through a user CN.",
    "ADCS-ESC14-D-USER": "Validate subject-only mapping through a user CN.",
    "ADCS-ESC15": "Validate application-policy enrollment-agent exposure.",
    "ADCS-ESC15-CLIENT-AUTH": "Validate application-policy client-auth enrollment.",
    "ADCS-ESC16": "Validate CA-wide SID-extension omission and weak mapping.",
}
_DOC_ALIASES = {
    "ADCS-ESC14-C": "ADCS-ESC14-SUBJECT",
    "ADCS-ESC14-D": "ADCS-ESC14-SUBJECT",
    "ADCS-ESC14-C-USER": "ADCS-ESC14-USER-SUBJECT",
    "ADCS-ESC14-D-USER": "ADCS-ESC14-USER-SUBJECT",
    "ADCS-ESC10-ACCOUNT-REWRITE": "ADCS-ESC10",
}


def _family(technique):
    if technique.startswith("ADCS-") or technique in {"ESC8", "ESC11", "CERTIFRIED", "CA-KEY-BACKUP", "GOLDEN-CERT"}:
        return "Certificates / ADCS"
    if technique in {"WRITE-DACL", "WRITE-OWNER", "ADD-MEMBER", "TARGETED-KERBEROAST", "FORCE-CHANGE-PASSWORD", "GENERIC-ALL", "GPO-ABUSE", "SHADOW-CREDS"}:
        return "Directory object control"
    if technique in {"COERCION", "NTLM-RELAY", "SIGNING-RELAY", "UNCONSTRAINED-DELEG", "RBCD", "CONSTRAINED-DELEG-PT", "S4U2SELF", "BRONZE-BIT"}:
        return "Delegation / relay"
    if technique.endswith("-TICKET"):
        return "Ticket forging"
    if technique in {"SHARE-LOOT", "OPENSHARES-WRITE", "HOST-FILE-SEARCH"}:
        return "Files / shares"
    return "Credentials / authentication"


def catalog_text():
    lines = ["Technique catalog (static recipe metadata; variants and live prerequisites may differ).",
             "Use run TECHNIQUE --explain for target meaning, parameters, and operator docs."]
    for family in sorted({_family(t) for t in IMPLEMENTED}):
        lines.extend(["", family])
        for technique in sorted(t for t in IMPLEMENTED if _family(t) == family):
            edge = get_executor(technique)
            lines.append(f"  {technique} — {_PURPOSES[technique]} "
                         f"[mutating={edge.mutating}; destructive={edge.destructive}; "
                         f"recipe-verified={edge.verified_recipe}]")
    return "\n".join(lines) + "\n"


def explain_text(technique):
    # Never use argv, stored credentials, or the live engagement to derive help.
    # param_specs is metadata only; no finding binding or execution is performed.
    config = ValidationConfig(domain="example.test", dc_ip="<dc-ip>", username="<user>")
    ctx = SimpleNamespace(config=config, output_dir=Path("<output>"), input_caps={})
    edge = get_executor(technique)
    finding = NormalizedFinding(source={}, technique=technique,
                                technique_class=edge.technique_class)
    specs = edge.param_specs(ctx, finding)
    target = TARGET_PARAM[technique]
    target_spec = next((s for s in specs if s.name == target), None)
    lines = [f"{technique} — {_PURPOSES[technique]}", "",
             f"--target maps to --param {target}=VALUE: "
             + (target_spec.description if target_spec else "the technique's primary object."),
             f"Static recipe: mutating={edge.mutating}; destructive={edge.destructive}; "
             f"recipe-verified={edge.verified_recipe} (variants may differ).",
             "Destructive noninteractive runs require --allow-destructive --yes.", "",
             "PARAMETERS (--param KEY=VALUE; repeat for each key)",
             "Defaults below use illustrative <user>, <dc-ip>, example.test, and <output>.",
             "Actual defaults may depend on your finding, credential, and selected variant."]
    for spec in specs:
        default = "<unset>" if spec.recommended is None else repr(spec.recommended)
        lines.append(f"  {spec.name}: required={spec.required}; default={default}")
        lines.extend(textwrap.wrap(spec.description, width=88, initial_indent="    ", subsequent_indent="    "))
        if spec.choices is not None:
            lines.append(f"    choices: {', '.join(map(str, spec.choices))}")
        elif spec.validator is not None:
            # ParamSpec has no bounds field. The validator's empty-input hint
            # exposes declared constraints without evaluating operator inputs.
            try:
                hint = spec.validator("")
            except (TypeError, ValueError, AttributeError):
                hint = None
            lines.append(f"    constraint hint: {hint or 'validated at run time'}")
    name = _DOC_ALIASES.get(technique, technique)
    doc = Path("docs") / f"{name}-OPERATOR.md"
    repo_doc = Path(__file__).resolve().parents[3] / doc
    if repo_doc.is_file():
        lines.extend(["", f"Operator guide: {doc.as_posix()}"])
    lines.extend(["", "Follow-up: run TECHNIQUE --help for invocation and safety flags;",
                  "run TECHNIQUE --help-all for advanced flags; discover --proposals for reviewed commands."])
    return "\n".join(lines) + "\n"

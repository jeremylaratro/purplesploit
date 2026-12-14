"""Plain-English escalation explanations (design: ad-auto).

Turns an escalation path step -- a dict from ``EscalationPath.to_dict()`` carrying ``source_label``,
``target_label``, ``right``, ``technique``, ``effect``, ``automation``, ``confidence`` and ``notes``
-- into a human-readable "why this works" sentence, and a whole path into a short narrative. Pure,
deterministic, offline, and secret-free: it reads only the (already secret-redacted) labels and the
static transition metadata, never raw records. It asserts nothing beyond what the transition's own
automation/confidence already claim.
"""
from __future__ import annotations

from typing import Any

# Keyed on the registered technique (the actual exploit), with {src}/{tgt} filled from the step.
_TECHNIQUE_EXPL = {
    "CONSTRAINED-DELEG-PT": ("{src} has constrained delegation WITH protocol transition to {tgt}: "
                             "use S4U2self then S4U2proxy to impersonate any user to {tgt}'s service"),
    "RBCD": ("configure resource-based constrained delegation on {tgt} and S4U to impersonate a "
             "privileged user to {tgt}"),
    "SHADOW-CREDS": ("{src} can write msDS-KeyCredentialLink on {tgt}: add a shadow credential "
                     "(key/cert) and authenticate as {tgt} (PKINIT)"),
    "TARGETED-KERBEROAST": ("{src} can set an SPN on {tgt}: Kerberoast the resulting service ticket "
                            "and crack it offline to recover {tgt}'s password"),
    "FORCE-CHANGE-PASSWORD": "{src} can reset {tgt}'s password: set a new password to take over {tgt}",
    "ADD-MEMBER": ("{src} can add members to {tgt}: add a principal you control to inherit {tgt}'s "
                   "group privileges"),
    "WRITE-DACL": ("{src} can rewrite the DACL of {tgt}: grant yourself a privileged right over "
                   "{tgt}, then exercise it (a control step, not yet a takeover)"),
    "DCSYNC": ("{src} holds directory-replication rights: run DCSync against {tgt} to extract domain "
               "credential material, including the krbtgt key"),
    "GPO-ABUSE": ("{src} can edit a GPO affecting {tgt}: deploy an immediate scheduled task or "
                  "startup action to run code on the affected hosts"),
    "LSA-DUMP": ("{src} is a host you control that has {tgt}'s session: dump LSASS/LSA secrets to "
                 "recover {tgt}'s credentials"),
    "LAPS": "{src} can read the LAPS-managed local administrator password of {tgt}",
    "GMSA-READ": "{src} can read the gMSA password blob of {tgt} and derive its key",
}

# Keyed on the raw right (lower-cased) for transitions with no registered technique.
_RIGHT_EXPL = {
    "memberof": "{src} is a member of {tgt}, inheriting its group privileges (structural, no action)",
    "adminto": ("{src} is a local administrator on {tgt}: compromise the host and harvest "
                "credentials from memory"),
    "hassession": ("a session for {tgt} exists on {src}: compromising {src} exposes {tgt}'s "
                   "credentials"),
    "allowedtodelegate": ("{src} has constrained delegation to {tgt} but WITHOUT protocol "
                          "transition: abuse needs a victim who Kerberos-authenticates to {src}"),
    "allowedtoact": ("{src} is allowed to act on behalf of {tgt} (RBCD already configured): request "
                     "an S4U ticket to impersonate a privileged user to {tgt}"),
    "hassidhistory": ("{src} carries {tgt}'s SID in its SID history, so it already holds {tgt}'s "
                      "group memberships and authorization (structural, no action)"),
    "dumpsmsapassword": ("{src} can read the standalone managed-account password of {tgt} and "
                         "authenticate as {tgt}"),
    "owns": ("{src} owns {tgt}: rewrite its DACL to grant yourself a privileged right, then exercise "
             "it (a control step, not yet a takeover)"),
    "writeowner": ("{src} can take ownership of {tgt}, then rewrite its DACL (a control step, not yet "
                   "a takeover)"),
    "writedacl": ("{src} can rewrite the DACL of {tgt} (a control step, not yet a takeover)"),
    "trustedby": "a domain trust lets {src} be trusted by {tgt}: authenticate across the trust",
}

_EFFECT_FALLBACK = {
    "compromise": "abusing this right grants control of {tgt}",
    "credential": "this exposes credential material for {tgt}",
    "member": "this grants {tgt}'s group privileges",
    "host_admin": "this grants administrative access to the host {tgt}",
    "dcsync": "this allows replicating {tgt}'s secrets from the directory",
    "control": "this lets you modify {tgt} (a control finding, not yet a takeover)",
}


def explain_step(step: dict[str, Any]) -> str:
    """One-sentence 'why this works' for a single escalation step."""
    src = step.get("source_label") or step.get("source_id") or "the source"
    tgt = step.get("target_label") or step.get("target_id") or "the target"
    technique = step.get("technique")
    right = str(step.get("right") or "").lower()
    template = _TECHNIQUE_EXPL.get(technique) or _RIGHT_EXPL.get(right)
    if template is None:
        base = _EFFECT_FALLBACK.get(step.get("effect"), "this advances toward {tgt}")
        note = step.get("notes")
        template = base + (f" ({note})" if note else "")
    text = template.format(src=src, tgt=tgt)
    automation = step.get("automation")
    if automation == "manual_actionable":
        text += " — manual (no automated module)"
    elif automation == "advisory":
        text += " — advisory (exploitability not asserted)"
    elif automation == "structural":
        text += " — structural (zero cost)"
    if step.get("confidence") == "inferred":
        text += " [inferred]"
    return text


def explain_path(path: dict[str, Any]) -> str:
    """A short narrative for a whole escalation path: a header plus one line per step."""
    start = path.get("start") or "owned principal"
    target = path.get("target") or "target"
    hops = path.get("hops")
    cost = path.get("cost")
    mode = "fully automatable" if path.get("fully_automatable") else "needs manual steps"
    terminal = path.get("terminal_effect")
    kind = "takeover" if path.get("terminal_compromised") else "control/finding"
    header = (f"Path: {start} -> {target} - {hops} hop(s), cost {cost}, {mode}; "
              f"terminal effect {terminal} ({kind}).")
    lines = [f"  {i + 1}. {explain_step(s)}" for i, s in enumerate(path.get("steps", []))]
    return header + ("\n" + "\n".join(lines) if lines else "")


def annotate_paths(escalations: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a find_escalations() result with an ``explanation`` on each path and each
    step, for the report layer. Does not mutate the input."""
    out = dict(escalations)
    annotated = []
    for path in escalations.get("paths", []):
        p = dict(path)
        p["explanation"] = explain_path(path)
        p["steps"] = [{**s, "explanation": explain_step(s)} for s in path.get("steps", [])]
        annotated.append(p)
    out["paths"] = annotated
    return out

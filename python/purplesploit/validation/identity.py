"""Resolve public credential selectors and scope authentication to one command."""
from __future__ import annotations

import base64
import os
import tempfile
from contextlib import contextmanager, ExitStack
from dataclasses import replace
from pathlib import Path

from .config import ValidationConfig
from .credential_store import CredentialStore, _auth_usable


class CredentialScopeError(ValueError):
    """A fixed, public error; never includes store values or parser exceptions."""


def resolve_credential(store: CredentialStore, selector: str, *,
                       allowed_secret_types=frozenset({"password", "nthash", "aeskey", "ccache"})) -> dict:
    """Match an AD name (case-insensitive) or a zero-based store index.

    Store upserts retain entry order. A name shared by multiple auth credentials
    requires an index; qualifying the domain resolves cross-domain collisions.
    PFX entries are excluded from ordinary authentication matching. A consumer
    that handles file material privately may opt in explicitly with
    ``allowed_secret_types={"pfx"}``.
    """
    try:
        entries = store.load()
        base_selector, separator, requested_type = selector.rpartition("#")
        if not separator:
            base_selector, requested_type = selector, ""
        if requested_type and requested_type not in {"password", "nthash", "aeskey", "ccache", "pfx"}:
            raise CredentialScopeError("as_cred_not_found")
        if base_selector.isascii() and base_selector.isdecimal():
            index = int(base_selector)
            matches = entries[index:index + 1]
        else:
            name = base_selector.casefold()
            matches = [entry for entry in entries
                       if name in (entry["principal"].casefold(),
                                   f'{entry["principal"]}@{entry["domain"]}'.casefold(),
                                   str(entry.get("account_ref") or "").casefold())]
            if requested_type:
                matches = [entry for entry in matches
                           if entry.get("secret_type") == requested_type]
            auth = [entry for entry in matches if entry["secret_type"] != "pfx"]
            if auth:
                matches = auth
            # A stable framework account reference intentionally names the
            # identity rather than one material. Select its strongest ordinary
            # login material deterministically unless the caller used #kind.
            if len(matches) > 1 and not requested_type and any(
                    str(entry.get("account_ref") or "").casefold() == name
                    for entry in matches):
                priority = {"password": 0, "nthash": 1, "aeskey": 2, "ccache": 3}
                matches = sorted(matches, key=lambda entry: priority.get(
                    entry.get("secret_type"), 99))[:1]
        if not matches:
            raise CredentialScopeError("as_cred_not_found")
        if len(matches) != 1:
            raise CredentialScopeError("as_cred_ambiguous: use principal@domain or a store index")
        credential = matches[0]
        if not _auth_usable(credential):
            raise CredentialScopeError("as_cred_unresolved_principal")
        if not all(isinstance(credential.get(key), str) for key in
                   ("principal", "domain", "source_technique", "secret_type", "value")):
            raise CredentialScopeError("as_cred_invalid_entry")
        if credential["secret_type"] not in allowed_secret_types:
            raise CredentialScopeError("as_cred_unsupported_secret_type")
        scope = credential.get("auth_scope", "domain")
        host = credential.get("auth_host", "")
        service = credential.get("auth_service", "")
        if (scope not in ("domain", "local", "service")
                or not isinstance(host, str) or not isinstance(service, str)
                # A host-scoped local account needs an authentication host, not
                # an AD realm.  Requiring ``domain`` here made credentials added
                # as just username/password unusable immediately after storage.
                or (scope == "local" and not host)
                or (scope == "service" and (not host or not credential["domain"]))
                or (scope == "service" and (credential["secret_type"] != "ccache"
                                               or not service or "/" in service))
                or (scope != "service" and service)
                or (scope == "domain" and host)):
            raise CredentialScopeError("as_cred_invalid_scope")
        if not credential["principal"] or not credential["value"]:
            raise CredentialScopeError("as_cred_invalid_entry")
        return credential
    except CredentialScopeError:
        raise
    except Exception:
        raise CredentialScopeError("credential_store_error") from None


def derive_config(base: ValidationConfig, credential: dict) -> ValidationConfig:
    """Keep scope and execution settings, replacing only the auth identity."""
    fields = {"password": None, "nt_hash": None, "aes_key": None,
              "use_kerberos_cache": credential["secret_type"] == "ccache",
              "local_auth_host": None, "local_auth_realm": None,
              "service_auth_host": None, "service_auth_class": None}
    kind = credential["secret_type"]
    field = {"password": "password", "nthash": "nt_hash", "aeskey": "aes_key"}.get(kind)
    if field:
        fields[field] = credential["value"]
    elif kind != "ccache":
        raise CredentialScopeError("as_cred_unsupported_secret_type")
    local_host = (credential.get("auth_host") or ""
                  if credential.get("auth_scope", "domain") == "local" else "")
    service_host = (credential.get("auth_host") or ""
                    if credential.get("auth_scope", "domain") == "service" else "")
    selected_domain = credential["domain"] or base.domain
    # NetExec can report a domain account with the NetBIOS short realm while
    # the engagement uses its DNS domain. Keep the configured DNS identity for
    # this exact alias so downstream LDAP targets and proof facets stay bound.
    same_short_realm = ("." in base.domain and
                        selected_domain.casefold() ==
                        base.domain.split(".", 1)[0].casefold())
    domain = base.domain if local_host or same_short_realm else selected_domain
    username = credential["principal"]
    # Reveals retain the original UPN/DOMAIN\SAM identity for provenance and
    # store selection. Tool auth builders require the bare account because they
    # already prepend/append the configured domain.
    if local_host and "\\" in username:
        username = username.rsplit("\\", 1)[1]
    elif username.casefold().endswith("@" + domain.casefold()):
        username = username[:-(len(domain) + 1)]
    elif ("\\" in username and username.split("\\", 1)[0].casefold()
          in {domain.casefold(), selected_domain.casefold()}):
        username = username.split("\\", 1)[1]
    fields["local_auth_host"] = local_host or None
    fields["local_auth_realm"] = credential["domain"] if local_host else None
    fields["service_auth_host"] = service_host or None
    fields["service_auth_class"] = credential.get("auth_service") if service_host else None
    if service_host:
        fields["extra_targets"] = [service_host]
    return replace(base, username=username, domain=domain, **fields)


@contextmanager
def credential_scope(base: ValidationConfig, selector: str):
    """Yield a derived config with a command-local cache environment.

    File credentials in the store contain base64 bytes, not reusable paths.
    Materialize a cache privately for the command, then remove it and restore
    the caller's environment even when dispatch fails. Other credential types
    unset an inherited cache so the operator's ticket cannot authenticate.
    """
    credential = resolve_credential(CredentialStore.from_config(base), selector)
    config = derive_config(base, credential)
    with ExitStack() as stack:
        cache = None
        if credential["secret_type"] == "ccache":
            try:
                material = base64.b64decode(credential["value"], validate=True)
                if not material:
                    raise ValueError
                config.output_dir.mkdir(parents=True, exist_ok=True)
                directory = stack.enter_context(tempfile.TemporaryDirectory(
                    prefix=".as-cred-", dir=config.output_dir))
                cache = str((Path(directory) / "auth.ccache").resolve())
                with open(os.open(cache, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                    fh.write(material)
            except Exception:
                raise CredentialScopeError("as_cred_cache_error") from None
        previous = os.environ.get("KRB5CCNAME")
        try:
            if cache is None:
                os.environ.pop("KRB5CCNAME", None)
            else:
                os.environ["KRB5CCNAME"] = cache
            yield config, credential
        finally:
            if previous is None:
                os.environ.pop("KRB5CCNAME", None)
            else:
                os.environ["KRB5CCNAME"] = previous

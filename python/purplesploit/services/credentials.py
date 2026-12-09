"""Shared operator credential resolver (S2a).

ONE component that turns an operator credential *selection* -- a reference into the
engagement credential store, or a credential supplied inline -- into the single
``credential_ref`` dict BOTH capability worlds consume, plus a ``Credential``-like
handle, ready to feed a registry :class:`~purplesploit.registry.Runtime`.

Why a union dict: the two worlds read DIFFERENT names for the same material. The
module adapter maps canonical fields onto every supported module option alias;
the validation adapter merges ``domain/dc_ip/username/
password/nt_hash/aes_key/...`` onto :class:`ValidationConfig` (``_build_config``'s
allowlist). The resolver therefore emits a SUPERSET dict carrying both spellings
(``hash`` + ``nt_hash``, ``dcip`` + ``dc_ip``); each adapter reads only the keys it
knows and ignores the rest, so one ``credential_ref`` drives either world.

Storage is NOT reinvented: a store reference resolves through the existing
:func:`purplesploit.validation.identity.resolve_credential` against the
engagement's :class:`CredentialStore` (the same selector grammar / masking the
validation surface already uses). The resolved SECRET lives only on the returned
handle and inside ``credential_ref`` -- it is handed to ``prepare`` and never
appears in any PUBLIC ``JobResult`` projection (the registry's enforced PUBLIC/
PRIVATE boundary guarantees that). :meth:`ResolvedCredential.to_public` is the only
surface-safe view and never carries a secret value.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, Optional

from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors.base import (
    Credential, CAP_PASSWORD, CAP_NT_HASH, CAP_AES_KEY, CAP_CCACHE, CAP_NONE)
from purplesploit.validation.identity import resolve_credential, CredentialScopeError
from purplesploit.validation import states


class CredentialResolutionError(ValueError):
    """A fixed, public (secret-free) error: the selection could not be resolved."""


# store ``secret_type`` -> (capability channel, module-ref key, validation-ref key)
_SECRET_TYPE = {
    "password": (CAP_PASSWORD, "password", "password"),
    "nthash":   (CAP_NT_HASH, "hash", "nt_hash"),
    "aeskey":   (CAP_AES_KEY, "aes_key", "aes_key"),
    "ccache":   (CAP_CCACHE, None, None),
}


@dataclass(frozen=True)
class ResolvedCredential:
    """A resolved operator credential, usable by BOTH capability worlds.

    ``credential_ref`` is the union dict passed to ``registry.prepare`` /
    ``broker.run``. ``handle`` is a runtime-only :class:`Credential` (secret
    bearing) for callers that legitimately need a typed credential object (e.g. to
    upsert into the store). Neither the ref's secret keys nor the handle's value is
    ever serialized to a surface -- use :meth:`to_public` for anything shown.
    """
    credential_ref: dict = field(default_factory=dict)
    handle: Optional[Credential] = None
    principal: str = ""
    domain: str = ""
    secret_type: str = "none"          # password|nthash|aeskey|ccache|none
    source: str = "supplied"           # "supplied" | "store"

    @property
    def has_secret(self) -> bool:
        return bool(self.handle is not None and self.handle.value)

    def to_public(self) -> dict:
        """A SAFE, secret-free description for a surface (never the secret value)."""
        return {
            "principal": self.principal,
            "domain": self.domain,
            "secret_type": self.secret_type,
            "source": self.source,
            "has_secret": self.has_secret,
        }


class CredentialResolver:
    """Resolve an operator credential selection into a :class:`ResolvedCredential`.

    A ``store`` is required only to resolve store references (``{"selector": ...}``
    / ``{"index": n}``); supplied credentials need none. Build one pinned to the
    engagement store with :meth:`from_config`.
    """

    def __init__(self, store: Optional[CredentialStore] = None):
        self._store = store

    @classmethod
    def from_config(cls, config) -> "CredentialResolver":
        """Pin the resolver to the engagement's credential store (via its config)."""
        return cls(CredentialStore.from_config(config))

    # -- the one resolve path -----------------------------------------------
    def resolve(self, selection: Any) -> Optional[ResolvedCredential]:
        """Resolve ``selection`` into a :class:`ResolvedCredential` (or ``None``).

        Accepted forms:
          * ``None`` -> ``None`` (an unauthenticated run);
          * an existing :class:`ResolvedCredential` -> returned unchanged;
          * ``{"index": n}`` / ``{"selector": "user@domain" | "3"}`` -> resolved
            against the engagement store (``store`` required);
          * a supplied dict ``{username|user, password|nt_hash|hash|aes_key,
            domain, ...}`` -> used directly;
          * a bare non-empty string -> treated as a store selector.
        """
        if selection is None:
            return None
        if isinstance(selection, ResolvedCredential):
            return selection
        if isinstance(selection, str):
            return self._from_store(selection.strip())
        if not isinstance(selection, dict):
            raise CredentialResolutionError("credential_selection_invalid")
        if selection.get("index") is not None:
            index = selection["index"]
            if not isinstance(index, int) or isinstance(index, bool) or index < 0:
                raise CredentialResolutionError("credential_index_invalid")
            return self._from_store(str(index))
        selector = selection.get("selector")
        if selector:
            if not isinstance(selector, str) or not selector.strip():
                raise CredentialResolutionError("credential_selector_invalid")
            return self._from_store(selector.strip())
        return self._from_supplied(selection)

    # -- store reference -----------------------------------------------------
    def _from_store(self, selector: str) -> ResolvedCredential:
        if self._store is None:
            raise CredentialResolutionError("credential_store_unavailable")
        if not selector:
            raise CredentialResolutionError("credential_selector_invalid")
        try:
            entry = resolve_credential(self._store, selector)
        except CredentialScopeError as exc:
            # Fixed, secret-free codes from identity.resolve_credential.
            raise CredentialResolutionError(str(exc)) from None
        return self._build(
            account_ref=str(entry.get("account_ref") or ""),
            principal=str(entry.get("principal") or ""),
            domain=str(entry.get("domain") or ""),
            secret_type=str(entry.get("secret_type") or "none"),
            value=entry.get("value"),
            dc_ip=entry.get("dc_ip"),
            dns_server=entry.get("dns_server"),
            auth_scope=str(entry.get("auth_scope") or "domain"),
            auth_host=str(entry.get("auth_host") or ""),
            auth_service=str(entry.get("auth_service") or ""),
            source="store",
        )

    # -- supplied inline -----------------------------------------------------
    def _from_supplied(self, sel: dict) -> ResolvedCredential:
        username = sel.get("username") or sel.get("user") or ""
        domain = sel.get("domain") or ""
        dc_ip = sel.get("dc_ip") or sel.get("dcip")
        if sel.get("password"):
            secret_type, value = "password", sel["password"]
        elif sel.get("nt_hash") or sel.get("hash"):
            secret_type, value = "nthash", sel.get("nt_hash") or sel.get("hash")
        elif sel.get("aes_key"):
            secret_type, value = "aeskey", sel["aes_key"]
        else:
            secret_type, value = "none", None
        if not username and secret_type == "none" and not domain and not dc_ip:
            # Nothing to resolve -- treat as "no credential".
            return None
        return self._build(principal=str(username), domain=str(domain),
                           secret_type=secret_type, value=value,
                           account_ref=str(sel.get("account_ref") or ""),
                           dc_ip=dc_ip, dns_server=sel.get("dns_server") or sel.get("dns"),
                           auth_scope=str(sel.get("auth_scope") or "domain"),
                           auth_host=str(sel.get("auth_host") or sel.get("local_host") or ""),
                           auth_service=str(sel.get("auth_service") or ""), source="supplied")

    # -- build the union ref + handle ---------------------------------------
    def _build(self, *, principal: str, domain: str, secret_type: str,
               value: Any, dc_ip: Any, source: str, dns_server: Any = None,
               account_ref: str = "",
               auth_scope: str = "domain", auth_host: str = "",
               auth_service: str = "") -> ResolvedCredential:
        channel, module_key, validation_key = _SECRET_TYPE.get(
            secret_type, (CAP_NONE, None, None))
        ref: dict[str, Any] = {}
        if principal:
            ref["username"] = principal
        if account_ref:
            ref["account_ref"] = account_ref
        if domain:
            ref["domain"] = domain
        if auth_scope:
            ref["auth_scope"] = auth_scope
        if dc_ip:
            # both spellings so either world's merge picks it up
            ref["dc_ip"] = str(dc_ip)
            ref["dcip"] = str(dc_ip)
        if dns_server:
            ref["dns_server"] = str(dns_server)
            ref["dns"] = str(dns_server)
        if auth_scope == "local" and auth_host:
            ref["local_auth_host"] = auth_host
            ref["local_auth_realm"] = domain
        elif auth_scope == "service" and auth_host and auth_service:
            ref["service_auth_host"] = auth_host
            ref["service_auth_class"] = auth_service
        if value is not None and secret_type != "ccache":
            if module_key:
                ref[module_key] = value
            if validation_key and validation_key != module_key:
                ref[validation_key] = value
        if secret_type == "ccache":
            # The validation world consumes a cache via use_kerberos_cache; the raw
            # material stays on the handle (and in the store), never in the ref.
            ref["use_kerberos_cache"] = True
        handle = Credential(
            state=states.S0_USER_CREDS,
            channel=channel,
            value=value if channel != CAP_NONE else None,
            principal=principal,
            domain=domain,
            is_machine=principal.endswith("$"),
            secret_type=secret_type if secret_type != "none" else "",
            source_technique="OPERATOR",
        )
        return ResolvedCredential(credential_ref=ref, handle=handle,
                                 principal=principal, domain=domain,
                                 secret_type=secret_type, source=source)


class _CredentialEnvironmentRunner:
    """Inject per-invocation credential environment without global state."""

    def __init__(self, inner, env: dict[str, str]):
        self.inner = inner
        self.env = dict(env)
        self.default_timeout = getattr(inner, "default_timeout", None)
        self.background_handles = []

    def run(self, argv, *, env=None, **kwargs):
        merged = dict(self.env)
        if env:
            merged.update(env)
        return self.inner.run(argv, env=merged, **kwargs)

    def start(self, argv, *, env=None, **kwargs):
        merged = dict(self.env)
        if env:
            merged.update(env)
        handle = self.inner.start(argv, env=merged, **kwargs)
        self.background_handles.append(handle)
        return handle


def _cleanup_credential_directory(temporary, handles) -> None:
    """Keep background bearer material alive until every child exits."""
    try:
        for handle in handles:
            try:
                handle.wait()
            except Exception:
                # Cleanup is best-effort after an untrackable/broken handle;
                # never retain bearer material indefinitely.
                pass
    finally:
        temporary.cleanup()


@contextmanager
def activate_credential(runtime, resolved: Optional[ResolvedCredential]):
    """Activate private bearer material for exactly one broker invocation.

    Password/hash/AES credentials need no lifecycle work. A retained ccache is
    base64 in the canonical store, so materialize it as a private temporary file
    and inject ``KRB5CCNAME`` through the invocation's runner. This avoids the
    process-wide environment mutation used by the legacy validation API and is
    safe for concurrent web jobs.
    """
    if resolved is None or resolved.secret_type != "ccache":
        yield resolved.credential_ref if resolved else None
        return
    try:
        material = base64.b64decode(resolved.handle.value, validate=True)
        if not material:
            raise ValueError
    except (TypeError, ValueError, binascii.Error):
        raise CredentialResolutionError("as_cred_cache_error") from None
    output = Path(runtime.output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    original = runtime.command_runner
    temporary = tempfile.TemporaryDirectory(prefix=".as-cred-", dir=output)
    directory = temporary.name
    credential_runner = None
    try:
        cache = Path(directory) / "auth.ccache"
        fd = os.open(cache, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(material)
        credential_runner = _CredentialEnvironmentRunner(
            original, {"KRB5CCNAME": str(cache)},
        )
        runtime.command_runner = credential_runner
        try:
            yield resolved.credential_ref
        finally:
            runtime.command_runner = original
    finally:
        handles = list(
            getattr(credential_runner, "background_handles", ())
        )
        if handles and any(handle.poll() is None for handle in handles):
            threading.Thread(
                target=_cleanup_credential_directory,
                args=(temporary, handles), daemon=True,
            ).start()
        else:
            temporary.cleanup()

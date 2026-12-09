"""Operator-only credential persistence, separate from receipts and reports."""
from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .executors.base import Capability, Credential, CAP_CCACHE, CAP_PFX


_METADATA = ("principal", "domain", "secret_type", "source_technique",
             "auth_usable", "auth_scope", "auth_host", "auth_service", "first_seen")


def _auth_usable(entry: dict) -> bool:
    """Old stores had no flag; identify their location-only SHARE-LOOT entries."""
    return entry.get("auth_usable", not (
        entry.get("source_technique") == "SHARE-LOOT" and
        "/" in entry.get("principal", "")))


class CredentialStore:
    """A private engagement JSON file. File credentials store base64 material.

    Each write mirrors the loot store's exclusive 0600 creation. Updates are
    written to an exclusive sibling before replacement so a failed write leaves
    the previous store intact and never opens a permissive file for secrets.
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    @classmethod
    def from_config(cls, cfg) -> "CredentialStore":
        backend = getattr(cfg, "_credential_store", None)
        if backend is not None:
            return backend
        directory = Path(cfg.cred_store_dir or (Path(cfg.output_dir) / "cred-store"))
        return cls(Path(cfg.cred_store_file) if cfg.cred_store_file else directory / "creds.json")

    def load(self) -> list[dict]:
        """Read secret-bearing entries for operator use only."""
        try:
            with self.path.open(encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return []

    def _save(self, entries: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        pending = self.path.with_name(f".{self.path.name}-{secrets.token_hex(6)}")
        fd = os.open(str(pending), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(entries, fh, indent=2)
            os.replace(pending, self.path)
        finally:
            pending.unlink(missing_ok=True)

    def upsert(self, capabilities: Iterable[Capability]) -> None:
        """Collect only standardized secret Credentials; retain first_seen."""
        credentials = [cap for cap in capabilities if isinstance(cap, Credential) and cap.secret]
        if not credentials:
            return
        entries = self.load()
        keyed = {(e["principal"], e["domain"], e["secret_type"],
                  e.get("auth_scope", "domain"), e.get("auth_host", ""),
                  e.get("auth_service", "")): e
                 for e in entries}
        for cap in credentials:
            value = cap.value
            if cap.channel in (CAP_CCACHE, CAP_PFX):
                # Phase 1 snapshot paths expire with their runtime owner. Persist
                # the actual bearer material before those snapshots disappear.
                value = base64.b64encode(Path(value).read_bytes()).decode("ascii")
            key = (cap.principal, cap.domain, cap.secret_type,
                   cap.auth_scope, cap.auth_host, cap.auth_service)
            previous = keyed.get(key)
            keyed[key] = {
                "principal": cap.principal,
                "domain": cap.domain,
                "is_machine": cap.is_machine,
                "secret_type": cap.secret_type,
                "source_technique": cap.source_technique,
                "auth_usable": cap.auth_usable,
                "auth_scope": cap.auth_scope,
                "auth_host": cap.auth_host,
                "auth_service": cap.auth_service,
                "value": value,
                "first_seen": (previous["first_seen"] if previous else
                               datetime.now(timezone.utc).isoformat()),
            }
        self._save(list(keyed.values()))

    def list(self) -> list[dict]:
        """Return only the explicit public metadata allowlist."""
        return [{key: _auth_usable(entry) if key == "auth_usable" else
                 entry.get(key, "domain" if key == "auth_scope" else "")
                 for key in _METADATA} for entry in self.load()]

    def clear(self) -> None:
        self._save([])

    def export_file(self, index: int, destination: Path) -> dict:
        """Materialize one retained PFX/cache into a new operator-owned 0600 file."""
        entries = self.load()
        if index < 0 or index >= len(entries):
            raise ValueError("credential_index_invalid")
        entry = entries[index]
        kind = entry.get("secret_type")
        if kind not in ("pfx", "ccache"):
            raise ValueError("credential_not_file")
        try:
            material = base64.b64decode(entry["value"], validate=True)
        except (KeyError, ValueError, TypeError, binascii.Error) as exc:
            raise ValueError("credential_material_invalid") from exc
        if not material:
            raise ValueError("credential_material_invalid")
        destination = Path(destination)
        fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(material)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        return {"exported": True, "file": str(destination), "secret_type": kind,
                "principal": entry["principal"]}


class FrameworkCredentialStore:
    """Validation credential-store contract backed by the framework database.

    The framework inventory remains the single physical store. Password and NT
    hash material use its existing columns; validation-only bearer types (AES,
    ccache and PFX) live in the row's private metadata and are flattened into the
    established validation entry shape only inside trusted runtime code.
    """

    _MATERIALS_KEY = "validation_materials"
    _PROVENANCE_KEY = "validation_provenance"

    def __init__(self, database):
        self.database = database
        self._normalize_inventory()

    @staticmethod
    def _identity(principal: str, domain: str | None) -> tuple[str, str | None]:
        """Return the framework's split username/domain identity.

        Validation credentials intentionally retain qualified principals while
        they are in flight so proof and composition state stay unambiguous.  The
        framework database already has a separate domain column, however, so
        storing ``REALM\\user`` there as the username produces doubled selectors
        such as ``REALM\\REALM\\user``.  Normalize only at this persistence seam.
        """
        account = str(principal or "").strip()
        realm = str(domain or "").strip() or None
        if "\\" in account:
            qualified_realm, account = account.rsplit("\\", 1)
            realm = realm or qualified_realm.strip() or None
        elif "@" in account and "/" not in account:
            account, qualified_realm = account.rsplit("@", 1)
            realm = realm or qualified_realm.strip() or None
        return account, realm

    @classmethod
    def _merge_metadata(cls, kept: dict, extra: dict) -> dict:
        merged = dict(kept or {})
        extra = dict(extra or {})
        for key, value in extra.items():
            merged.setdefault(key, value)

        provenance = dict(extra.get(cls._PROVENANCE_KEY) or {})
        provenance.update(dict(merged.get(cls._PROVENANCE_KEY) or {}))
        if provenance:
            merged[cls._PROVENANCE_KEY] = provenance

        materials = []
        indexes = set()
        for source in (merged.get(cls._MATERIALS_KEY), extra.get(cls._MATERIALS_KEY)):
            if not isinstance(source, list):
                continue
            for item in source:
                if not isinstance(item, dict):
                    continue
                identity = (
                    item.get("secret_type"), item.get("auth_scope", "domain"),
                    item.get("auth_host", ""), item.get("auth_service", ""),
                )
                if identity not in indexes:
                    materials.append(dict(item))
                    indexes.add(identity)
        if materials:
            merged[cls._MATERIALS_KEY] = materials
        return merged

    @staticmethod
    def _domain_aliases(rows: list[dict]) -> dict[str, str]:
        """Map an unambiguous NetBIOS label to its observed DNS domain."""
        candidates = {}
        ambiguous = set()
        for row in rows:
            domain = str(row.get("domain") or "").strip()
            if "." not in domain:
                continue
            short = domain.split(".", 1)[0].casefold()
            previous = candidates.get(short)
            if previous is not None and previous.casefold() != domain.casefold():
                ambiguous.add(short)
            else:
                candidates[short] = domain
        return {key: value for key, value in candidates.items() if key not in ambiguous}

    def _canonical_domain(self, domain: str | None, rows: list[dict]) -> str | None:
        value = str(domain or "").strip() or None
        if value and "." not in value:
            value = self._domain_aliases(rows).get(value.casefold(), value)
        return value

    def _normalize_inventory(self) -> None:
        """Fold qualified legacy rows into one stable canonical account row."""
        rows = self.database.get_credentials()
        aliases = self._domain_aliases(rows)
        kept_by_identity = {}
        for row in rows:
            principal, domain = self._identity(row.get("username"), row.get("domain"))
            if domain and "." not in domain:
                domain = aliases.get(domain.casefold(), domain)
            identity = (principal, domain, row.get("scope"), row.get("local_host"))
            kept = kept_by_identity.get(identity)
            if kept is None:
                updates = {}
                if principal != row.get("username"):
                    updates["username"] = principal
                    if not row.get("name") or row.get("name") == row.get("username"):
                        updates["name"] = principal
                if domain != row.get("domain"):
                    updates["domain"] = domain
                if updates:
                    self.database.update_credential_record(row["account_ref"], updates)
                    row = {**row, **updates}
                kept_by_identity[identity] = row
                continue

            # Two rows collapsed to one identity here only because a short domain was
            # inferred (first DNS label) to be another domain's NetBIOS realm. If they
            # carry CONFLICTING secret material they are almost certainly DISTINCT
            # accounts, so merging-and-deleting one would lose or cross-contaminate
            # credentials. Keep both rows untouched instead of the destructive merge.
            def _conflict(a, b):
                return bool(a) and bool(b) and a != b
            if _conflict(kept.get("password"), row.get("password")) or \
                    _conflict(kept.get("hash"), row.get("hash")):
                continue

            updates = {
                "password": kept.get("password") or row.get("password"),
                "hash": kept.get("hash") or row.get("hash"),
                "hash_type": kept.get("hash_type") or row.get("hash_type"),
                "dcip": kept.get("dcip") or row.get("dcip"),
                "dns": kept.get("dns") or row.get("dns"),
                "metadata": self._merge_metadata(
                    kept.get("metadata") or {}, row.get("metadata") or {},
                ),
            }
            self.database.update_credential_record(kept["account_ref"], updates)
            self.database.remove_credential_record(
                username=row.get("username") or "", account_ref=row["account_ref"],
            )
            kept.update(updates)

    @staticmethod
    def _scope(row: dict, provenance: dict) -> tuple[str, str, str]:
        scope = str(provenance.get("auth_scope") or row.get("scope") or "domain")
        if scope not in {"domain", "local", "service"}:
            scope = "domain"
        host = str(provenance.get("auth_host") or row.get("local_host") or "")
        service = str(provenance.get("auth_service") or "")
        return scope, host, service

    @classmethod
    def _entry(cls, row: dict, secret_type: str, value, provenance=None) -> dict:
        provenance = dict(provenance or {})
        scope, host, service = cls._scope(row, provenance)
        return {
            "account_ref": str(row.get("account_ref") or ""),
            "principal": str(row.get("username") or ""),
            "domain": str(row.get("domain") or ""),
            "dc_ip": str(row.get("dcip") or ""),
            "dns_server": str(row.get("dns") or ""),
            "is_machine": bool(provenance.get("is_machine", str(row.get("username") or "").endswith("$"))),
            "secret_type": secret_type,
            "source_technique": str(provenance.get("source_technique") or "OPERATOR"),
            "auth_usable": bool(provenance.get("auth_usable", True)),
            "auth_scope": scope,
            "auth_host": host,
            "auth_service": service,
            "value": value,
            "first_seen": str(provenance.get("first_seen") or row.get("added_at") or ""),
        }

    def load(self) -> list[dict]:
        entries: list[dict] = []
        for row in self.database.get_credentials():
            metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
            provenance = metadata.get(self._PROVENANCE_KEY)
            provenance = provenance if isinstance(provenance, dict) else {}
            if row.get("password"):
                entries.append(self._entry(
                    row, "password", row["password"], provenance.get("password"),
                ))
            if row.get("hash"):
                entries.append(self._entry(
                    row, "nthash", row["hash"], provenance.get("nthash"),
                ))
            materials = metadata.get(self._MATERIALS_KEY)
            if not isinstance(materials, list):
                continue
            for material in materials:
                if not isinstance(material, dict):
                    continue
                kind = material.get("secret_type")
                if kind not in {"aeskey", "ccache", "pfx"} or not material.get("value"):
                    continue
                entries.append(self._entry(
                    row, kind, material["value"], material,
                ))
        return entries

    def list(self) -> list[dict]:
        # Inventory selectors and routing hints are intentionally runtime-only;
        # retain the dedicated validation CLI's existing metadata projection.
        return [{
            key: _auth_usable(entry) if key == "auth_usable" else
            entry.get(key, "domain" if key == "auth_scope" else "")
            for key in _METADATA
        } for entry in self.load()]

    @staticmethod
    def _material_value(cap: Credential):
        value = cap.value
        if cap.channel in (CAP_CCACHE, CAP_PFX):
            value = base64.b64encode(Path(value).read_bytes()).decode("ascii")
        return value

    @staticmethod
    def _provenance(cap: Credential, first_seen: str | None = None) -> dict:
        return {
            "is_machine": cap.is_machine,
            "source_technique": cap.source_technique,
            "auth_usable": cap.auth_usable,
            "auth_scope": cap.auth_scope,
            "auth_host": cap.auth_host,
            "auth_service": cap.auth_service,
            "first_seen": first_seen or datetime.now(timezone.utc).isoformat(),
        }

    def upsert(self, capabilities: Iterable[Capability]) -> None:
        credentials = [cap for cap in capabilities if isinstance(cap, Credential) and cap.secret]
        for cap in credentials:
            principal, domain = self._identity(cap.principal, cap.domain)
            rows = self.database.get_credentials()
            domain = self._canonical_domain(domain, rows)
            scope = cap.auth_scope if cap.auth_scope in {"domain", "local"} else "local"
            if cap.is_machine and scope == "domain":
                scope = "machine"
            local_host = (cap.auth_host or None) if scope == "local" else None
            row = next((item for item in rows if (
                item.get("username"), item.get("domain"), item.get("scope"), item.get("local_host")
            ) == (principal, domain, scope, local_host)), None)
            metadata = dict(row.get("metadata") or {}) if row else {}
            value = self._material_value(cap)
            updates = {}
            if cap.secret_type in {"password", "nthash"}:
                field = "password" if cap.secret_type == "password" else "hash"
                provenance = metadata.get(self._PROVENANCE_KEY)
                provenance = dict(provenance) if isinstance(provenance, dict) else {}
                previous = provenance.get(cap.secret_type)
                first_seen = previous.get("first_seen") if isinstance(previous, dict) else None
                provenance[cap.secret_type] = self._provenance(cap, first_seen)
                metadata[self._PROVENANCE_KEY] = provenance
                updates[field] = value
            elif cap.secret_type in {"aeskey", "ccache", "pfx"}:
                materials = metadata.get(self._MATERIALS_KEY)
                materials = list(materials) if isinstance(materials, list) else []
                identity = (cap.secret_type, cap.auth_scope, cap.auth_host, cap.auth_service)
                existing = next((item for item in materials if isinstance(item, dict) and (
                    item.get("secret_type"), item.get("auth_scope", "domain"),
                    item.get("auth_host", ""), item.get("auth_service", "")
                ) == identity), None)
                first_seen = existing.get("first_seen") if existing else None
                material = {"secret_type": cap.secret_type, "value": value,
                            **self._provenance(cap, first_seen)}
                if existing is None:
                    materials.append(material)
                else:
                    materials[materials.index(existing)] = material
                metadata[self._MATERIALS_KEY] = materials
            else:
                continue
            updates["metadata"] = metadata
            if row:
                self.database.update_credential_record(row["account_ref"], updates)
            else:
                self.database.add_credential(
                    principal,
                    password=updates.get("password"),
                    domain=domain,
                    hash_value=updates.get("hash"),
                    name=principal,
                    metadata=metadata,
                    scope=scope,
                    local_host=local_host,
                )

    def clear(self) -> None:
        self.database.clear_all_credentials()

    def export_file(self, index: int, destination: Path) -> dict:
        entries = self.load()
        if index < 0 or index >= len(entries):
            raise ValueError("credential_index_invalid")
        entry = entries[index]
        kind = entry.get("secret_type")
        if kind not in {"pfx", "ccache"}:
            raise ValueError("credential_not_file")
        try:
            material = base64.b64decode(entry["value"], validate=True)
        except (KeyError, ValueError, TypeError, binascii.Error) as exc:
            raise ValueError("credential_material_invalid") from exc
        if not material:
            raise ValueError("credential_material_invalid")
        destination = Path(destination)
        fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(material)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        return {"exported": True, "file": str(destination),
                "secret_type": kind, "principal": entry["principal"]}

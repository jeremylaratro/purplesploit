"""One runtime/credential factory for registry-backed web, CLI, and TUI."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from purplesploit.registry import Runtime
from purplesploit.services.credentials import CredentialResolver
from purplesploit.services.validation_jobs import PublicError, PublicNotFound
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import (
    CredentialStore, FrameworkCredentialStore,
)
from purplesploit.validation.executors.base import AuthorizedLabProvider, SubprocessRunner


SECRET_CONFIG_FIELDS = frozenset({"password", "nt_hash", "aes_key"})


def parse_registry_config(assignments) -> dict:
    """Parse CLI/TUI ``KEY=VALUE`` config with the HTTP API's exact types."""
    from purplesploit.services.validation_api import (
        _BOOL_FIELDS, _CONFIG_FIELDS, _INT_FIELDS, _STR_FIELDS,
        _STRLIST_FIELDS, _check_types,
    )

    config = {}
    for item in assignments or ():
        name, separator, value = str(item).partition("=")
        if not separator or not name:
            raise PublicError("invalid_config_assignment")
        if name in SECRET_CONFIG_FIELDS:
            raise PublicError("secret config must use credential input")
        if name not in _CONFIG_FIELDS:
            raise PublicError("unsupported config field")
        if name in _BOOL_FIELDS:
            token = value.strip().lower()
            if token in {"1", "true", "yes", "on", "enabled"}:
                parsed = True
            elif token in {"0", "false", "no", "off", "disabled"}:
                parsed = False
            else:
                raise PublicError("field_type_invalid")
        elif name in _INT_FIELDS:
            try:
                parsed = int(value)
            except ValueError:
                raise PublicError("field_type_invalid") from None
        elif name in _STRLIST_FIELDS:
            parsed = [entry.strip() for entry in value.split(",") if entry.strip()]
        else:
            parsed = value
        config[name] = parsed
    _check_types(config, str_=_STR_FIELDS, bool_=_BOOL_FIELDS,
                 int_=_INT_FIELDS, strlist=_STRLIST_FIELDS)
    return config


def safe_capability_label(cap_id: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in cap_id).strip("-")[:64] or "cap"


def consume_registry_result(broker, result, services=None) -> None:
    """Project one broker result into canonical sinks, then release private state.

    Web, CLI, and TUI must all have the same source/sink behavior.  Keeping this
    boundary here prevents a surface from rendering a successful audit and then
    silently discarding the execution, observations, findings, and assessment
    links needed by the dashboard and exports.
    """
    job_id = getattr(result, "job_id", "")
    if not job_id:
        return
    try:
        if services is not None:
            services.ingest_registry_execution(
                result.to_dict(), broker.private(job_id), broker.provenance(job_id),
            )
    except Exception as exc:  # sink failures never mutate the execution outcome
        from purplesploit.services.validation_jobs import log_private_failure

        log_private_failure("registry result ingestion", exc)
    finally:
        broker.release(job_id)


def normalize_registry_target(cap_id: str, target):
    """Normalize the public target grammar identically on every surface."""
    if target is None or not cap_id.startswith("module/") or isinstance(target, dict):
        return target
    if not isinstance(target, str):
        raise PublicError("target must be a string or object")
    return {"type": "web" if "://" in target else "network",
            "url" if "://" in target else "ip": target}


class RegistryRuntimeFactory:
    """Build the exact same Runtime and CredentialResolver for every frontend.

    Callers may select trusted local output/store paths. HTTP callers simply omit
    them, keeping all paths pinned under ``data_dir``.
    """

    def __init__(self, framework, data_dir: str | Path):
        self.framework = framework
        self.data_dir = Path(data_dir)

    def _credential_store(self, output: Path, store_dir: Path,
                          store_file: Path | None, *, explicit: bool):
        if not explicit and self.framework is not None and getattr(
                self.framework, "database", None) is not None:
            return FrameworkCredentialStore(self.framework.database)
        config = self._store_config(output, store_dir, store_file)
        return CredentialStore.from_config(config)

    def credential_resolver(self, *, output_dir: str | Path | None = None,
                            cred_store_dir: str | Path | None = None,
                            cred_store_file: str | Path | None = None):
        output = Path(output_dir) if output_dir is not None else self.data_dir / "registry-runs"
        store_dir = Path(cred_store_dir) if cred_store_dir is not None else output / "cred-store"
        store_file = Path(cred_store_file) if cred_store_file is not None else None
        store = self._credential_store(
            output, store_dir, store_file,
            explicit=cred_store_dir is not None or cred_store_file is not None,
        )
        return CredentialResolver(store)

    def resolve_target(self, cap_id: str, target):
        """Resolve a public inventory name/identifier into canonical run context."""
        if (cap_id == "aranum/fleet-privesc" and target == "@inventory"
                and self.framework is not None
                and getattr(self.framework, "database", None) is not None):
            return {
                "hosts": [
                    item["identifier"]
                    for item in self.framework.database.get_targets()
                    if item.get("type") == "network" and item.get("identifier")
                ],
                "source": "managed-target-inventory",
            }
        if isinstance(target, str) and self.framework is not None and getattr(
                self.framework, "database", None) is not None:
            row = next((item for item in self.framework.database.get_targets()
                        if target in {item.get("identifier"), item.get("name")}), None)
            if row is not None:
                identifier = row.get("identifier")
                if cap_id.startswith("module/"):
                    return {
                        "type": row.get("type") or "network",
                        "name": row.get("name") or identifier,
                        "url" if row.get("type") == "web" else "ip": identifier,
                    }
                return identifier
        return normalize_registry_target(cap_id, target)

    def bind_validation_config(self, cap_id: str, config: dict, target,
                               credential_ref: dict | None) -> dict:
        """Fill validation scope only from selected canonical inventory records."""
        values = dict(config or {})
        if cap_id == "validation/SECRETS-SCAN" or not cap_id.startswith("validation/"):
            return values
        target_row = None
        if isinstance(target, str) and self.framework is not None and getattr(
                self.framework, "database", None) is not None:
            target_row = next((item for item in self.framework.database.get_targets()
                               if target in {item.get("identifier"), item.get("name")}), None)
        metadata = target_row.get("metadata") if target_row and isinstance(
            target_row.get("metadata"), dict) else {}
        credential_ref = credential_ref or {}
        if not values.get("domain"):
            values["domain"] = metadata.get("domain") or credential_ref.get("domain")
        if not values.get("dc_ip"):
            values["dc_ip"] = (metadata.get("dc_ip") or credential_ref.get("dc_ip")
                               or credential_ref.get("dcip"))
            if not values.get("dc_ip") and target_row and metadata.get("role") == "domain_controller":
                values["dc_ip"] = target_row.get("identifier")
        return {key: value for key, value in values.items() if value is not None}

    def build(self, cap_id: str, config: dict | None = None, *,
              illustrative: bool = False, output_dir: str | Path | None = None,
              cred_store_dir: str | Path | None = None,
              cred_store_file: str | Path | None = None,
              timeout: int | None = None, surface_kind: str | None = None):
        if not isinstance(cap_id, str) or not cap_id:
            raise PublicError("id is required")
        if config is None:
            config = {}
        if not isinstance(config, dict):
            raise PublicError("config must be an object")

        output = Path(output_dir) if output_dir is not None else (
            self.data_dir / "registry-runs" / safe_capability_label(cap_id) / uuid4().hex
        )
        store_dir = Path(cred_store_dir) if cred_store_dir is not None else output / "cred-store"
        store_file = Path(cred_store_file) if cred_store_file is not None else None
        store = self._credential_store(
            output, store_dir, store_file,
            explicit=cred_store_dir is not None or cred_store_file is not None,
        )
        effective_timeout = timeout if timeout is not None else config.get("tool_timeout_s", 300)
        if not isinstance(effective_timeout, int) or isinstance(effective_timeout, bool) or effective_timeout <= 0:
            raise PublicError("tool_timeout_s must be a positive integer")
        runner = SubprocessRunner(default_timeout=effective_timeout)

        if cap_id.startswith("module/"):
            return Runtime(framework=self.framework, output_dir=output,
                           command_runner=runner), CredentialResolver(store)

        if cap_id == "validation/SECRETS-SCAN":
            authorized = config.get("authorized", True)
            if type(authorized) is not bool:
                raise PublicError("authorized must be a boolean")
            return Runtime(framework=self.framework, output_dir=output,
                           command_runner=runner,
                           authorizer=AuthorizedLabProvider(authorized)), CredentialResolver(store)

        if surface_kind != "technique" and not cap_id.startswith("validation/"):
            return Runtime(framework=self.framework, output_dir=output,
                           command_runner=runner), CredentialResolver(store)

        values = self._validated_config(config)
        if illustrative and (not values.get("domain") or not values.get("dc_ip")):
            values.update(domain="example.test", dc_ip="<dc-ip>")
        if not values.get("domain") or not values.get("dc_ip"):
            raise PublicError("validation capabilities require config.domain and config.dc_ip")
        values.update(output_dir=output, cred_store_dir=str(store_dir))
        if store_file is not None:
            values["cred_store_file"] = str(store_file)
        cfg = ValidationConfig(**values)
        # Private by design: dataclass replacements retain the canonical store,
        # while redacted/public config serialization omits private fields.
        cfg._credential_store = store
        runtime = Runtime(
            framework=self.framework,
            validation_config=cfg,
            output_dir=cfg.output_dir,
            command_runner=runner,
            authorizer=AuthorizedLabProvider(bool(cfg.authorized)),
        )
        return runtime, CredentialResolver(store)

    def _store_config(self, output: Path, store_dir: Path, store_file: Path | None):
        return SimpleNamespace(output_dir=output, cred_store_dir=str(store_dir),
                               cred_store_file=str(store_file) if store_file else None)

    @staticmethod
    def _validated_config(config: dict) -> dict:
        from purplesploit.services.validation_api import (
            _BOOL_FIELDS, _CONFIG_FIELDS, _INT_FIELDS, _STR_FIELDS,
            _STRLIST_FIELDS, _check_types,
        )

        unknown = set(config) - _CONFIG_FIELDS
        if unknown:
            raise PublicError(f"unsupported config field: {sorted(unknown)[0]}")
        _check_types(config, str_=_STR_FIELDS, bool_=_BOOL_FIELDS,
                     int_=_INT_FIELDS, strlist=_STRLIST_FIELDS)
        return {name: value for name, value in config.items()
                if name in _CONFIG_FIELDS and value is not None}


__all__ = [
    "PublicError", "PublicNotFound", "RegistryRuntimeFactory",
    "normalize_registry_target", "parse_registry_config", "safe_capability_label",
]

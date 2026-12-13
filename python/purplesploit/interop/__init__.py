"""Offline interchange adapters for external assessment data.

Adapters load on demand so a lightweight caller can import BloodHound data
without also installing dependencies used only by other interchange formats.
"""

from importlib import import_module


_EXPORTS = {
    "aranum": ("AranumBundle", "import_aranum_bundle", "seed_auto_enum"),
    "ad_ingest": ("ingest_ad",),
    "ad_identity": ("IdentityIndex", "active_nodes"),
    "ad_redaction": ("redact", "is_secret_key"),
    "aranum_overlay": ("overlay_aranum",),
    "ldapdomaindump": ("import_ldapdomaindump",),
    "bloodyad": ("import_bloodyad",),
    "attack_formats": (
        "AttackImportResult", "export_graph_csv", "export_graph_json",
        "export_navigator_layer", "export_stix_bundle", "import_graph_csv",
        "import_graph_json", "import_navigator_layer", "import_stix_bundle",
        "validate_stix_bundle",
    ),
    "bloodhound": ("export_bloodhound", "import_bloodhound"),
    "canonical": (
        "CanonicalDocument", "MappingResult", "export_csv", "export_defectdojo",
        "export_sarif", "import_csv", "import_defectdojo", "import_sarif",
        "validate_document",
    ),
    "derive": ("DerivationResult", "derive_from_bundle"),
    "importers": ("ImportResult", "ImporterRegistry", "default_registry"),
    "sarif": ("import_aranum_sarif",),
}
_MODULE_FOR = {name: module for module, names in _EXPORTS.items() for name in names}
__all__ = sorted(_MODULE_FOR)


def __getattr__(name):
    module = _MODULE_FOR.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))

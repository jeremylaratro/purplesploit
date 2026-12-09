"""Canonical parameter schema for the unified capability registry (S1).

The registry describes capabilities from two historically separate worlds with
ONE vocabulary so every surface (CLI / TUI / web) pulls parameters and
credentials identically:

* the *module framework* (``core/parameters.py`` :class:`ParameterType` --
  ``string/integer/boolean/path/url/ip/port/list``), and
* the *validation engine* (``validation/recommend.py`` :data:`PARAM_KINDS` --
  ``principal_name/computer_name/escalation_target/target_host/spn/share/free``).

:class:`CanonicalParamSpec` is the SUPERSET that reconciles both. Short forms
are used for the core scalar types (``str/int/bool`` for
``string/integer/boolean``) and the validation kinds pass through unchanged, so
the union is a single, closed vocabulary (:data:`CANONICAL_KINDS`).

A spec is a *description of an input*, never a value. ``default`` is the module
option default or the validation recommended default -- it is a non-secret
default by construction (secrets are never ParamSpecs in the validation world,
and a module's secret option defaults to ``None``). ``to_dict`` is therefore
safe to hand to any surface.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

# BLOCKER-1 (round 3): secret-key classification has ONE source of truth -- the
# canonical core.secrets.is_secret_key (regex covering password/token/secret/
# api_key/private_key/client_secret/webhook/authorization/cookie/hash). The
# registry must NOT keep its own partial heuristic (which missed COOKIE).
from purplesploit.core.secrets import is_secret_key as _canonical_is_secret_key


# Core scalar kinds (short forms) + the validation semantic kinds. Closed set.
_CORE_KINDS = frozenset({"str", "int", "bool", "path", "url", "ip", "port", "list"})
_VALIDATION_KINDS = frozenset({
    "principal_name", "computer_name", "escalation_target", "target_host",
    "spn", "share", "credential_selector", "free",
})
CANONICAL_KINDS = _CORE_KINDS | _VALIDATION_KINDS

# core/parameters.py ParameterType.value -> canonical kind.
_PARAMETER_TYPE_TO_CANONICAL = {
    "string": "str",
    "integer": "int",
    "boolean": "bool",
    "path": "path",
    "url": "url",
    "ip": "ip",
    "port": "port",
    "list": "list",
}

# Capability source worlds.
SOURCE_MODULE = "module"
SOURCE_VALIDATION = "validation"
SOURCE_ARANUM = "aranum"

def is_secret_name(name: str) -> bool:
    """Canonical secret-name classification (delegates to core.secrets)."""
    return _canonical_is_secret_key(name)


@dataclass(frozen=True)
class CanonicalParamSpec:
    """One capability input, described uniformly for every surface.

    ``name``        -- the parameter name a surface renders and ``submit`` keys on.
    ``kind``        -- one of :data:`CANONICAL_KINDS`.
    ``default``     -- the PUBLIC default a surface may render. For a secret
                       parameter this is FORCED to ``None`` (BLOCKER-1): a secret
                       default/pre-bound value must never reach the public schema.
                       Its real pre-bound value lives in a private binding map on
                       the ``PreparedCapability``, out of the public schema.
    ``required``    -- the operator must supply a value (unless a default or a
                       private pre-bound value satisfies it).
    ``source``      -- which world this parameter came from.
    ``secret``      -- the input carries secret material; the public default is
                       suppressed and a surface must mask any entry.
    ``resolved``    -- a non-secret boolean INDICATOR that a value for this param
                       was pre-bound from the invocation's target/credential
                       context (so a surface can show "resolved" without the value).
    """
    name: str
    kind: str
    description: str = ""
    required: bool = False
    default: Any = None
    choices: Optional[tuple] = None
    credential_types: Optional[tuple[str, ...]] = None
    rationale: str = ""
    source: str = SOURCE_MODULE
    secret: bool = False
    resolved: bool = False

    def __post_init__(self) -> None:
        if self.kind not in CANONICAL_KINDS:
            raise ValueError(f"unknown canonical param kind: {self.kind!r}")
        if self.credential_types is not None:
            allowed = {"password", "nthash", "aeskey", "ccache", "pfx"}
            if self.kind != "credential_selector" or not self.credential_types:
                raise ValueError("credential_types require a credential_selector")
            if any(kind not in allowed for kind in self.credential_types):
                raise ValueError("unknown credential material type")
        # BLOCKER-1: a secret parameter NEVER carries a public default. Neutralize
        # it here so every construction path (factories, dataclasses.replace) is
        # safe, not just the factories below.
        if self.secret and self.default is not None:
            object.__setattr__(self, "default", None)

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly PUBLIC description. Never includes a secret default."""
        return {
            "name": self.name,
            "kind": self.kind,
            "description": self.description,
            "required": self.required,
            "default": None if self.secret else self.default,
            "choices": list(self.choices) if self.choices is not None else None,
            "credential_types": (list(self.credential_types)
                                 if self.credential_types is not None else None),
            "rationale": self.rationale,
            "source": self.source,
            "secret": self.secret,
            "resolved": self.resolved,
        }


def from_module_option(name: str, option: dict[str, Any]) -> CanonicalParamSpec:
    """Build a canonical spec from one ``BaseModule.options`` entry.

    The module option dict is ``{value, required, description, default, [type]}``;
    ``type`` (a :class:`ParameterType` value) is present only for the newer
    parameter system. Legacy options without ``type`` default to ``str``.
    """
    ptype = option.get("type")
    kind = _PARAMETER_TYPE_TO_CANONICAL.get(str(ptype), "str")
    # Honor explicit per-option secret metadata, else the canonical classifier.
    secret = bool(option.get("secret")) or is_secret_name(name)
    return CanonicalParamSpec(
        name=name,
        kind=kind,
        description=str(option.get("description") or ""),
        required=bool(option.get("required", False)),
        default=option.get("default"),
        source=SOURCE_MODULE,
        secret=secret,
    )


def from_validation_paramspec(spec: Any) -> CanonicalParamSpec:
    """Build a canonical spec from a validation :class:`ParamSpec`.

    Validation ``ParamSpec.kind`` is already in the validation vocabulary, which
    is part of the canonical superset, so it passes through unchanged. Validation
    specs never contain bearer values: a credential selector is a public stable
    reference whose accepted material kinds may be described safely. Therefore
    ``secret`` remains ``False`` here.
    """
    choices = tuple(spec.choices) if getattr(spec, "choices", None) else None
    return CanonicalParamSpec(
        name=spec.name,
        kind=spec.kind,
        description=str(getattr(spec, "description", "") or ""),
        required=bool(getattr(spec, "required", True)),
        default=getattr(spec, "recommended", None),
        choices=choices,
        credential_types=getattr(spec, "credential_types", None),
        rationale=str(getattr(spec, "rationale", "") or ""),
        source=SOURCE_VALIDATION,
        secret=False,
    )

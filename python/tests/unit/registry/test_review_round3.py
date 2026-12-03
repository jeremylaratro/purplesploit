"""Round-3 residual fixes as structural guarantees:
BLOCKER-1 (COOKIE via canonical classifier), BLOCKER-2 (no leaky aranum in
default build), HIGH-1 (identity from operator inputs), HIGH-2 (single provider
guard + non-echoing coercion), HIGH-3 (invocation beats persisted default),
MEDIUM (driver falsy coercion)."""
from __future__ import annotations

import json

import pytest

from purplesploit.registry import (CapabilityRegistry, PreparedCapability,
                                    CapabilitySpec, make_job_result,
                                    InputValidationError, ProviderError,
                                    get_diagnostic)
from purplesploit.registry.adapters import (ModuleCapabilityAdapter,
                                             ExecutorCapabilityAdapter)
from purplesploit.registry.drivers import RegistryDriver
from purplesploit.registry.schema import CanonicalParamSpec

from ._helpers import (make_framework, make_runtime, make_validation_config,
                       CookieDefaultModule, RaisingInitModule,
                       PersistedCredTargetModule, SliceEnumModule,
                       SecretHostIdentityExecutor, RaisingParamSpecsExecutor,
                       SENTINEL_COOKIE, SENTINEL_IDENTITY, SENTINEL_PREPARE,
                       PERSISTED_RHOST, PERSISTED_DOMAIN, PERSISTED_PASSWORD)


# -- BLOCKER-1: COOKIE now classified secret via the canonical source of truth --
def test_cookie_persisted_default_absent_from_schema_and_form(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/cookie", CookieDefaultModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/cookie", CookieDefaultModule))
    prepared = reg.prepare("module/test/cookie", make_runtime(framework=fw))
    blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults(), default=str)
    assert SENTINEL_COOKIE not in blob
    cookie = next(p for p in prepared.schema() if p.name == "COOKIE")
    assert cookie.secret is True and cookie.default is None


# -- HIGH-1: public identity comes from operator inputs, not provider receipt ----
def test_executor_identity_from_operator_inputs_not_provider(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("SECRET-HOST-TEST", SecretHostIdentityExecutor))
    rt = make_runtime(validation_config=make_validation_config(tmp_path))
    result = reg.prepare("validation/SECRET-HOST-TEST", rt,
                         {"host": "operator-host.lab"}).submit({})
    blob = json.dumps(result.to_dict()) + json.dumps(result.public, default=str)
    assert SENTINEL_IDENTITY not in blob                 # provider value NOT trusted
    assert result.public["target"]["host"] == "operator-host.lab"   # operator input
    assert result.public["target"]["domain"] == "lab.local"
    # the provider's secret host IS in the private receipt (meaningful absence)
    assert SENTINEL_IDENTITY in json.dumps(result.private.receipt, default=str)


# -- HIGH-2: single provider-boundary guard covers prepare-time exceptions -------
def test_module_construction_exception_is_coded_and_private(tmp_path):
    fw = make_framework(tmp_path)
    reg = CapabilityRegistry()
    # register the adapter directly: construction happens at prepare, not register.
    reg.register(ModuleCapabilityAdapter("test/raise_init", RaisingInitModule))
    with pytest.raises(ProviderError) as ei:
        reg.prepare("module/test/raise_init", make_runtime(framework=fw))
    assert ei.value.code == "prepare_failed"
    assert SENTINEL_PREPARE not in str(ei.value)          # no exception text leaks
    assert SENTINEL_PREPARE in (get_diagnostic(ei.value.diagnostic_id) or "")


def test_executor_param_specs_exception_is_coded_and_private(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("RAISING-PARAMSPECS-TEST",
                                           RaisingParamSpecsExecutor))
    rt = make_runtime(validation_config=make_validation_config(tmp_path))
    with pytest.raises(ProviderError) as ei:
        reg.prepare("validation/RAISING-PARAMSPECS-TEST", rt, {"host": "h"})
    assert ei.value.code == "prepare_failed"
    assert SENTINEL_PREPARE not in str(ei.value)
    assert SENTINEL_PREPARE in (get_diagnostic(ei.value.diagnostic_id) or "")


def test_invalid_integer_does_not_echo_the_value():
    spec = CapabilitySpec(id="x/y", name="y", category="c", surface_kind="module",
                          execution_mode="sync")
    params = [CanonicalParamSpec(name="port", kind="port", required=False)]
    prepared = PreparedCapability(
        spec, params, lambda provided: make_job_result("x/y", "module", "success", {}))
    with pytest.raises(InputValidationError) as ei:
        prepared.submit({"port": "notaport-SECRETISH"})
    assert "notaport-SECRETISH" not in str(ei.value)      # value never echoed
    assert "invalid_integer" in str(ei.value)


# -- HIGH-3: invocation target/credential beats a persisted default --------------
def _persist_registry(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/persist", PersistedCredTargetModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/persist", PersistedCredTargetModule))
    return fw, reg


def test_invocation_target_cred_beat_persisted_default(tmp_path):
    fw, reg = _persist_registry(tmp_path)
    result = reg.prepare(
        "module/test/persist", make_runtime(framework=fw),
        {"type": "network", "ip": "10.0.0.5", "name": "n"},
        {"username": "svc", "domain": "INVOCATION.LAB",
         "password": "Inv0cationP@ss"}).submit({})
    data = result.private["data"]
    # non-secret fields are observable: invocation beats persisted
    assert data["seen_rhost"] == "10.0.0.5" and data["seen_rhost"] != PERSISTED_RHOST
    assert data["seen_domain"] == "INVOCATION.LAB" and data["seen_domain"] != PERSISTED_DOMAIN
    # the persisted secret PASSWORD did not survive: the current (invocation) value
    # is the one used (and framework-redacted), and the persisted default is gone.
    assert data["seen_password"] == "[redacted]"          # current value redacted
    assert PERSISTED_PASSWORD not in json.dumps(result.private, default=str)


def test_submitted_input_beats_invocation_and_persisted(tmp_path):
    fw, reg = _persist_registry(tmp_path)
    result = reg.prepare(
        "module/test/persist", make_runtime(framework=fw),
        {"type": "network", "ip": "10.0.0.5", "name": "n"},
        {"username": "svc", "password": "Inv0cationP@ss"}).submit({"RHOST": "10.0.0.7"})
    assert result.private["data"]["seen_rhost"] == "10.0.0.7"   # submitted wins


# -- MEDIUM: driver no longer coerces falsy inputs -------------------------------
def test_driver_run_rejects_falsy_non_none_inputs(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule))
    driver = RegistryDriver(reg)
    rt = make_runtime(framework=fw)
    for bad in ([], "", 0):
        with pytest.raises(InputValidationError):
            driver.run("module/test/slice_enum", rt, bad)

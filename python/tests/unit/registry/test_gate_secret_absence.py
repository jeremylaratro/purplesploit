"""FREEZE-GATE (a), EXPANDED: a sentinel secret is proven ABSENT from the public
result envelope across every leak path the review found -- executor reveal,
module stdout, module-controlled execution fields (argv/tool/artifact/error),
exception text, secret DEFAULTS in the schema/form, executor receipt
errors/identity, and generic serialization (asdict/vars). Each test also proves
the secret is genuinely PRESENT privately, so the absence check is non-vacuous."""
from __future__ import annotations

import dataclasses
import json

from purplesploit.registry import (CapabilityRegistry, ExecutorCapabilityAdapter,
                                    ModuleCapabilityAdapter)

from ._helpers import (make_framework, make_runtime, make_validation_config,
                       ScriptedLapsRunner, SentinelStdoutModule,
                       LeakyExecFieldsModule, RaisingModule,
                       PersistedSecretDefaultModule, SentinelReceiptExecutor,
                       SENTINEL_LAPS, SENTINEL_STDOUT, OPERATOR_PASSWORD,
                       SENTINEL_EXECFIELD, SENTINEL_EXC, SENTINEL_DBDEFAULT,
                       SENTINEL_RECEIPT)
from purplesploit.validation.executors import REGISTRY as EXECUTORS


def _public_blob(result) -> str:
    # Everything a surface can serialize from the envelope, PLUS generic
    # serialization paths (HIGH-4): asdict/vars must not reach a private product.
    return "\n".join([
        json.dumps(result.to_dict(), default=str),
        json.dumps(result.public, default=str),
        json.dumps(dataclasses.asdict(result), default=str),
        str(vars(result)),
    ])


def test_executor_reveal_secret_absent_from_public_receipt(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner(SENTINEL_LAPS))
    result = reg.prepare("validation/LAPS", rt, {"host": "dc01.lab.local"}).submit({})

    assert result.status == "complete"
    blob = _public_blob(result)
    # ABSENT from everything public:
    assert SENTINEL_LAPS not in blob
    assert OPERATOR_PASSWORD not in blob          # operator cred also never leaks
    # PRESENT privately (recovered Credential value) -> absence is meaningful:
    private_caps = str([getattr(c, "value", c) for c in result.private.capabilities])
    assert SENTINEL_LAPS in private_caps


def test_module_stdout_secret_absent_from_public_projection(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/sentinel", SentinelStdoutModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/sentinel", SentinelStdoutModule))
    result = reg.prepare("module/test/sentinel", make_runtime(framework=fw)).submit({})

    blob = _public_blob(result)
    # ABSENT from the public projection:
    assert SENTINEL_STDOUT not in blob
    # PRESENT in the private raw result (stdout/output/data) -> meaningful:
    assert SENTINEL_STDOUT in json.dumps(result.private, default=str)


def test_naive_projection_would_leak_proving_boundary_is_load_bearing(tmp_path):
    """If the adapter surfaced the raw module result, the sentinel WOULD leak.

    This pins the leak boundary: the exclusion in _project_module_result is the
    only thing keeping the stdout secret out of the public envelope."""
    fw = make_framework(tmp_path)
    fw.register_module("test/sentinel", SentinelStdoutModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/sentinel", SentinelStdoutModule))
    result = reg.prepare("module/test/sentinel", make_runtime(framework=fw)).submit({})
    naive = json.dumps(result.private, default=str)   # the raw result a naive adapter would emit
    assert SENTINEL_STDOUT in naive                    # confirms the fixture really leaks
    assert SENTINEL_STDOUT not in json.dumps(result.to_dict())  # real envelope does not


# -- BLOCKER-2: module-controlled VALUES (argv/tool/artifact/error/timestamp) ----
def test_module_execution_field_secrets_absent_from_public(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/leaky", LeakyExecFieldsModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/leaky", LeakyExecFieldsModule))
    result = reg.prepare("module/test/leaky", make_runtime(framework=fw)).submit({})
    blob = _public_blob(result)
    assert SENTINEL_EXECFIELD not in blob          # argv/tool/artifact/error/started_at
    assert SENTINEL_EXECFIELD in json.dumps(result.private, default=str)  # present privately


# -- BLOCKER-2: exception text ---------------------------------------------------
def test_module_exception_text_absent_from_public(tmp_path):
    # The framework catches a module's run() exception and folds the message into
    # a framework `error` string (status 'failed'); the projection drops that free
    # text and surfaces only an opaque code. The sentinel never reaches public.
    fw = make_framework(tmp_path)
    fw.register_module("test/raise", RaisingModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/raise", RaisingModule))
    result = reg.prepare("module/test/raise", make_runtime(framework=fw)).submit({})
    assert result.status in {"failed", "error"}
    assert result.public.get("error_code") in {"module_failed", "module_exception"}
    assert "error" not in result.public            # no free-text error field at all
    blob = _public_blob(result)
    assert SENTINEL_EXC not in blob
    assert SENTINEL_EXC in json.dumps(result.private, default=str)  # error text is private


# -- BLOCKER-1: secret DEFAULTS in the schema/form -------------------------------
def test_persisted_secret_default_absent_from_schema_and_form(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/dbdefault", PersistedSecretDefaultModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/dbdefault", PersistedSecretDefaultModule))
    prepared = reg.prepare("module/test/dbdefault", make_runtime(framework=fw))
    blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults(), default=str)
    assert SENTINEL_DBDEFAULT not in blob
    # the PASSWORD spec is present but its public default is suppressed
    pw = next(p for p in prepared.schema() if p.name == "PASSWORD")
    assert pw.secret is True and pw.default is None


def test_credential_ref_password_absent_from_module_form(tmp_path):
    from ._helpers import RequiresTargetCredModule
    fw = make_framework(tmp_path)
    fw.register_module("test/needs", RequiresTargetCredModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/needs", RequiresTargetCredModule))
    prepared = reg.prepare(
        "module/test/needs", make_runtime(framework=fw),
        {"type": "network", "ip": "10.0.0.9", "name": "n"},
        {"username": "svc", "password": "Cr3dRefP@ss"})
    blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults(), default=str)
    assert "Cr3dRefP@ss" not in blob            # credential password never in the form
    pw = next(p for p in prepared.schema() if p.name == "PASSWORD")
    assert pw.default is None and pw.resolved is True   # masked, only "resolved" shown
    rhost = next(p for p in prepared.schema() if p.name == "RHOST")
    assert rhost.default == "10.0.0.9"          # non-secret target value IS shown


# -- HIGH-2: executor receipt errors/identity ------------------------------------
def test_executor_receipt_sentinel_absent_from_public(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("SENTINEL-RECEIPT-TEST", SentinelReceiptExecutor))
    rt = make_runtime(validation_config=make_validation_config(tmp_path))
    result = reg.prepare("validation/SENTINEL-RECEIPT-TEST", rt,
                         {"host": "dc01.lab.local"}).submit({})
    blob = _public_blob(result)
    assert SENTINEL_RECEIPT not in blob            # errors->codes, identity allowlisted
    codes = result.public.get("error_codes")
    assert all(SENTINEL_RECEIPT not in c for c in codes)  # every error collapsed
    assert "unspecified" in codes                  # the sentinel error -> opaque code
    target = result.public.get("target")           # operator-derived identity only
    assert target.get("host") == "dc01.lab.local" and "leak_field" not in target
    # present privately in the raw receipt (errors + non-allowlisted identity field)
    private_receipt = json.dumps(result.private.receipt, default=str)
    assert SENTINEL_RECEIPT in private_receipt


# -- HIGH-4: generic serialization can't reach a private sentinel ----------------
def test_generic_serialization_cannot_reach_private(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/sentinel", SentinelStdoutModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/sentinel", SentinelStdoutModule))
    result = reg.prepare("module/test/sentinel", make_runtime(framework=fw)).submit({})
    # JobResult has NO private field -> asdict/vars cannot traverse to it.
    assert SENTINEL_STDOUT not in json.dumps(dataclasses.asdict(result), default=str)
    assert SENTINEL_STDOUT not in str(vars(result))
    assert "_private" not in vars(result)          # no private member on the object
    assert SENTINEL_STDOUT in json.dumps(result.private, default=str)  # still reachable by job id

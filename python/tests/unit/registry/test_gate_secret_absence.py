"""FREEZE-GATE (a): a sentinel secret -- one as an executor reveal AND one
printed to a module's stdout -- is proven ABSENT from the public result
envelope. Each test also proves the secret is genuinely PRESENT privately, so
the absence assertion is non-vacuous (mutation: leak it -> the test fails)."""
from __future__ import annotations

import json

from purplesploit.registry import CapabilityRegistry
from purplesploit.registry.adapters import (ExecutorCapabilityAdapter,
                                             ModuleCapabilityAdapter)
from purplesploit.validation.executors import REGISTRY as EXECUTORS

from ._helpers import (make_framework, make_runtime, make_validation_config,
                       ScriptedLapsRunner, SentinelStdoutModule,
                       SENTINEL_LAPS, SENTINEL_STDOUT, OPERATOR_PASSWORD)


def _public_blob(result) -> str:
    # Everything a surface can serialize from the envelope.
    return json.dumps(result.to_dict()) + "\n" + json.dumps(result.public, default=str)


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

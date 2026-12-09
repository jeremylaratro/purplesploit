"""Shared fixtures for registry (S1) tests: fixture modules, a scripted LAPS
runner, and config/runtime builders. Named ``_helpers`` so pytest does not
collect it; the classes are not ``Test*`` so they are never treated as tests.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from purplesploit.core.framework import Framework
from purplesploit.core.module import BaseModule
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import CommandRunner, RunResult
from purplesploit.registry.spec import Runtime


# ------------------------------------------------------------------ sentinels
SENTINEL_STDOUT = "S3NTINEL-STDOUT-3f9a21-LEAKME"
SENTINEL_LAPS = "S3NTINEL-LAPS-7c21ab-LEAKME"
OPERATOR_PASSWORD = "Op3ratorP@ss-distinct"
SENTINEL_EXECFIELD = "S3NTINEL-EXECFIELD-b4d2-LEAKME"   # argv/tool/artifact/error leak
SENTINEL_EXC = "S3NTINEL-EXCEPTION-9a7e-LEAKME"         # exception text leak
SENTINEL_DBDEFAULT = "S3NTINEL-DBDEFAULT-1c8f-LEAKME"   # persisted secret default
SENTINEL_RECEIPT = "S3NTINEL-RECEIPT-55ab-LEAKME"       # executor receipt error/identity
SENTINEL_COOKIE = "S3NTINEL-COOKIE-7e0d-LEAKME"         # COOKIE persisted default (BLOCKER-1)
SENTINEL_IDENTITY = "S3NTINEL-IDENTITY-2b9c-LEAKME"     # secret in allowlisted identity (HIGH-1)
SENTINEL_PREPARE = "S3NTINEL-PREPARE-4d1a-LEAKME"       # prepare-time exception text (HIGH-2)
PERSISTED_RHOST = "10.99.99.99"                          # persisted default target (HIGH-3)
PERSISTED_DOMAIN = "PERSISTED.LAB"                        # persisted default cred field (HIGH-3)
PERSISTED_PASSWORD = "P3rsistedDefault-pw"               # persisted default secret (HIGH-3)


# ------------------------------------------------------------------ fixture modules
class SentinelStdoutModule(BaseModule):
    """A module that prints a sentinel secret to stdout/output/data on run().

    The framework redactor only knows sensitive NAMES + known input values, so
    this brand-new stdout secret would leak if the adapter surfaced raw output.
    """

    @property
    def name(self) -> str:
        return "Sentinel Stdout Module"

    @property
    def description(self) -> str:
        return "Emits a sentinel secret to stdout for the leak-boundary gate test"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {}

    def run(self) -> Dict[str, Any]:
        return {
            "success": True,
            "output": f"recovered token = {SENTINEL_STDOUT}",
            "stdout": f"TOKEN={SENTINEL_STDOUT}\n",
            "data": {"blob": SENTINEL_STDOUT, "hosts": []},
        }


class ContextEchoModule(BaseModule):
    """Echoes the RHOST/USERNAME it resolved FROM CONTEXT into its result data.

    It takes no RHOST/USERNAME inputs, so the values come only from the
    per-invocation session view -- making cross-invocation contamination
    observable in the (private) raw result.
    """

    @property
    def name(self) -> str:
        return "Context Echo Module"

    @property
    def description(self) -> str:
        return "Echoes context-resolved target/credential for the isolation gate test"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {
            "RHOST": {"value": None, "required": False,
                      "description": "target host", "default": None},
            "USERNAME": {"value": None, "required": False,
                         "description": "user", "default": None},
        }

    def run(self) -> Dict[str, Any]:
        return {"success": True,
                "data": {"seen_rhost": self.get_option("RHOST"),
                         "seen_user": self.get_option("USERNAME")}}


class LeakyExecFieldsModule(BaseModule):
    """Injects a sentinel into module-controlled result VALUES (argv/tool/artifact/
    error/timestamp). Allowlisting KEYS wouldn't stop these -- the projection must
    expose only fixed enums/numbers/opaque codes (BLOCKER-2)."""

    @property
    def name(self) -> str:
        return "Leaky Exec Fields Module"

    @property
    def description(self) -> str:
        return "Leaks a sentinel via execution argv/tool/artifacts/error"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {}

    def run(self) -> Dict[str, Any]:
        return {
            "success": True,
            "error": SENTINEL_EXECFIELD,
            "execution": {
                "outcome": "success",
                "exit_code": 0,
                "argv_display": ["tool", "--opt", SENTINEL_EXECFIELD],
                "tool": SENTINEL_EXECFIELD,
                "artifacts": [f"/tmp/{SENTINEL_EXECFIELD}.out"],
                "started_at": SENTINEL_EXECFIELD,   # non-ISO -> must be dropped
            },
        }


class RaisingModule(BaseModule):
    """run() raises with a sentinel in the message (exception text must be private)."""

    @property
    def name(self) -> str:
        return "Raising Module"

    @property
    def description(self) -> str:
        return "Raises with a sentinel in the exception text"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {}

    def run(self) -> Dict[str, Any]:
        raise RuntimeError(f"boom with secret {SENTINEL_EXC}")


class PersistedSecretDefaultModule(BaseModule):
    """A module whose PASSWORD option carries a persisted secret DEFAULT.

    Mirrors ``_load_defaults_from_db`` assigning a saved PASSWORD to
    ``option['default']`` -- which must never reach the public schema (BLOCKER-1).
    """

    @property
    def name(self) -> str:
        return "Persisted Secret Default Module"

    @property
    def description(self) -> str:
        return "Carries a persisted secret default in PASSWORD"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {
            "RHOST": {"value": None, "required": False, "description": "h", "default": None},
            "PASSWORD": {"value": None, "required": False, "description": "pw",
                         "default": SENTINEL_DBDEFAULT, "type": "string"},
        }

    def run(self) -> Dict[str, Any]:
        return {"success": True, "data": {}}


class RequiresTargetCredModule(BaseModule):
    """Required RHOST + USERNAME, like impacket/psexec (HIGH-1).

    With a supplied target+credential and submit({}), validation must pass:
    required fields are satisfied by the pre-bound context before the module
    populates them from the per-invocation session view.
    """

    @property
    def name(self) -> str:
        return "Requires Target+Cred Module"

    @property
    def description(self) -> str:
        return "Required RHOST + USERNAME satisfied by context"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "impacket"

    def _init_options(self):
        self.options = {
            "RHOST": {"value": None, "required": True, "description": "host",
                      "default": None, "type": "ip"},
            "USERNAME": {"value": None, "required": True, "description": "user",
                         "default": None, "type": "string"},
            "PASSWORD": {"value": None, "required": False, "description": "pw",
                         "default": None, "type": "string"},
        }

    def run(self) -> Dict[str, Any]:
        return {"success": True,
                "data": {"rhost": self.get_option("RHOST"),
                         "user": self.get_option("USERNAME")}}


class CookieDefaultModule(BaseModule):
    """A COOKIE option whose persisted default is a session secret. The canonical
    classifier flags COOKIE as secret, so its default must be suppressed publicly
    (BLOCKER-1 -- the old local heuristic missed COOKIE)."""

    @property
    def name(self) -> str:
        return "Cookie Default Module"

    @property
    def description(self) -> str:
        return "Carries a persisted COOKIE secret default"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "web"

    def _init_options(self):
        self.options = {
            "URL": {"value": None, "required": False, "description": "u",
                    "default": None, "type": "url"},
            "COOKIE": {"value": None, "required": False, "description": "session cookie",
                       "default": SENTINEL_COOKIE, "type": "string"},
        }

    def run(self) -> Dict[str, Any]:
        return {"success": True, "data": {}}


class RaisingInitModule(BaseModule):
    """__init__ raises with a sentinel -- a prepare-time (construction) exception
    whose text must stay private (HIGH-2). Register via ModuleCapabilityAdapter
    directly (not framework.register_module, which would instantiate at register)."""

    def __init__(self, framework):
        raise RuntimeError(f"construction blew up: {SENTINEL_PREPARE}")

    @property
    def name(self) -> str:
        return "Raising Init Module"

    @property
    def description(self) -> str:
        return "Raises in __init__"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def run(self) -> Dict[str, Any]:
        return {"success": True}


class PersistedCredTargetModule(BaseModule):
    """RHOST/PASSWORD pre-populated with PERSISTED default VALUES (as
    _load_defaults_from_db would). The invocation target/credential must WIN over
    these (HIGH-3): precedence is submitted > invocation > persisted."""

    @property
    def name(self) -> str:
        return "Persisted Cred/Target Module"

    @property
    def description(self) -> str:
        return "Persisted RHOST/PASSWORD must not beat the invocation"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "impacket"

    def _init_options(self):
        # 'value' set == a persisted default already applied at construction.
        # RHOST + DOMAIN are non-secret (observable); PASSWORD is secret (the
        # framework redacts its value, so precedence is proven via RHOST/DOMAIN
        # and the persisted secret is checked for absence).
        self.options = {
            "RHOST": {"value": PERSISTED_RHOST, "required": False, "description": "h",
                      "default": PERSISTED_RHOST, "type": "ip"},
            "DOMAIN": {"value": PERSISTED_DOMAIN, "required": False, "description": "d",
                       "default": PERSISTED_DOMAIN, "type": "string"},
            "PASSWORD": {"value": PERSISTED_PASSWORD, "required": False, "description": "pw",
                         "default": PERSISTED_PASSWORD, "type": "string"},
        }

    def run(self) -> Dict[str, Any]:
        return {"success": True,
                "data": {"seen_rhost": self.get_option("RHOST"),
                         "seen_domain": self.get_option("DOMAIN"),
                         "seen_password": self.get_option("PASSWORD")}}


class SliceEnumModule(BaseModule):
    """A module with a non-interactive operation, for the vertical slice."""

    @property
    def name(self) -> str:
        return "Slice Enum Module"

    @property
    def description(self) -> str:
        return "Deterministic module operation for the S1 vertical slice"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "recon"

    def _init_options(self):
        self.options = {
            "RHOST": {"value": None, "required": True,
                      "description": "target host", "default": None},
            "PORTS": {"value": None, "required": False,
                      "description": "ports", "default": "445"},
        }

    def get_operations(self) -> List[Dict[str, Any]]:
        return [{"name": "Scan", "description": "deterministic scan",
                 "handler": "op_scan", "subcategory": "enumeration",
                 "optional": ["PORTS"]}]

    def op_scan(self) -> Dict[str, Any]:
        return {"success": True,
                "data": {"host": self.get_option("RHOST"),
                         "ports": self.get_option("PORTS")}}

    def run(self) -> Dict[str, Any]:
        return {"success": True, "output": "no operation selected"}


# ------------------------------------------------------------------ scripted runner
class ScriptedLapsRunner(CommandRunner):
    """Scripts GetLAPSPassword (recovers SENTINEL_LAPS) + a Pwn3d nxc login."""

    def __init__(self, laps_pw: str = SENTINEL_LAPS):
        self.laps_pw = laps_pw
        self.calls: list[list[str]] = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None) -> RunResult:
        self.calls.append(list(argv))
        tool = argv[0] if argv else ""
        if tool == "impacket-GetLAPSPassword":
            return RunResult(returncode=0,
                             stdout=f"LAPS Password for DC01: {self.laps_pw}\n")
        if tool == "nxc":
            return RunResult(
                returncode=0,
                stdout="SMB  10.0.0.1  445  DC01  [+] LAB\\administrator (Pwn3d!)\n")
        return RunResult(returncode=0, stdout="")


# ------------------------------------------------------------------ builders
def make_framework(tmp_path: Path) -> Framework:
    """A real Framework on a temp DB, no modules discovered (register fixtures)."""
    return Framework(db_path=str(tmp_path / "registry-test.db"))


def make_validation_config(tmp_path: Path, **over) -> ValidationConfig:
    base = dict(domain="lab.local", dc_ip="10.0.0.1", username="joe",
                password=OPERATOR_PASSWORD, output_dir=tmp_path / "val-run")
    base.update(over)
    return ValidationConfig(**base)


def make_runtime(framework=None, validation_config=None, command_runner=None,
                 aranum_runner=None) -> Runtime:
    return Runtime(framework=framework, validation_config=validation_config,
                   command_runner=command_runner, aranum_runner=aranum_runner,
                   output_dir=getattr(validation_config, "output_dir", None))


# ------------------------------------------------------------------ custom executor
from purplesploit.validation.executors.base import ValidationExecutor  # noqa: E402


class SentinelReceiptExecutor(ValidationExecutor):
    """A technique whose receipt carries a sentinel in BOTH errors and a
    non-allowlisted identity field (HIGH-2). The adapter must collapse errors to
    codes and allowlist identity, so the sentinel never reaches the public envelope.
    """
    technique = "SENTINEL-RECEIPT-TEST"
    technique_class = "test"
    terminal_kind = "authn_success"
    mutating = False

    def param_specs(self, ctx, finding):
        return []

    def execute(self, ctx, finding, params):
        return {
            "steps": [{"name": SENTINEL_RECEIPT, "ok": False}],
            "gate": {"classifier": "not_required", "op": None},
            "mutation": {"applied": False},
            "terminal_fact": None,
            "complete": False,
            "errors": [SENTINEL_RECEIPT],
        }

    def target_identity(self, ctx, finding, params):
        # 'host' is allowlisted/public; the sentinel hides in a non-allowlisted key.
        return {"host": "dc01.lab.local", "leak_field": SENTINEL_RECEIPT}


class SecretHostIdentityExecutor(ValidationExecutor):
    """target_identity() returns a secret in the ALLOWLISTED 'host' field (HIGH-1).
    The adapter must use the operator-derived identity, not this provider value."""
    technique = "SECRET-HOST-TEST"
    technique_class = "test"
    terminal_kind = "authn_success"
    mutating = False

    def param_specs(self, ctx, finding):
        return []

    def execute(self, ctx, finding, params):
        return {"steps": [], "gate": {"classifier": "not_required", "op": None},
                "mutation": {"applied": False}, "terminal_fact": {"ok": True},
                "complete": True, "errors": []}

    def target_identity(self, ctx, finding, params):
        return {"host": SENTINEL_IDENTITY, "domain": SENTINEL_IDENTITY}


class RaisingParamSpecsExecutor(ValidationExecutor):
    """param_specs() raises with a sentinel -- a prepare-time exception whose text
    must stay private (HIGH-2)."""
    technique = "RAISING-PARAMSPECS-TEST"
    technique_class = "test"
    terminal_kind = "authn_success"
    mutating = False

    def param_specs(self, ctx, finding):
        raise RuntimeError(f"param_specs blew up: {SENTINEL_PREPARE}")

    def execute(self, ctx, finding, params):
        return {"steps": [], "complete": False, "errors": []}

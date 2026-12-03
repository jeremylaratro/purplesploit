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
                 "handler": "op_scan", "subcategory": "enumeration"}]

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

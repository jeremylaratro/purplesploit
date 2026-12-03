"""THROWAWAY aranum provider spike (S1 contract validation only).

NOT the S5 vendoring. This proves that aranum's network-enum capability --
``aranum run -i <nmap> -o <out>`` then ``aranum report`` emitting
``findings.json`` -- fits the describe/prepare/submit lifecycle as a third
``surface_kind`` ('aranum'), alongside the module and validation worlds.

It is drivable offline: ``runtime.aranum_runner(argv) -> dict`` is an injection
seam (a scripted fake in tests) exactly like the validation ``CommandRunner``.
With no injected runner it reports whether the real ``aranum`` binary is
reachable (``shutil.which``) without shelling out. The public envelope carries
only a findings-path reference and a non-secret run summary; the password and
full argv stay private.

Findings (reported to the orchestrator): the lifecycle fits cleanly, with ONE
contract gap -- aranum is an ENUMERATION/orchestration capability that produces
a findings artifact rather than a single proof/result, so its "submit" output is
a path-by-reference, not a receipt or a module projection. S5 should treat the
aranum enum as an orchestration source feeding the registry (hybrid discover),
not as an ordinary leaf capability whose submit returns an inline result.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Optional

from ..schema import CanonicalParamSpec, SOURCE_ARANUM
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, RegistryError)


def _bound_schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="nmap_input", kind="path", required=True,
                           description="nmap file aranum consumes (aranum run -i).",
                           rationale="aranum run enumerates from an nmap scan.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="domain", kind="str", required=True,
                           description="AD domain (--domain).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="dc_ip", kind="ip", required=True,
                           description="Domain controller IP (--dc-ip).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="Authenticated-enum username (-u).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="Authenticated-enum password (-p).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="output_dir", kind="path", required=False,
                           description="Enumeration output root (aranum -o).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="aranum_bin", kind="str", required=False,
                           default="aranum", description="aranum executable name.",
                           source=SOURCE_ARANUM),
    ]


class AranumEnumCapabilityAdapter(CapabilityProvider):
    """Throwaway adapter for the aranum network-enum capability."""

    @property
    def id(self) -> str:
        return "aranum/network-enum"

    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id, name="aranum network enumeration", category="enumeration",
            surface_kind="aranum", execution_mode="background",
            description="aranum run -i <nmap> -> report -> findings.json",
            cred_requirements=("domain", "dc_ip"),
            coarse_params=(),
            metadata={"read_only": True, "mutating": False, "destructive": False,
                      "produces": "findings.json", "spike": True},
        )

    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        spec = self.describe()
        bound = _bound_schema()
        # Seed defaults from the target/credential context the caller supplied.
        scope = target_or_finding if isinstance(target_or_finding, dict) else {}
        cred = credential_ref if isinstance(credential_ref, dict) else {}
        seed = {
            "nmap_input": scope.get("nmap_input"),
            "output_dir": scope.get("output_dir"),
            "domain": cred.get("domain") or scope.get("domain"),
            "dc_ip": cred.get("dc_ip") or scope.get("dc_ip"),
            "username": cred.get("username"),
            "password": cred.get("password"),
        }
        bound = [
            CanonicalParamSpec(
                name=p.name, kind=p.kind, description=p.description,
                required=p.required,
                default=seed.get(p.name) if seed.get(p.name) is not None else p.default,
                choices=p.choices, rationale=p.rationale, source=p.source,
                secret=p.secret)
            for p in bound
        ]
        runner = runtime.aranum_runner

        def execute(provided: dict) -> JobResult:
            return self._run(spec, bound, provided, runner)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements)

    def _run(self, spec, bound, provided: dict, runner) -> JobResult:
        values = {p.name: p.default for p in bound}
        values.update(provided)
        aranum_bin = values.get("aranum_bin") or "aranum"
        out_root = Path(values.get("output_dir") or "./aranum-enum")
        findings_path = out_root / "enum" / "findings.json"

        run_argv = [aranum_bin, "run", "-i", str(values.get("nmap_input")),
                    "-o", str(out_root / "enum"),
                    "--domain", str(values.get("domain")),
                    "--dc-ip", str(values.get("dc_ip"))]
        if values.get("username"):
            run_argv += ["-u", str(values["username"])]
        if values.get("password") is not None:
            run_argv += ["-p", str(values["password"])]  # PRIVATE argv only

        if runner is not None:
            result = runner(run_argv)
            ran = True
            binary_available = True
            findings = str((result or {}).get("findings_path") or findings_path)
            summary = (result or {}).get("summary", "aranum enumeration driven via injected runner")
            status = "complete"
        else:
            binary_available = shutil.which(aranum_bin) is not None
            ran = False
            findings = str(findings_path)
            summary = ("aranum binary reachable (not run: no injected runner)"
                       if binary_available else "aranum binary not found on PATH")
            status = "running" if binary_available else "error"

        public = {
            "capability_id": self.id,
            "status": status,
            "ran": ran,
            "binary_available": binary_available,
            "findings_path": findings,        # by-reference; content not read here
            "summary": summary,
        }
        return JobResult(self.id, "aranum", status, public=public,
                         _private={"argv": run_argv})  # argv (with -p) stays private

"""THROWAWAY aranum provider spike (S1 contract validation only).

NOT registered by default (BLOCKER-2): ``loader.build_registry`` ships WITHOUT
this provider so the S1 foundation has no throwaway provider in the live
registry. Its describe/prepare/submit contract fit is validated + documented;
S5 builds the real, secret-safe aranum provider. Pass ``include_aranum=True`` to
``build_registry`` (or register it directly) only to exercise the spike.

This proves that aranum's network-enum capability --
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
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

from ..schema import CanonicalParamSpec, SOURCE_ARANUM
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, RegistryError, make_job_result,
                    provider_guard, ProviderError)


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
        scope = target_or_finding if isinstance(target_or_finding, dict) else {}
        cred = credential_ref if isinstance(credential_ref, dict) else {}
        # Pre-bound values from the invocation context. The SECRET ones (password)
        # go into the private binding map ONLY -- never a public default
        # (BLOCKER-1). Non-secret seeds become the public default.
        prebound = {
            "nmap_input": scope.get("nmap_input"),
            "output_dir": scope.get("output_dir"),
            "domain": cred.get("domain") or scope.get("domain"),
            "dc_ip": cred.get("dc_ip") or scope.get("dc_ip"),
            "username": cred.get("username"),
            "password": cred.get("password"),       # SECRET -> private only
        }
        prebound = {k: v for k, v in prebound.items() if v is not None}
        bound = []
        for p in _bound_schema():
            pre = prebound.get(p.name)
            public_default = None if p.secret else (pre if pre is not None else p.default)
            bound.append(replace(p, default=public_default, resolved=pre is not None))
        runner = runtime.aranum_runner

        def execute(provided: dict) -> JobResult:
            # Resolve from prebound (incl. the private password) + public defaults,
            # with operator inputs winning. The password never came from a public
            # default; it is read here from the private binding map.
            values = {p.name: (prebound.get(p.name) if prebound.get(p.name) is not None
                               else p.default) for p in bound}
            values.update(provided)
            return self._run(values, runner)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    def _run(self, values: dict, runner) -> JobResult:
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

        # BLOCKER-2: the public findings path is REGISTRY-OWNED (derived from the
        # operator's non-secret output_dir), never the runner-returned path. The
        # entire runner result (summary, its own paths) stays PRIVATE. The runner
        # call is guarded so an exception becomes a fixed code, detail private.
        private: dict = {"argv": run_argv}
        if runner is not None:
            try:
                with provider_guard("aranum_runner_error"):
                    runner_result = runner(run_argv)
                ran, binary_available, status = True, True, "complete"
                private["runner_result"] = runner_result
            except ProviderError as exc:
                public = {"capability_id": self.id, "status": "error", "ran": True,
                          "binary_available": True, "findings_ref": str(findings_path),
                          "error_code": exc.code}
                private["diagnostic_id"] = exc.diagnostic_id
                return make_job_result(self.id, "aranum", "error",
                                       public=public, private=private)
        else:
            binary_available = shutil.which(aranum_bin) is not None
            ran = False
            status = "running" if binary_available else "error"

        public = {
            "capability_id": self.id,
            "status": status,
            "ran": ran,
            "binary_available": binary_available,
            "findings_ref": str(findings_path),   # registry-owned path, content not read
        }
        return make_job_result(self.id, "aranum", status, public=public,
                               private=private)

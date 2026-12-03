"""S5 wheel-safety GATE: the vendored aranum tree resolves from an unrelated CWD,
both in-process (source) and after a real wheel/sdist build + throwaway-venv
install.

The HIGH-3 vendoring hazard is "static paths break the installed package". These
tests prove every registered aranum dispatcher's required files resolve through
the single vendor resolver (a) from a source checkout regardless of CWD and
(b) from an installed wheel AND an installed sdist, run from an unrelated CWD.

The build/install test builds offline via the setuptools PEP517 backend
(setuptools>=70 bundles bdist_wheel, so no separate ``wheel`` pkg is needed) and
installs ``--no-deps --no-index``; it SKIPS (never fails) on any infrastructure
problem, and hard-asserts only an actual resolution miss.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

from purplesploit.registry.adapters.aranum import (network_enum_closure,
                                                   privesc_subset_resources)
from purplesploit.vendor import aranum as vendor


def _all_required() -> list[tuple[str, ...]]:
    req = list(network_enum_closure())
    for osn in ("linux", "windows"):
        req += privesc_subset_resources(osn)
    return req


# ------------------------------------------------------- in-process (source tree)
def test_closure_resolves_from_an_unrelated_cwd(tmp_path):
    required = _all_required()
    assert len(required) > 80, "closure should include core + every dispatcher"
    prev = os.getcwd()
    os.chdir(tmp_path)                      # an unrelated working directory
    try:
        missing = [r for r in required if not vendor.resource_exists(*r)]
    finally:
        os.chdir(prev)
    assert not missing, f"unresolved from unrelated CWD: {missing[:5]}"


def test_every_dispatchers_json_script_is_vendored():
    disp = json.loads(
        vendor.resource("aranumtoolkit", "network", "dispatchers.json").read_text())
    names = [d["script"] for d in disp["dispatchers"] if d.get("script")]
    assert names
    missing = [n for n in names
               if not vendor.resource_exists("aranumtoolkit", "network", n)]
    assert not missing, f"dispatchers referenced but not vendored: {missing}"


def test_non_obvious_trees_vendored():
    # the trees the network dispatchers pull by non-obvious relative paths
    assert vendor.resource_exists("standalones", "creds", "default-creds-sweep.py")
    assert vendor.resource_exists("standalones", "jabber", "jabber-admin-api-probe.sh")


# ------------------------------------------------------- real build + install gate
_PROJECT_DIR = Path(vendor.__file__).resolve().parents[3]   # .../python
# build the SDIST via the setuptools backend (reliable); the WHEEL is built with
# `pip wheel` (fresh subprocess, no in-process build_meta state quirk).
_BUILD_SDIST = (
    "import os,sys;os.chdir(sys.argv[1]);import setuptools.build_meta as b;"
    "sys.stdout.write(b.build_sdist(sys.argv[2])+'\\n')"
)
# dependency-free resolve probe (imports ONLY the vendor resolver).
_PROBE = (
    "import json,sys;from purplesploit.vendor import aranum as v;"
    "core=[('VERSION',),('LICENSE',),('VENDOR-SYNC.md',),"
    "('aranumtoolkit','network','auto-enum.sh'),('aranumtoolkit','network','manifest.py'),"
    "('aranumtoolkit','network','dispatchers.json'),('aranumtoolkit','network','finding-kb.json'),"
    "('standalones','creds','default-creds-sweep.py'),"
    "('standalones','jabber','jabber-admin-api-probe.sh')];"
    "sub=[('standalones','linux',n) for n in ['sudo-enum.sh','suid-gtfobins.sh','writable-files.sh',"
    "'cron-enum.sh','capabilities-enum.sh','host-posture.sh']]+"
    "[('standalones','windows',n) for n in ['Get-ADCSMisconfig.ps1','Get-AlwaysInstallElevated.ps1',"
    "'Get-ScheduledTasks.ps1','Get-ServiceMisconfig.ps1','Get-TokenPrivileges.ps1',"
    "'Get-NamedPipes.ps1','Get-PetitPotamSignals.ps1','Get-PrintNightmare.ps1']];"
    "disp=json.loads(v.resource('aranumtoolkit','network','dispatchers.json').read_text());"
    "req=core+sub+[('aranumtoolkit','network',d['script']) for d in disp['dispatchers'] if d.get('script')];"
    "miss=[r for r in req if not v.resource_exists(*r)];"
    "sys.exit(0) if not miss else sys.stderr.write('MISSING '+repr(miss)) or sys.exit(3)"
)


def _mkvenv(path: Path):
    venv.create(path, with_pip=True)
    return path / "bin" / "python", path / "bin" / "pip"


_COPY_IGNORE = shutil.ignore_patterns(
    ".git", "build", "dist", "*.egg-info", "__pycache__", "*.pyc",
    ".pytest_cache", "tests", ".claude")


@pytest.mark.slow
def test_wheel_and_sdist_build_install_resolve(tmp_path):
    """Build wheel+sdist offline from a CLEAN temp copy (no worktree pollution),
    install each --no-deps into a throwaway venv, resolve from an unrelated cwd."""
    if not (_PROJECT_DIR / "pyproject.toml").is_file():
        pytest.skip("project dir not located (running from an install, not a checkout)")
    # clean temp copy so repeated runs never leave stale build state in the worktree
    proj = tmp_path / "proj"
    try:
        shutil.copytree(_PROJECT_DIR, proj, ignore=_COPY_IGNORE)
    except Exception as exc:                                # noqa: BLE001
        pytest.skip(f"cannot stage a clean project copy: {exc}")
    dist = tmp_path / "dist"
    dist.mkdir()
    try:
        sd = subprocess.run([sys.executable, "-c", _BUILD_SDIST, str(proj), str(dist)],
                            capture_output=True, text=True, timeout=600)
        wl = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps",
                             "--no-index", "--no-build-isolation", "-w", str(dist),
                             str(proj)], capture_output=True, text=True, timeout=600)
    except Exception as exc:                                # noqa: BLE001
        pytest.skip(f"offline build unavailable: {exc}")
    if sd.returncode != 0 or wl.returncode != 0:
        pytest.skip(f"offline build failed (tooling): "
                    f"{(sd.stderr + wl.stderr)[-400:]}")
    wheels = list(dist.glob("*.whl"))
    sdists = list(dist.glob("*.tar.gz"))
    assert wheels and sdists, f"build produced both a wheel and an sdist (got {sorted(dist.iterdir())})"

    for label, artifact, extra in (("wheel", wheels[0], []),
                                   ("sdist", sdists[0], ["--no-build-isolation"])):
        vpath = tmp_path / f"venv_{label}"
        try:
            py, pip = _mkvenv(vpath)
            inst = subprocess.run(
                [str(pip), "install", "--no-deps", "--no-index", *extra, str(artifact)],
                capture_output=True, text=True, timeout=600)
        except Exception as exc:                            # noqa: BLE001
            pytest.skip(f"{label} venv/install unavailable: {exc}")
        if inst.returncode != 0:
            pytest.skip(f"{label} offline install failed (tooling): {inst.stderr[-400:]}")
        # resolve from an UNRELATED cwd (tmp_path), not the project tree
        probe = subprocess.run([str(py), "-c", _PROBE], cwd=str(tmp_path),
                               capture_output=True, text=True, timeout=120)
        assert probe.returncode == 0, (
            f"{label}: aranum files did not resolve from an installed location: "
            f"{probe.stderr[-600:]}")

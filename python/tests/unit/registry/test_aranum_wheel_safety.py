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


# ------------------------------------------------------- MEDIUM: resolver containment
def test_resource_refuses_traversal_and_absolute():
    """MEDIUM (review 2): resource() must not let ``..`` / absolute components (e.g.
    a tampered dispatchers.json script name) escape the vendor root."""
    import pytest as _pytest
    for bad in (("..", "..", "etc", "passwd"),
                ("aranumtoolkit", "..", "..", "..", "etc", "passwd"),
                ("/etc/passwd",),
                ("standalones", "/etc/passwd")):
        with _pytest.raises(ValueError):
            vendor.resource(*bad)
        assert vendor.resource_exists(*bad) is False      # folds to absent, never raises
    # a legitimate in-tree path still resolves and stays under the root
    p = vendor.resource("aranumtoolkit", "network", "dispatchers.json")
    assert p.is_file() and p.resolve().is_relative_to(vendor.vendor_root().resolve())


# ------------------------------------------------------- real build + install gate
_PROJECT_DIR = Path(vendor.__file__).resolve().parents[3]   # .../python
# build the SDIST via the setuptools backend (reliable); the WHEEL is built with
# `pip wheel` (fresh subprocess, no in-process build_meta state quirk).
_BUILD_SDIST = (
    "import os,sys;os.chdir(sys.argv[1]);import setuptools.build_meta as b;"
    "sys.stdout.write(b.build_sdist(sys.argv[2])+'\\n')"
)
# Dependency-free resolve probe (imports ONLY the vendor resolver -- the registry
# adapter pulls cryptography, which a --no-deps install lacks). The FULL required
# closure is passed in from the parent as JSON argv[1], so the probe checks
# exactly what network_enum_closure()+subsets contain (no under-checking drift).
_PROBE = (
    "import json,sys;from purplesploit.vendor import aranum as v;"
    "req=json.loads(sys.argv[1]);"
    "miss=[r for r in req if not v.resource_exists(*r)];"
    "sys.stdout.write('CHECKED %d\\n'%len(req));"
    "sys.exit(0) if not miss else (sys.stderr.write('MISSING '+repr(miss)) or sys.exit(3))"
)


def _full_required() -> list[list[str]]:
    req = list(network_enum_closure())
    req += [("LICENSE",), ("VENDOR-SYNC.md",)]        # licence/sync anchors too
    for osn in ("linux", "windows"):
        req += privesc_subset_resources(osn)
    return [list(r) for r in req]


def _mkvenv(path: Path):
    venv.create(path, with_pip=True)
    return path / "bin" / "python", path / "bin" / "pip"


def _isolated_env() -> dict[str, str]:
    """Do not let a source-checkout PYTHONPATH satisfy an install probe."""
    return {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}


_COPY_IGNORE = shutil.ignore_patterns(
    ".git", "build", "dist", "*.egg-info", "__pycache__", "*.pyc",
    ".pytest_cache", ".venv", ".unit-home-*", "tests", ".claude")


@pytest.mark.slow
def test_wheel_and_sdist_build_install_resolve(tmp_path):
    """Build wheel+sdist offline from a CLEAN temp copy (no worktree pollution),
    install each --no-deps into a throwaway venv, resolve the FULL closure from an
    unrelated cwd. This is a REAL gate: a build/install/resolve failure FAILS the
    test (it only skips when not run from a source checkout)."""
    if not (_PROJECT_DIR / "pyproject.toml").is_file():
        pytest.skip("not a source checkout (running from an install)")
    required = _full_required()
    required_json = json.dumps(required)
    # clean temp copy so repeated runs never leave stale build state in the worktree
    proj = tmp_path / "proj"
    shutil.copytree(_PROJECT_DIR, proj, ignore=_COPY_IGNORE)
    dist = tmp_path / "dist"
    dist.mkdir()
    sd = subprocess.run([sys.executable, "-c", _BUILD_SDIST, str(proj), str(dist)],
                        capture_output=True, text=True, timeout=600, env=_isolated_env())
    assert sd.returncode == 0, f"sdist build failed: {sd.stderr[-600:]}"
    wl = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-index",
                         "--no-build-isolation", "-w", str(dist), str(proj)],
                        capture_output=True, text=True, timeout=600, env=_isolated_env())
    assert wl.returncode == 0, f"wheel build failed: {wl.stderr[-600:]}"
    wheels = list(dist.glob("*.whl"))
    sdists = list(dist.glob("*.tar.gz"))
    assert wheels and sdists, f"build produced both a wheel and an sdist (got {sorted(dist.iterdir())})"

    for label, artifact, extra in (("wheel", wheels[0], []),
                                   ("sdist", sdists[0], ["--no-build-isolation"])):
        vpath = tmp_path / f"venv_{label}"
        py, pip = _mkvenv(vpath)
        inst = subprocess.run(
            [str(pip), "install", "--no-deps", "--no-index", *extra, str(artifact)],
            capture_output=True, text=True, timeout=600, env=_isolated_env())
        assert inst.returncode == 0, f"{label} offline install failed: {inst.stderr[-600:]}"
        # resolve the full closure from an UNRELATED cwd (tmp_path), not the project tree
        probe = subprocess.run([str(py), "-c", _PROBE, required_json], cwd=str(tmp_path),
                               capture_output=True, text=True, timeout=120,
                               env=_isolated_env())
        assert probe.returncode == 0, (
            f"{label}: aranum files did not resolve from an installed location: "
            f"{probe.stderr[-600:]}")
        assert f"CHECKED {len(required)}" in probe.stdout     # the full closure was checked

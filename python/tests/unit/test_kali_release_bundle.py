"""Offline release bundle contract with tiny locally built wheels."""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "build-kali-release.py"
spec = importlib.util.spec_from_file_location("build_kali_release", SCRIPT)
bundle_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle_tool)


def _wheel(tmp_path, name, commands=()):
    source = tmp_path / (name + "-source")
    source.mkdir()
    (source / "fake.py").write_text("def main():\n    print('bundled command ready')\n")
    entries = ",".join(repr(command + "=fake:main") for command in commands)
    (source / "setup.py").write_text(
        "from setuptools import setup\n"
        f"setup(name={name!r}, version='0.0.1', py_modules=['fake'], "
        f"entry_points={{'console_scripts': [{entries}]}})\n"
    )
    wheels = tmp_path / "wheels"
    wheels.mkdir(exist_ok=True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--no-index",
            "-w",
            str(wheels),
            str(source),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    normalize = lambda value: re.sub(r"[-_.]+", "-", value).lower()
    return next(path for path in wheels.glob("*.whl")
                if normalize(path.name.split("-", 1)[0]) == normalize(name))


def test_clean_subprocess_env_strips_pycache_prefix_and_pythonpath():
    # The venv build must be immune to the caller's interpreter env: a redirected
    # pycache prefix (or PYTHONPATH/HOME) would otherwise embed the scratch build
    # path in the bundle and fail the relocatability scan.
    dirty = {
        "PYTHONPYCACHEPREFIX": "/tmp/somewhere",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": "/opt/x",
        "PYTHONHOME": "/opt/y",
        "PATH": "/usr/bin",
        "HOME": "/root",
    }
    clean = bundle_tool._clean_subprocess_env(dirty)
    for stripped in ("PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", "PYTHONHOME"):
        assert stripped not in clean, stripped
    assert clean["PATH"] == "/usr/bin" and clean["HOME"] == "/root"
    assert clean["PIP_NO_INDEX"] == "1" and clean["PIP_CONFIG_FILE"]


def test_bundle_contains_relocatable_venv_and_all_declared_extras(tmp_path):
    product = _wheel(
        tmp_path,
        "purplesploit",
        ["purplesploit", "purplesploit-validate", "bloodyAD", "secretsdump.py"],
    )
    nfs = _wheel(tmp_path, "pyNfsClient")
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "\n".join(
            f"{name}==0.0.1 --hash=sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"
            for name, path in [("purplesploit", product), ("pyNfsClient", nfs)]
        )
        + "\n"
    )
    inventory = tmp_path / "extras.json"
    inventory.write_text(
        json.dumps(
            {
                "schema": "purplesploit.kali-extras.v1",
                "python_commands": [
                    "purplesploit",
                    "purplesploit-validate",
                    "bloodyAD",
                    "impacket-secretsdump",
                ],
                "python_distributions": ["purplesploit", "pyNfsClient"],
                "python_aliases": {"impacket-secretsdump": "secretsdump.py"},
                "source_commands": {
                    "aranum": {"entry": "aranum.py", "include": ["aranum.py", "runtime"]}
                },
                "binary_commands": ["kerbrute", "ligolo-proxy", "ligolo-agent"],
                "kali_system_commands": ["nxc"],
            }
        )
    )
    binary_args, license_args = [], []
    aranum_source = tmp_path / "aranum-source"
    aranum_source.mkdir()
    (aranum_source / "aranum.py").write_text("print('bundled aranum ready')\n")
    runtime = aranum_source / "runtime"
    runtime.mkdir()
    (runtime / "actual.py").write_text("print('runtime ready')\n")
    (runtime / "alias.py").symlink_to("actual.py")
    for name in ("kerbrute", "ligolo-proxy", "ligolo-agent"):
        binary = tmp_path / name
        binary.write_text("#!/bin/sh\necho bundled binary ready\n")
        binary.chmod(0o755)
        license_file = tmp_path / (name + ".LICENSE")
        license_file.write_text("fixture license\n")
        binary_args.append(f"{name}={binary}")
        license_args.append(f"{name}={license_file}")
    archive = tmp_path / "bundle.tar.gz"
    args = argparse.Namespace(
        inventory=inventory,
        requirements=lock,
        wheelhouse=tmp_path / "wheels",
        binary=binary_args,
        license=license_args,
        source=[f"aranum={aranum_source}"],
        version="0.0.1",
        output=archive,
    )
    assert bundle_tool.build(args, require_kali=False) == archive
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(tmp_path / "unpacked")
    root = next((tmp_path / "unpacked").iterdir())
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["schema"] == "purplesploit.kali-release.v1"
    assert (root / "venv" / "bin" / "python").exists()
    assert (root / "wheels" / product.name).exists()
    assert (root / "source" / "aranum" / "aranum.py").exists()
    assert (root / "source" / "aranum" / "runtime" / "alias.py").is_file()
    assert not (root / "source" / "aranum" / "runtime" / "alias.py").is_symlink()
    for command in (
        "purplesploit",
        "aranum",
        "bloodyAD",
        "impacket-secretsdump",
        "kerbrute",
        "ligolo-proxy",
        "ligolo-agent",
    ):
        result = subprocess.run([root / "run", command], capture_output=True, text=True)
        assert result.returncode == 0, (command, result.stderr)
    assert (
        "bundled command ready"
        in subprocess.run([root / "run", "purplesploit"], capture_output=True, text=True).stdout
    )
    assert not (root / "venv" / "bin" / "activate").exists()
    assert str(tmp_path) not in (root / "venv" / "bin" / "purplesploit").read_text()


def test_lock_and_inventory_reject_unsafe_or_incomplete_inputs(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("purplesploit>=0.0.1\n")
    with pytest.raises(bundle_tool.BundleError, match="lock must"):
        bundle_tool._lock(lock)
    inventory = tmp_path / "extras.json"
    inventory.write_text(
        json.dumps(
            {
                "schema": "purplesploit.kali-extras.v1",
                "python_commands": ["purplesploit"],
                "python_distributions": ["purplesploit"],
                "source_commands": {"aranum": {"entry": "aranum.py", "include": ["aranum.py"]}},
                "binary_commands": ["kerbrute"],
                "kali_system_commands": ["nxc"],
            }
        )
    )
    with pytest.raises(bundle_tool.BundleError, match="missing binary"):
        bundle_tool._mapping([], bundle_tool._spec(inventory)["binary_commands"], "binary")
    unsafe = json.loads(inventory.read_text())
    unsafe["source_commands"]["aranum"] = {
        "entry": 'aranum.py";touch /tmp/pwned;#',
        "include": ['aranum.py";touch /tmp/pwned;#'],
    }
    inventory.write_text(json.dumps(unsafe))
    with pytest.raises(bundle_tool.BundleError, match="unsafe source"):
        bundle_tool._spec(inventory)


def test_source_copy_rejects_external_link(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    external = tmp_path / "private"
    external.write_text("should not be bundled")
    (root / "linked").symlink_to(external)
    with pytest.raises(bundle_tool.BundleError, match="missing or linked source"):
        bundle_tool._copy_source(root, tmp_path / "bundle", ["linked"])


def test_release_inventory_covers_runtime_tool_commands():
    """Keep new module and executor commands in the release inventory."""
    root = SCRIPT.parents[1] / "python" / "purplesploit"
    inventory = bundle_tool._spec(SCRIPT.parents[1] / "packaging" / "kali-extras.json")
    declared = (
        set(inventory["python_commands"])
        | set(inventory["binary_commands"])
        | set(inventory["source_commands"])
        | set(inventory["kali_system_commands"])
    )
    missing = set()
    for folder in (root / "modules", root / "validation" / "executors"):
        for path in folder.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Assign):
                    continue
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if any(isinstance(t, ast.Attribute) and t.attr == "tool_name" for t in node.targets):
                        command = node.value.value
                    else:
                        continue
                elif isinstance(node.value, ast.List) and node.value.elts and isinstance(node.value.elts[0], ast.Constant):
                    if not any(isinstance(t, ast.Name) and (t.id == "argv" or t.id.endswith("_argv")) for t in node.targets):
                        continue
                    command = node.value.elts[0].value
                else:
                    continue
                if isinstance(command, str) and command and not command.startswith("-") and command != "auto-enum" and command not in declared:
                    missing.add(command)
    assert not missing, f"undeclared runtime commands: {sorted(missing)}"

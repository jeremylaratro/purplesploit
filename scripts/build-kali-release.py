#!/usr/bin/env python3
"""Build a self-contained Kali Python venv plus explicitly supplied extra tools.

The release operator supplies an offline, hash-pinned wheelhouse and the exact
non-Python binaries with their license files. No network access is used during
assembly. The tarball is relocatable on a Kali host with the same Python minor
version and CPU architecture; `run` sets the bundled venv on PATH before it
dispatches an allowlisted command.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / "packaging" / "kali-extras.json"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_SOURCE_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z")
_PIN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*==[^\s]+\s+--hash=sha256:[0-9a-fA-F]{64}\Z"
)


class BundleError(ValueError):
    """A packaging input or verification failure."""


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _spec(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "purplesploit.kali-extras.v1":
        raise BundleError("unsupported tool inventory schema")
    for key in (
        "python_commands",
        "python_distributions",
        "binary_commands",
        "kali_system_commands",
    ):
        values = data.get(key)
        if (
            not isinstance(values, list)
            or not values
            or any(not isinstance(v, str) or not _NAME.fullmatch(v) for v in values)
            or len(values) != len(set(values))
        ):
            raise BundleError(f"invalid {key} inventory")
    if set(data["python_commands"]) & set(data["binary_commands"]):
        raise BundleError("a command cannot be both Python and binary")
    aliases = data.get("python_aliases", {})
    if not isinstance(aliases, dict) or any(
        alias not in data["python_commands"]
        or not isinstance(target, str)
        or not _NAME.fullmatch(target)
        for alias, target in aliases.items()
    ):
        raise BundleError("invalid Python command aliases")
    sources = data.get("source_commands")
    if not isinstance(sources, dict) or not sources:
        raise BundleError("invalid source_commands inventory")
    if set(sources) & (set(data["python_commands"]) | set(data["binary_commands"])):
        raise BundleError("duplicate command across inventories")
    for name, record in sources.items():
        if not _NAME.fullmatch(name) or not isinstance(record, dict):
            raise BundleError("invalid source command")
        entry, include = record.get("entry"), record.get("include")
        if (
            not isinstance(include, list)
            or not include
            or any(not isinstance(item, str) for item in include)
            or not isinstance(entry, str)
            or entry not in include
            or len(include) != len(set(include))
        ):
            raise BundleError("source command entry must be included")
        for item in include:
            if (
                not item
                or not _SOURCE_PATH.fullmatch(item)
                or PurePosixPath(item).is_absolute()
                or str(PurePosixPath(item)) != item
                or any(part in (".", "..", "") for part in PurePosixPath(item).parts)
            ):
                raise BundleError("unsafe source inclusion")
    return data


def _lock(path: Path) -> None:
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    entries = [line for line in lines if line and not line.startswith("#")]
    if not entries or any(not _PIN.fullmatch(line) for line in entries):
        raise BundleError(
            "lock must contain one name==version --hash=sha256:<digest> per line"
        )
    names = [line.split("==", 1)[0].replace("_", "-").lower() for line in entries]
    if len(names) != len(set(names)):
        raise BundleError("duplicate locked distribution")


def _mapping(
    items: list[str], names: list[str], kind: str, *, directory=False
) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for item in items:
        name, sep, raw_path = item.partition("=")
        if not sep or name not in names or name in result or not raw_path:
            raise BundleError(f"invalid {kind} mapping")
        path = Path(raw_path).resolve(strict=True)
        if not (path.is_dir() if directory else path.is_file()):
            raise BundleError(
                f"{kind} must be a {'directory' if directory else 'file'}: {name}"
            )
        result[name] = path
    if set(result) != set(names):
        raise BundleError(
            f"missing {kind}: {', '.join(sorted(set(names) - set(result)))}"
        )
    return result


# Interpreter env vars that must not leak into the venv build. PYTHONPYCACHEPREFIX
# would redirect the built venv's .pyc into an out-of-tree mirror whose RECORD
# paths re-embed the scratch build dir, defeating the relocatability scan;
# PYTHONDONTWRITEBYTECODE is dropped so the venv compiles normally and
# _rewrite_shebangs can prune the bytecode in-tree.
_STRIPPED_ENV = frozenset(
    {"PYTHONPATH", "PYTHONHOME", "PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE"}
)


def _clean_subprocess_env(environ) -> dict:
    """Return a copy of ``environ`` safe for the offline venv build."""
    clean = {key: value for key, value in environ.items() if key not in _STRIPPED_ENV}
    clean["PIP_CONFIG_FILE"] = os.devnull
    clean["PIP_NO_INDEX"] = "1"
    return clean


def _copy_source(root: Path, target: Path, include: list[str]) -> None:
    for relative in include:
        source = root / relative
        if not source.exists() or not source.resolve().is_relative_to(root.resolve()):
            raise BundleError(f"missing or linked source member: {relative}")
        members = [source, *source.rglob("*")] if source.is_dir() else [source]
        anchor = source.resolve() if source.is_dir() else root.resolve()
        if any(
            member.is_symlink() and not member.resolve().is_relative_to(anchor)
            for member in members
        ):
            raise BundleError(f"source link escapes inclusion: {relative}")
        dest = target / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(
                source,
                dest,
                ignore=lambda _path, names: {
                    name
                    for name in names
                    if name in {"__pycache__", ".cache", ".pytest_cache"}
                    or name.endswith(".pyc")
                },
            )
        else:
            shutil.copy2(source, dest)


def _rewrite_shebangs(venv: Path) -> None:
    for path in (venv / "bin").iterdir():
        if not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as source:
            first = source.readline()
            if not first.startswith(b"#!") or b"python" not in first.lower():
                continue
            rest = source.read()
        path.write_bytes(b"#!/usr/bin/env python3\n" + rest)
        path.chmod(path.stat().st_mode | 0o111)
    # Activation scripts embed the temporary build prefix. The bundle provides
    # its own relocatable `run` wrapper instead.
    for path in (venv / "bin").glob("activate*"):
        if path.is_file() or path.is_symlink():
            path.unlink()
    cfg = venv / "pyvenv.cfg"
    cfg.write_text(
        "\n".join(
            line
            for line in cfg.read_text().splitlines()
            if not line.startswith("command = ")
        )
        + "\n"
    )
    for cache in venv.rglob("__pycache__"):
        if cache.is_dir():
            shutil.rmtree(cache)
    for path in venv.rglob("*.pyc"):
        path.unlink()


def _run_wrapper(bundle: Path, spec: dict, python_minor: str, arch: str) -> None:
    allowed = "|".join(
        spec["python_commands"]
        + spec["binary_commands"]
        + list(spec["source_commands"])
    )
    source_cases = "".join(
        f'{name}) exec "$root/venv/bin/python" "$root/source/{name}/{record["entry"]}" "$@" ;;\n'
        for name, record in spec["source_commands"].items()
    )
    script = (
        "#!/bin/sh\nset -eu\n"
        'root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        "tool=${1:-}\n"
        f"case \"$tool\" in {allowed}) ;; *) echo 'unknown bundled tool' >&2; exit 2 ;; esac\n"
        "shift\n"
        f"test \"$(uname -m)\" = '{arch}' || {{ echo 'architecture mismatch' >&2; exit 2; }}\n"
        f"test \"$(/usr/bin/python3 -c 'import sys; print(str(sys.version_info[0])+chr(46)+str(sys.version_info[1]))')\" = '{python_minor}' || {{ echo 'Python mismatch' >&2; exit 2; }}\n"
        "unset PYTHONPATH PYTHONHOME\n"
        'PATH="$root/venv/bin:$root/bin:/usr/sbin:/sbin:$PATH"\nexport PATH\n'
        f'case "$tool" in\n{source_cases}esac\n'
        'if test -x "$root/venv/bin/$tool"; then exec "$root/venv/bin/$tool" "$@"; fi\n'
        'exec "$root/bin/$tool" "$@"\n'
    )
    target = bundle / "run"
    target.write_text(script, encoding="utf-8")
    target.chmod(0o755)


def _safe_tar(bundle: Path, output: Path, mtime: int) -> None:
    with (
        output.open("xb") as raw,
        gzip.GzipFile(fileobj=raw, mode="wb", mtime=mtime) as zipped,
    ):
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            for path in [bundle, *sorted(bundle.rglob("*"))]:
                if path.is_symlink() and path.resolve().is_relative_to(bundle) is False:
                    # A venv copied from another host must never archive a link
                    # to private build files. System Python symlinks are okay.
                    if not str(path.resolve()).startswith(("/usr/bin/", "/bin/")):
                        raise BundleError("external symlink in bundle")
                info = tar.gettarinfo(
                    str(path), arcname=str(path.relative_to(bundle.parent))
                )
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = mtime
                if info.isfile():
                    with path.open("rb") as source:
                        tar.addfile(info, source)
                else:
                    tar.addfile(info)


def build(args: argparse.Namespace, *, require_kali: bool = True) -> Path:
    spec = _spec(Path(args.inventory))
    _lock(Path(args.requirements))
    wheels = Path(args.wheelhouse).resolve(strict=True)
    wheel_files = sorted(wheels.glob("*.whl"))
    if not wheel_files or any(p.is_symlink() or not p.is_file() for p in wheel_files):
        raise BundleError("wheelhouse has no regular wheels")
    binaries = _mapping(args.binary, spec["binary_commands"], "binary")
    licenses = _mapping(args.license, spec["binary_commands"], "license")
    sources = _mapping(
        args.source, list(spec["source_commands"]), "source", directory=True
    )
    for name, path in binaries.items():
        if not os.access(path, os.X_OK):
            raise BundleError(f"binary is not executable: {name}")
    if require_kali:
        os_release = Path("/etc/os-release").read_text(encoding="utf-8")
        if not re.search(r"(?m)^ID=kali$", os_release):
            raise BundleError("build this release package on Kali")
        missing = [
            command
            for command in spec["kali_system_commands"]
            if shutil.which(command) is None
        ]
        if missing:
            raise BundleError("Kali base is missing: " + ", ".join(missing))
    version = args.version
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z0-9.-]+)?", version):
        raise BundleError("invalid release version")
    output = Path(args.output).resolve()
    if output.exists():
        raise BundleError("output already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    arch = platform.machine()
    system_python = Path("/usr/bin/python3")
    minor = subprocess.check_output(
        [
            str(system_python),
            "-c",
            "import sys; print(str(sys.version_info[0])+'.'+str(sys.version_info[1]))",
        ],
        text=True,
    ).strip()
    name = f"purplesploit-{version}-kali-{arch}-py{minor}"

    with tempfile.TemporaryDirectory(prefix="purplesploit-kali-build-") as scratch:
        bundle = Path(scratch) / name
        bundle.mkdir()
        clean_env = _clean_subprocess_env(os.environ)
        wheel_dir = bundle / "wheels"
        wheel_dir.mkdir()
        for source in wheel_files:
            shutil.copy2(source, wheel_dir / source.name)
        lock_path = bundle / "requirements.lock"
        shutil.copy2(args.requirements, lock_path)
        venv = bundle / "venv"
        subprocess.run(
            [str(system_python), "-m", "venv", "--copies", str(venv)],
            check=True,
            cwd=bundle,
            env=clean_env,
        )
        subprocess.run(
            [
                str(venv / "bin" / "python"),
                "-m",
                "pip",
                "install",
                "--no-index",
                "--find-links",
                str(wheel_dir),
                "--require-hashes",
                "-r",
                str(lock_path),
            ],
            check=True,
            cwd=bundle,
            env=clean_env,
        )
        check = [
            str(venv / "bin" / "python"),
            "-c",
            "import importlib.metadata as m,sys; "
            "sys.exit(0 if m.version('purplesploit')==sys.argv[1] else 2)",
            version,
        ]
        subprocess.run(check, check=True, cwd=bundle, env=clean_env)
        for alias, target in spec.get("python_aliases", {}).items():
            if not (venv / "bin" / target).is_file():
                raise BundleError(f"missing Python alias target: {target}")
            alias_path = venv / "bin" / alias
            if alias_path.exists():
                raise BundleError(
                    f"Python alias conflicts with installed command: {alias}"
                )
            alias_path.write_text(
                '#!/bin/sh\nexec "$(dirname -- "$0")/' + target + '" "$@"\n',
                encoding="utf-8",
            )
            alias_path.chmod(0o755)
        for command in spec["python_commands"]:
            if not (venv / "bin" / command).is_file():
                raise BundleError(f"missing Python command: {command}")
        for dist in spec["python_distributions"]:
            subprocess.run(
                [
                    str(venv / "bin" / "python"),
                    "-c",
                    "import importlib.metadata as m,sys; m.version(sys.argv[1])",
                    dist,
                ],
                check=True,
                cwd=bundle,
                env=clean_env,
            )
        _rewrite_shebangs(venv)
        bin_dir = bundle / "bin"
        bin_dir.mkdir()
        license_dir = bundle / "licenses"
        license_dir.mkdir()
        for command, source in binaries.items():
            shutil.copy2(source, bin_dir / command)
            shutil.copy2(licenses[command], license_dir / (command + ".LICENSE"))
        source_dir = bundle / "source"
        source_dir.mkdir()
        for command, root in sources.items():
            target = source_dir / command
            target.mkdir()
            _copy_source(root, target, spec["source_commands"][command]["include"])
            if not (target / spec["source_commands"][command]["entry"]).is_file():
                raise BundleError(f"missing source entry: {command}")
        shutil.copy2(ROOT / "LICENSE", license_dir / "purplesploit.LICENSE")
        _run_wrapper(bundle, spec, minor, arch)
        for path in bundle.rglob("*"):
            if (
                path.is_file()
                and not path.is_symlink()
                and path.stat().st_size < 2_000_000
            ):
                if scratch.encode() in path.read_bytes():
                    raise BundleError("temporary build path embedded in bundle")
        manifest = {
            "schema": "purplesploit.kali-release.v1",
            "version": version,
            "architecture": arch,
            "python_minor": minor,
            "inventory": spec,
            "files": {
                str(p.relative_to(bundle)): _digest(p)
                for p in sorted(bundle.rglob("*"))
                if p.is_file() and not p.is_symlink()
            },
        }
        (bundle / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        )
        # The same Python interpreter must still work after moving the tree.
        moved = Path(scratch) / (name + "-relocated")
        bundle.rename(moved)
        subprocess.run(
            [
                str(moved / "venv" / "bin" / "python"),
                "-c",
                "import importlib.metadata as m; m.version('purplesploit')",
            ],
            check=True,
            cwd=moved,
            env=clean_env,
        )
        moved.rename(bundle)
        try:
            epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
        except ValueError as exc:
            raise BundleError("invalid SOURCE_DATE_EPOCH") from exc
        if epoch < 0:
            raise BundleError("invalid SOURCE_DATE_EPOCH")
        try:
            _safe_tar(bundle, output, epoch)
        except BaseException:
            output.unlink(missing_ok=True)
            raise
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", default=str(DEFAULT_SPEC))
    parser.add_argument(
        "--requirements", required=True, help="fully pinned wheel hash lock"
    )
    parser.add_argument(
        "--wheelhouse", required=True, help="offline wheel files for the lock"
    )
    parser.add_argument("--binary", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--license", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--source", action="append", default=[], metavar="NAME=DIR")
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, help="new .tar.gz path")
    args = parser.parse_args(argv)
    try:
        result = build(args)
    except (BundleError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"bundle failed: {exc}\n")
    print(
        json.dumps({"archive": str(result), "sha256": _digest(result)}, sort_keys=True)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

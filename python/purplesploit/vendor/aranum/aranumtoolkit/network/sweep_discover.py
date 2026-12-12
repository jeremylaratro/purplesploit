#!/usr/bin/env python3
"""Discovery seam for ``aranum sweep``.

Classify an operator-supplied CIDR, nmap output file, or host list; run a
read-only nmap service scan when necessary; and normalize the result through
the existing nmap-parse.py JSON inventory contract.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence


NMAP_SUFFIXES = {".xml", ".gnmap", ".nmap"}
INPUT_KINDS = {"cidr", "nmap", "list"}
IPV4_RANGE_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}-\d{1,3}(?:\b|$)")
NMAP_ARG_FLAGS = frozenset({
    "-Pn", "-n", "-R", "-sS", "-sT", "-sU", "-sV", "-sn", "-sW",
    "-O", "-F", "-T0", "-T1", "-T2", "-T3", "-T4", "-T5", "--open",
    "--reason", "-6", "--version-light", "--version-all",
    "--defeat-rst-ratelimit",
})
NMAP_ARG_VALUE_FLAGS = frozenset({
    "-p", "--top-ports", "--exclude", "--version-intensity", "--min-rate",
    "--max-rate", "--min-parallelism", "--max-parallelism", "--max-retries",
    "--host-timeout", "--scan-delay", "--max-scan-delay", "--min-hostgroup",
    "--max-hostgroup",
})


class DiscoveryError(RuntimeError):
    """An operator-facing discovery error that should make sweep exit 2."""


def classify_input(target: str, kind: str | None = None) -> str:
    """Return ``cidr``, ``nmap``, or ``list`` for *target*.

    An explicit kind always wins. Auto-detection treats an existing nmap-format
    file as parsed input, CIDR/range syntax as a CIDR scan, and everything else
    (including a plain file of hosts) as a host list.
    """
    if kind is not None:
        if kind not in INPUT_KINDS:
            raise DiscoveryError(
                f"invalid input kind {kind!r}; choose from cidr, nmap, list"
            )
        return kind

    value = str(target).strip()
    if not value:
        raise DiscoveryError("target is empty")
    try:
        path = Path(value)
        if path.is_file():
            return "nmap" if path.suffix.lower() in NMAP_SUFFIXES else "list"
    except OSError as exc:
        raise DiscoveryError(f"cannot inspect input {value!r}: {exc}") from exc
    if "/" in value or IPV4_RANGE_RE.search(value):
        return "cidr"
    return "list"


def _split_inline_targets(target: str) -> list[str]:
    targets = [part for part in re.split(r"[\s,]+", target.strip()) if part]
    if not targets:
        raise DiscoveryError("target list is empty")
    unsafe = next((item for item in targets if item.startswith("-")), None)
    if unsafe is not None:
        raise DiscoveryError(f"target must not begin with '-': {unsafe!r}")
    return targets


def _target_args(target: str, kind: str) -> list[str]:
    path = Path(target)
    try:
        if path.exists():
            if not path.is_file():
                raise DiscoveryError(f"input is not a file: {path}")
            try:
                with path.open("rb") as stream:
                    stream.read(1)
            except OSError as exc:
                raise DiscoveryError(f"cannot read target list {path}: {exc}") from exc
            return ["-iL", str(path)]
    except OSError as exc:
        raise DiscoveryError(f"cannot inspect target {target!r}: {exc}") from exc
    return _split_inline_targets(target)


def _custom_scan_args(nmap_args: str | Sequence[str] | None) -> list[str]:
    if nmap_args is None:
        return ["-Pn", "-sV"]
    if isinstance(nmap_args, str):
        try:
            args = shlex.split(nmap_args)
        except ValueError as exc:
            raise DiscoveryError(f"invalid --nmap-args: {exc}") from exc
    else:
        args = list(nmap_args)
    if not args:
        raise DiscoveryError("--nmap-args must not be empty")

    index = 0
    while index < len(args):
        arg = args[index]
        if arg in NMAP_ARG_FLAGS:
            index += 1
            continue
        if arg in NMAP_ARG_VALUE_FLAGS:
            if index + 1 >= len(args):
                raise DiscoveryError(f"--nmap-args option {arg!r} requires a value")
            value = args[index + 1]
            if not value or value.startswith("-"):
                raise DiscoveryError(
                    f"--nmap-args rejected token {value!r}; "
                    f"option {arg!r} requires a value"
                )
            index += 2
            continue
        if arg.startswith("--") and "=" in arg:
            option, value = arg.split("=", 1)
            if option in NMAP_ARG_VALUE_FLAGS and value:
                index += 1
                continue
        raise DiscoveryError(
            f"--nmap-args rejected token {arg!r}; only read-only discovery, "
            "version, timing, port, and host-discovery options are allowed"
        )
    return args


def build_nmap_command(
    target: str,
    xml_path: Path,
    kind: str,
    nmap_args: str | Sequence[str] | None,
    ports: str | None,
    top_ports: int | None,
    executable: str = "nmap",
) -> list[str]:
    """Build, but do not execute, the bounded nmap discovery argv."""
    if kind not in {"cidr", "list"}:
        raise DiscoveryError(f"nmap scan is not valid for input kind {kind!r}")
    command = [executable, *_custom_scan_args(nmap_args)]
    if ports is not None:
        ports = ports.strip()
        if not ports or ports.startswith("-"):
            raise DiscoveryError("--ports must be a non-empty nmap port expression")
        command += ["-p", ports]
    elif top_ports is not None:
        if top_ports < 1:
            raise DiscoveryError("--top-ports must be at least 1")
        command += ["--top-ports", str(top_ports)]
    command += ["-oX", str(xml_path), *_target_args(target, kind)]
    return command


def _parse_inventory(source: Path, inventory_path: Path) -> dict:
    if not source.is_file():
        raise DiscoveryError(f"nmap input not found: {source}")
    parser = Path(__file__).resolve().with_name("nmap-parse.py")
    if not parser.is_file():
        raise DiscoveryError(f"nmap parser not found: {parser}")

    temporary = inventory_path.with_suffix(".json.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as output:
            result = subprocess.run(
                [str(sys.executable), str(parser), str(source), "--json"],
                stdout=output,
            )
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise DiscoveryError(f"could not run nmap parser: {exc}") from exc
    if result.returncode != 0:
        temporary.unlink(missing_ok=True)
        raise DiscoveryError(
            f"nmap parser rejected {source} (exit {result.returncode})"
        )
    try:
        inventory = json.loads(temporary.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        temporary.unlink(missing_ok=True)
        raise DiscoveryError(f"invalid inventory produced from {source}: {exc}") from exc
    if not isinstance(inventory, dict) or not isinstance(inventory.get("entries"), list):
        temporary.unlink(missing_ok=True)
        raise DiscoveryError(f"invalid inventory contract produced from {source}")
    temporary.replace(inventory_path)
    inventory_path.chmod(0o600)
    return inventory


def discover(
    target: str,
    out_dir: str | Path,
    kind: str | None,
    nmap_args: str | Sequence[str] | None,
    ports: str | None,
    top_ports: int | None,
) -> Path:
    """Discover services and return ``<out>/discovery/inventory.json``.

    Nmap-format input is parsed directly. CIDR/list input runs the nmap found on
    PATH and always writes XML beneath the operator-selected output directory.
    A non-zero nmap result is retained when its partial XML is parseable.
    """
    selected_kind = classify_input(target, kind)
    discovery_dir = Path(out_dir) / "discovery"
    try:
        discovery_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        discovery_dir.chmod(0o700)
    except OSError as exc:
        raise DiscoveryError(f"cannot create discovery output {discovery_dir}: {exc}") from exc
    inventory_path = discovery_dir / "inventory.json"

    scan_rc = 0
    if selected_kind == "nmap":
        source = Path(target)
        print(f"[*] discovery: using nmap file {source}", file=sys.stderr)
    else:
        executable = shutil.which("nmap")
        if executable is None:
            raise DiscoveryError(
                "nmap not found on PATH; install nmap or pass an existing "
                ".xml/.gnmap/.nmap file"
            )
        source = discovery_dir / "scan.xml"
        temporary_source = source.with_name(f"{source.name}.tmp")
        try:
            temporary_source.unlink(missing_ok=True)
        except OSError as exc:
            raise DiscoveryError(
                f"cannot prepare fresh discovery XML {temporary_source}: {exc}"
            ) from exc
        command = build_nmap_command(
            target, temporary_source, selected_kind, nmap_args, ports, top_ports,
            executable,
        )
        print(f"[*] discovery: scanning {target}", file=sys.stderr)
        try:
            scan_rc = subprocess.run(command).returncode
        except OSError as exc:
            temporary_source.unlink(missing_ok=True)
            raise DiscoveryError(f"could not run nmap: {exc}") from exc
        if not temporary_source.is_file():
            raise DiscoveryError(
                f"nmap exit {scan_rc} produced no discovery XML at {temporary_source}"
            )
        try:
            temporary_source.replace(source)
            source.chmod(0o600)
        except OSError as exc:
            raise DiscoveryError(
                f"cannot promote discovery XML to {source}: {exc}"
            ) from exc

    inventory = _parse_inventory(source, inventory_path)
    parsed_hosts = inventory.get("hosts")
    host_count = len(parsed_hosts) if isinstance(parsed_hosts, list) else 0
    entries = inventory.get("entries", [])
    if scan_rc != 0:
        if host_count < 1:
            raise DiscoveryError(
                f"nmap exit {scan_rc} produced no parsed hosts; refusing partial scan"
            )
        print(
            f"[!] nmap exit {scan_rc}; kept parseable partial XML "
            f"({host_count} host(s))",
            file=sys.stderr,
        )
    if not entries:
        print("[*] discovery: no reachable services found", file=sys.stderr)
    return inventory_path

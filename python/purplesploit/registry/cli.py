"""Thin registry CLI driver (S1 vertical-slice entry; NOT a packaged script).

``python -m purplesploit.registry.cli list|describe|form`` exercises the
describe/prepare lifecycle against a live Framework-backed registry, proving the
registry is drivable from a command surface. Entrypoint consolidation
(``purplesploit-cli``) is S2c and is out of scope here, so this is deliberately
not registered in ``pyproject.toml``.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from .loader import build_full_registry
from .drivers import RegistryDriver, render_cli_list
from .spec import Runtime


def _build(framework_needed: bool):
    # Use the single shared factory so this diagnostic surface sees the SAME
    # capability set as the web/CLI/TUI surfaces (aranum, fleet, SECRETS-SCAN
    # included) -- no surface may build a partial registry. ``framework_needed``
    # is retained for signature compatibility; the full registry always needs a
    # Framework for its modules.
    from purplesploit.core.framework import Framework
    framework = Framework()
    registry = build_full_registry(framework=framework)
    return registry, framework


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(prog="purplesploit-registry")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list capabilities")
    p_list.add_argument("--surface", choices=["module", "technique", "aranum"])
    p_list.add_argument("--json", action="store_true")

    p_desc = sub.add_parser("describe", help="describe one capability")
    p_desc.add_argument("id")

    p_surf = sub.add_parser("surfaces", help="count capabilities per surface")

    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    needs_modules = (args.command in {"list", "surfaces"}
                     and getattr(args, "surface", None) != "technique") or \
                    (args.command == "describe" and args.id.startswith("module/"))
    registry, _ = _build(framework_needed=needs_modules)
    driver = RegistryDriver(registry)

    if args.command == "list":
        if args.json:
            print(json.dumps(driver.list(args.surface), indent=2))
        else:
            print(render_cli_list(driver, args.surface))
        return 0
    if args.command == "surfaces":
        print(json.dumps(registry.surfaces(), indent=2))
        return 0
    if args.command == "describe":
        print(json.dumps(driver.describe(args.id), indent=2))
        return 0
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

"""Unified command dispatcher over the existing command-line interfaces."""
from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int | None:
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["-h"], ["--help"]):
        parser = argparse.ArgumentParser(
            prog="purplesploit-cli",
            description="PurpleSploit validation, registry, reports, and operator playbooks.",
            epilog="Validation subcommands also work directly, e.g. purplesploit-cli run --help.",
        )
        commands = parser.add_subparsers(metavar="COMMAND")
        commands.add_parser("validate", help="validation commands (use validate --help for the catalog)")
        commands.add_parser("registry", help="list, explain, and run the shared capability registry")
        commands.add_parser("ad-ingest", help="merge BloodHound/ldapdomaindump/bloodyAD/aranum into one AD graph")
        commands.add_parser("ad-auto", help="analyze BloodHound data and write an offline AD report")
        commands.add_parser("report", help="generate an assessment report")
        commands.add_parser("playbook", help="generate an operator command book")
        parser.print_help()
        return 0

    if args and args[0] == "ad-ingest":
        from .interop.ad_ingest_cli import main as ad_ingest_main

        return ad_ingest_main(args[1:])
    if args and args[0] == "ad-auto":
        from .interop.ad_auto_cli import main as ad_auto_main

        return ad_auto_main(args[1:])
    if args and args[0] == "registry":
        from .registry_cli import main as registry_main

        return registry_main(args[1:])
    if args and args[0] == "report":
        from ._argv import call_with_argv
        from .reporting.cli import main as report_main

        return call_with_argv(report_main, "purplesploit-cli report", args[1:])
    if args and args[0] == "playbook":
        from .validation.playbook import main as playbook_main

        return playbook_main(args[1:])

    from .validation.cli import main as validation_main

    return validation_main(args[1:] if args and args[0] == "validate" else args)


if __name__ == "__main__":
    raise SystemExit(main())

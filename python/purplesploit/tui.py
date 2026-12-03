"""Primary entry point for the existing interactive console."""
from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int | None:
    from ._argv import call_with_argv
    from .main import main as console_main

    return call_with_argv(
        console_main, "purplesploit-tui", list(sys.argv[1:] if argv is None else argv)
    )


if __name__ == "__main__":
    raise SystemExit(main())

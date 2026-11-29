"""Installed operator CLI dispatch for the console and validation engine."""
from __future__ import annotations

import sys


def main() -> int | None:
    if len(sys.argv) > 1 and sys.argv[1] == "validate":
        from .validation.cli import main as validation_main

        return validation_main(sys.argv[2:])

    from .main import main as console_main

    return console_main()

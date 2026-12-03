"""Adapt existing process-argv mains without changing their parsers."""
from __future__ import annotations

import sys
from collections.abc import Callable


def call_with_argv(main: Callable[[], int | None], prog: str, argv: list[str]) -> int | None:
    original = sys.argv
    try:
        sys.argv = [prog, *argv]
        return main()
    finally:
        sys.argv = original

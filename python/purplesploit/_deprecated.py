"""One-release compatibility aliases for the three primary commands."""
from __future__ import annotations

import sys


def _warn(old: str, new: str) -> None:
    print(f"warning: '{old}' is deprecated, use '{new}' instead", file=sys.stderr)


def operator_main(argv: list[str] | None = None) -> int | None:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "validate":
        from .cli import main

        _warn("purplesploit", "purplesploit-cli")
        return main(args[1:])
    from .tui import main

    _warn("purplesploit", "purplesploit-tui")
    return main(args)


def validate_main(argv: list[str] | None = None) -> int | None:
    from .cli import main

    _warn("purplesploit-validate", "purplesploit-cli")
    return main(list(sys.argv[1:] if argv is None else argv))


def report_main(argv: list[str] | None = None) -> int | None:
    from .cli import main

    _warn("purplesploit-report", "purplesploit-cli report")
    return main(["report", *(sys.argv[1:] if argv is None else argv)])


def playbook_main(argv: list[str] | None = None) -> int | None:
    from .cli import main

    _warn("purplesploit-playbook", "purplesploit-cli playbook")
    return main(["playbook", *(sys.argv[1:] if argv is None else argv)])


def _web_main(old: str, argv: list[str] | None) -> int | None:
    from .web_portal import main

    _warn(old, "purplesploit-web")
    return main(list(sys.argv[1:] if argv is None else argv))


def api_main(argv: list[str] | None = None) -> int | None:
    return _web_main("purplesploit-api", argv)


def legacy_api_main(argv: list[str] | None = None) -> int | None:
    return _web_main("purplesploit-legacy-api", argv)


def validate_web_main(argv: list[str] | None = None) -> int | None:
    return _web_main("purplesploit-validate-web", argv)

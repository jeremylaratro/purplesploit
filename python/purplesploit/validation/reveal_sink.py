"""Opt-in live secret display, isolated from stdout and receipt persistence."""
from __future__ import annotations

import sys

from .executors.base import SecretReveal

# Operator-set global: when True, --show-flag reveals fall back to STDOUT if no
# controlling terminal is available. Set once from --insecure in cli.main().
_INSECURE = False


def set_insecure(value: bool) -> None:
    """Enable (or disable) the --insecure stdout fallback for terminal-less reveals."""
    global _INSECURE
    _INSECURE = bool(value)


def reveal_to_terminal(reveals: list[SecretReveal], insecure: bool | None = None) -> None:
    """Write ONLY to the controlling terminal; never fall back to a log stream.

    With --insecure (``insecure=True``, or the global set via :func:`set_insecure`),
    a run with no controlling terminal falls back to STDOUT instead of suppressing
    the reveal -- operator-requested, loudly warned, and still never written to any
    receipt/log.
    """
    allow_stdout = _INSECURE if insecure is None else bool(insecure)
    try:
        with open("/dev/tty", "w", encoding="utf-8") as terminal:
            if not terminal.isatty():
                raise OSError("not a terminal")
            terminal.write("\n⚠  --show-flag: LIVE SECRETS — terminal only, "
                           "NOT in any receipt/log  ⚠\n")
            for reveal in reveals:
                terminal.write(f"  [{reveal.technique}]  {reveal.kind}  "
                               f"{reveal.principal}  {reveal.value}\n")
            terminal.flush()
            return
    except OSError:
        if not allow_stdout:
            # A lost terminal must not interrupt chain teardown or fall back to a log.
            print("[--show-flag] suppressed: no interactive terminal", file=sys.stderr)
            return
    # --insecure fallback: the operator explicitly accepted stdout exposure.
    sys.stderr.write("\n⚠  --insecure --show-flag: LIVE SECRETS written to STDOUT "
                     "(no controlling terminal) — may be captured by "
                     "logs/redirection/shell history  ⚠\n")
    for reveal in reveals:
        sys.stdout.write(f"  [{reveal.technique}]  {reveal.kind}  "
                         f"{reveal.principal}  {reveal.value}\n")
    sys.stdout.flush()

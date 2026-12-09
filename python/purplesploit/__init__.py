"""
PurpleSploit - Offensive Security Framework

A Metasploit-style framework with improved usability and persistent context.

Key Features:
- Persistent targets and credentials across module switches
- Auto-population of module options from context
- Service detection integration
- SQLite-based persistence
- Rich CLI with tables and formatted output
"""

from ._version import VERSION

__version__ = VERSION
__author__ = "PurpleSploit Team"

__all__ = [
    'Framework',
    'BaseModule',
    'ExternalToolModule',
    'Session',
]


def __getattr__(name: str):
    """Load the public framework types only when callers request them.

    Keeping package import lightweight lets dependency-free resources (notably
    the vendored Aranum data tree) be inspected from an offline wheel without
    importing the full execution stack and its runtime dependencies.
    """
    if name == "Framework":
        from .core.framework import Framework
        return Framework
    if name in {"BaseModule", "ExternalToolModule"}:
        from .core.module import BaseModule, ExternalToolModule
        return {"BaseModule": BaseModule, "ExternalToolModule": ExternalToolModule}[name]
    if name == "Session":
        from .core.session import Session
        return Session
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

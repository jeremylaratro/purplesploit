"""Vendored aranum tree + the SINGLE resource-root resolver.

This is the one adapter that resolves the vendored aranum resource root. Every
consumer (the registry aranum adapters, tests, the wheel-safety gate) MUST go
through :func:`resource` / :func:`vendor_root` -- no other code computes a path
into this tree. That keeps the "preserve aranum's relative path/data
resolution" hazard contained to one place (the known vendoring break-the-harness
failure mode).

Layout (frozen -- see VENDOR-SYNC.md). The root below is aranum's repo root as
its own scripts resolve it (``manifest.py`` -> ``Path(__file__).parents[2]``;
``local-enum.py`` -> ``parents[1]`` of the network dir), so the vendored copy
reproduces that exact shape and the upstream scripts' ``PROJECT_ROOT`` math is
unchanged::

    purplesploit/vendor/aranum/                 <- vendor_root() (== aranum repo root)
      VERSION                                   <- manifest._tool_version reads this
      LICENSE                                   <- aranum CC BY-NC-SA NOTICE
      VENDOR-SYNC.md
      aranumtoolkit/network/                    <- network-enum orchestrator + dispatchers
      standalones/{linux,windows}/              <- privesc-enum standalones
      standalones/{creds,jabber}/               <- non-obvious trees network dispatchers pull

Resolution uses ``importlib.resources.files`` so it works for an installed
wheel (unpacked into site-packages) exactly as for a source checkout.
"""
from __future__ import annotations

from importlib.resources import files
from pathlib import Path

#: the dotted package name of this vendored tree.
PACKAGE = __name__  # "purplesploit.vendor.aranum"


def vendor_root() -> Path:
    """Absolute filesystem path of the vendored aranum repo root.

    For an installed wheel this is the unpacked ``.../site-packages/purplesploit/
    vendor/aranum`` directory; for a source checkout it is the in-tree path. Both
    are real directories, so the upstream scripts' ``__file__``/``parents`` math
    resolves unchanged.
    """
    return Path(str(files(PACKAGE)))


def resource(*parts: str) -> Path:
    """Resolve a path under the vendor root, CONTAINED to it.

    ``parts`` are relative segments, e.g.
    ``resource("aranumtoolkit", "network", "dispatchers.json")``.

    MEDIUM (review 2): reject any absolute component or ``..`` so a caller (or
    data read from the tree, e.g. a dispatchers.json script name) can never
    traverse out of the vendor root; after resolving symlinks the candidate must
    still live under the (resolved) root. Raises ``ValueError`` on an escape.
    """
    for p in parts:
        s = str(p)
        seg = Path(s)
        if not s or seg.is_absolute() or s.startswith(("/", "\\")) or ".." in seg.parts:
            raise ValueError(f"unsafe vendor resource component: {s!r}")
    root = vendor_root().resolve()
    candidate = root.joinpath(*parts).resolve()
    candidate.relative_to(root)   # ValueError if a symlink/.. escaped the root
    return candidate


def resource_exists(*parts: str) -> bool:
    """True iff the resolved resource is an existing regular file.

    Never raises: a missing package / missing file / resolution error / an
    unsafe (traversal) path all read as absent, so a caller folds a missing or
    out-of-tree vendored dependency to a coded ``inconclusive`` instead of
    crashing (LOCAL-PRIVESC round-1 #6).
    """
    try:
        return resource(*parts).is_file()
    except (ModuleNotFoundError, FileNotFoundError, OSError, ValueError):
        return False

"""Keep import-time databases, plugins and console history out of the real home."""
from pathlib import Path
import selectors
import socket
from tempfile import TemporaryDirectory

import pytest


def pytest_configure(config):
    # Some legacy entrypoints initialize their stores during test collection,
    # before fixtures run. Isolate that state as well as ordinary test writes.
    directory = TemporaryDirectory(prefix='.unit-home-', dir=Path(__file__).resolve().parents[2])
    home = Path(directory.name)
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(Path, 'home', classmethod(lambda cls: home))
    monkeypatch.setenv('PURPLESPLOIT_HOME', str(home / '.purplesploit'))
    config._purplesploit_unit_home = directory, monkeypatch
    _sandbox_event_loop_wakeup(monkeypatch)


def _sandbox_event_loop_wakeup(monkeypatch):
    """Let in-process ASGI clients wake when the sandbox denies socket writes."""
    try:
        reader, writer = socket.socketpair()
        try:
            writer.send(b'wakeup')
        finally:
            reader.close()
            writer.close()
    except PermissionError:
        # asyncio queues cross-thread callbacks before attempting its socket
        # wakeup. A bounded select lets it consume that queue even when the
        # wakeup write is denied. No networking permissions are changed.
        select = selectors.DefaultSelector.select

        def bounded_select(self, timeout=None):
            return select(self, 0.01 if timeout is None else min(timeout, 0.01))

        monkeypatch.setattr(selectors.DefaultSelector, 'select', bounded_select)


def pytest_unconfigure(config):
    state = getattr(config, '_purplesploit_unit_home', None)
    if state is not None:
        directory, monkeypatch = state
        monkeypatch.undo()
        directory.cleanup()

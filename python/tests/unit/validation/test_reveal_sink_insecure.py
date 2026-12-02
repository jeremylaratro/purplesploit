"""reveal_sink --insecure stdout fallback (reconciled from feat/insecure-cred-io,
01DEC2026). --show-flag reveals go to /dev/tty only; with no controlling terminal
they are SUPPRESSED by default, and fall back to STDOUT only when the operator opted
in via --insecure (set_insecure / the insecure= arg), always with a loud stderr
warning. Never written to a receipt/log either way."""
from __future__ import annotations

import builtins
import io
from contextlib import redirect_stdout, redirect_stderr
from types import SimpleNamespace

from purplesploit.validation import reveal_sink


def _no_tty(monkeypatch):
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open",
                        lambda p, *a, **k: (_ for _ in ()).throw(OSError("no tty"))
                        if str(p) == "/dev/tty" else real_open(p, *a, **k))


_REVEAL = [SimpleNamespace(technique="KERBEROAST", kind="password",
                          principal="svc_sql", value="S3cr3t-krb5tgs")]


def test_no_terminal_default_suppresses_not_stdout(monkeypatch):
    monkeypatch.setattr(reveal_sink, "_INSECURE", False)
    _no_tty(monkeypatch)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        reveal_sink.reveal_to_terminal(_REVEAL)                # insecure defaults to global False
    assert "S3cr3t-krb5tgs" not in out.getvalue()             # never leaked to stdout
    assert "suppressed" in err.getvalue()


def test_insecure_arg_falls_back_to_stdout_with_warning(monkeypatch):
    _no_tty(monkeypatch)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        reveal_sink.reveal_to_terminal(_REVEAL, insecure=True)
    assert "S3cr3t-krb5tgs" in out.getvalue()                 # operator opted in
    assert "LIVE SECRETS" in err.getvalue()                   # loud warning


def test_set_insecure_global_drives_fallback(monkeypatch):
    _no_tty(monkeypatch)
    reveal_sink.set_insecure(True)
    try:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            reveal_sink.reveal_to_terminal(_REVEAL)            # insecure=None -> global True
        assert "S3cr3t-krb5tgs" in out.getvalue()
    finally:
        reveal_sink.set_insecure(False)                        # restore global


def test_explicit_insecure_false_overrides_global(monkeypatch):
    _no_tty(monkeypatch)
    reveal_sink.set_insecure(True)
    try:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            reveal_sink.reveal_to_terminal(_REVEAL, insecure=False)   # explicit wins
        assert "S3cr3t-krb5tgs" not in out.getvalue()
        assert "suppressed" in err.getvalue()
    finally:
        reveal_sink.set_insecure(False)

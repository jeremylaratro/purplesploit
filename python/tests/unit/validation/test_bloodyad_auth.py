"""Pin bloodyAD's host/hash flags across chained NT-hash identities."""
from types import SimpleNamespace

from purplesploit.validation.executors.base import redact_argv
from purplesploit.validation.executors.bloodyad import auth_argv


def test_nt_only_hash_is_password_argument_and_redacted():
    secret = "a" * 32
    cfg = SimpleNamespace(domain="example.test", username="operator", nt_hash=secret,
                          password=None)
    argv = auth_argv(cfg, "dc.example.test")
    assert argv == ["bloodyAD", "-d", "example.test", "-u", "operator",
                    "-p", ":" + secret, "--host", "dc.example.test"]
    shown = redact_argv(argv)
    assert secret not in " ".join(shown)
    assert "dc.example.test" in shown


def test_lm_nt_hash_is_passed_without_rewriting():
    secret = "b" * 32 + ":" + "c" * 32
    cfg = SimpleNamespace(domain="example.test", username="operator", nt_hash=secret,
                          password=None)
    assert auth_argv(cfg, "192.0.2.10")[-4:] == ["-p", secret, "--host", "192.0.2.10"]


def test_password_path_remains_supported():
    cfg = SimpleNamespace(domain="example.test", username="operator", nt_hash=None,
                          password="private")
    assert auth_argv(cfg, "dc.example.test")[-4:] == [
        "-p", "private", "--host", "dc.example.test"]

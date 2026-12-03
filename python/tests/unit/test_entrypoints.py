"""Packaging contract and argument forwarding for primary commands and aliases."""
from importlib import import_module
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest


PRIMARY = {
    "purplesploit-cli": "purplesploit.cli:main",
    "purplesploit-tui": "purplesploit.tui:main",
    "purplesploit-web": "purplesploit.web_portal:main",
}
ALIASES = {
    "purplesploit": "purplesploit._deprecated:operator_main",
    "purplesploit-validate": "purplesploit._deprecated:validate_main",
    "purplesploit-report": "purplesploit._deprecated:report_main",
    "purplesploit-playbook": "purplesploit._deprecated:playbook_main",
    "purplesploit-api": "purplesploit._deprecated:api_main",
    "purplesploit-legacy-api": "purplesploit._deprecated:legacy_api_main",
    "purplesploit-validate-web": "purplesploit._deprecated:validate_web_main",
}


def _load(target):
    module, name = target.split(":")
    return getattr(import_module(module), name)


def test_packaged_commands_are_three_primaries_and_seven_deprecated_aliases():
    # Read just the scripts section so this contract test also runs on Python 3.10.
    project = Path(__file__).resolve().parents[2] / "pyproject.toml"
    section = project.read_text().split("[project.scripts]\n", 1)[1].split("\n[", 1)[0]
    scripts = {}
    for line in section.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, target = line.split("=", 1)
            scripts[name.strip()] = target.strip().strip('"')
    assert scripts == {**PRIMARY, **ALIASES}
    for target in scripts.values():
        assert callable(_load(target))


@pytest.mark.parametrize("argv,forwarded", [
    (["validate", "run", "SHARE-LOOT", "--help"], ["run", "SHARE-LOOT", "--help"]),
    (["validate", "--help"], ["--help"]),
    (["run", "SHARE-LOOT", "--help"], ["run", "SHARE-LOOT", "--help"]),
    (["discover", "--domain", "lab.example"], ["discover", "--domain", "lab.example"]),
    ([], []),
])
def test_cli_delegates_validation(monkeypatch, argv, forwarded):
    target = Mock(return_value=7)
    monkeypatch.setattr("purplesploit.validation.cli.main", target)
    monkeypatch.setattr(sys, "argv", ["purplesploit-cli", *argv])
    assert _load(PRIMARY["purplesploit-cli"])() == 7
    target.assert_called_once_with(forwarded)


def test_cli_delegates_playbook(monkeypatch):
    target = Mock(return_value=5)
    monkeypatch.setattr("purplesploit.validation.playbook.main", target)
    assert _load(PRIMARY["purplesploit-cli"])(["playbook", "--domain", "lab.example"]) == 5
    target.assert_called_once_with(["--domain", "lab.example"])


@pytest.mark.parametrize("surface,target,argv,expected_prog", [
    ("purplesploit.cli", "purplesploit.reporting.cli", ["report", "--format", "json"],
     "purplesploit-cli report"),
    ("purplesploit.tui", "purplesploit.main", ["--db", "example.db"], "purplesploit-tui"),
])
@pytest.mark.parametrize("raises", [False, True])
def test_process_argv_mains_receive_arguments_and_restore_argv(
    monkeypatch, surface, target, argv, expected_prog, raises
):
    expected_args = argv[1:] if surface.endswith(".cli") else argv

    def delegated_main():
        assert sys.argv == [expected_prog, *expected_args]
        if raises:
            raise SystemExit(3)
        return 6

    delegate = Mock(side_effect=delegated_main)
    monkeypatch.setattr(import_module(target), "main", delegate)
    original = ["original", "untouched"]
    monkeypatch.setattr(sys, "argv", original)
    if raises:
        with pytest.raises(SystemExit) as exc:
            import_module(surface).main(argv)
        assert exc.value.code == 3
    else:
        assert import_module(surface).main(argv) == 6
    assert sys.argv is original
    delegate.assert_called_once_with()


@pytest.mark.parametrize("old,argv,target,forwarded,replacement", [
    ("purplesploit", [], "purplesploit.tui", [], "purplesploit-tui"),
    ("purplesploit", ["--db", "example.db"], "purplesploit.tui",
     ["--db", "example.db"], "purplesploit-tui"),
    ("purplesploit", ["validate", "run", "SHARE-LOOT", "--help"], "purplesploit.cli",
     ["run", "SHARE-LOOT", "--help"], "purplesploit-cli"),
    ("purplesploit-validate", ["run", "SHARE-LOOT", "--help"], "purplesploit.cli",
     ["run", "SHARE-LOOT", "--help"], "purplesploit-cli"),
    ("purplesploit-report", ["--format", "json"], "purplesploit.cli",
     ["report", "--format", "json"], "purplesploit-cli report"),
    ("purplesploit-playbook", ["--domain", "lab.example"], "purplesploit.cli",
     ["playbook", "--domain", "lab.example"], "purplesploit-cli playbook"),
    *[(old, ["--host", "127.0.0.1", "--port", "9000"], "purplesploit.web_portal",
       ["--host", "127.0.0.1", "--port", "9000"], "purplesploit-web")
      for old in ("purplesploit-api", "purplesploit-legacy-api", "purplesploit-validate-web")],
])
def test_deprecated_alias_warns_and_forwards(
    monkeypatch, capsys, old, argv, target, forwarded, replacement
):
    def forward(args):
        # The warning must precede the delegated command, including its errors/help.
        assert capsys.readouterr().err == (
            f"warning: '{old}' is deprecated, use '{replacement}' instead\n"
        )
        return 9

    delegate = Mock(side_effect=forward)
    monkeypatch.setattr(import_module(target), "main", delegate)
    monkeypatch.setattr(sys, "argv", [old, *argv])
    assert _load(ALIASES[old])() == 9
    delegate.assert_called_once_with(forwarded)
    assert capsys.readouterr() == ("", "")


def test_cli_help_exposes_dispatch_commands(capsys):
    assert _load(PRIMARY["purplesploit-cli"])(["--help"]) == 0
    help_text = capsys.readouterr().out
    assert all(name in help_text for name in ("validate", "report", "playbook"))


@pytest.mark.parametrize("module,argv,expected", [
    ("purplesploit.cli", ["validate", "run", "--help"], "TECHNIQUE"),
    ("purplesploit.cli", ["report", "--help"], "--findings"),
    ("purplesploit.cli", ["playbook", "--help"], "--output-file"),
    ("purplesploit.tui", ["--help"], "--modules"),
    ("purplesploit.web_portal", ["--help"], "--secure"),
])
def test_primary_help_runs_in_fresh_process(module, argv, expected):
    result = subprocess.run(
        [sys.executable, "-B", "-m", module, *argv], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert expected in result.stdout


@pytest.mark.parametrize("secure", [False, True])
def test_web_builds_supported_application_and_passes_it_to_uvicorn(
    monkeypatch, capsys, secure
):
    from purplesploit import web_portal

    for name in ("PURPLESPLOIT_API_TOKEN", "PURPLESPLOIT_SECURE", "PURPLESPLOIT_INSECURE"):
        monkeypatch.delenv(name, raising=False)
    if secure:
        monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", "entrypoint-test-token")
    app = object()
    builder = Mock(return_value=app)
    runner = Mock()
    monkeypatch.setattr("purplesploit.services.server.build_application", builder)
    monkeypatch.setattr("uvicorn.run", runner)
    web_portal.main(["--host", "localhost", "--port", "9000", "--data-dir", "portal-data",
                     "--secure" if secure else "--insecure"])
    builder.assert_called_once_with(data_dir="portal-data", bind_host="localhost", insecure=not secure)
    runner.assert_called_once_with(app, host="localhost", port=9000, log_level="info")
    assert ("NO AUTHENTICATION" in capsys.readouterr().err) is not secure


def test_web_environment_bind_settings(monkeypatch):
    monkeypatch.setenv("PURPLESPLOIT_HOST", "localhost")
    monkeypatch.setenv("PURPLESPLOIT_PORT", "9100")
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", "entrypoint-test-token")
    monkeypatch.setattr("purplesploit.services.server.build_application", Mock(return_value="app"))
    runner = Mock()
    monkeypatch.setattr("uvicorn.run", runner)
    _load(PRIMARY["purplesploit-web"])(["--secure"])
    runner.assert_called_once_with("app", host="localhost", port=9100, log_level="info")


@pytest.mark.parametrize("argv", [["--help"], ["--port", "invalid"], ["--secure"]])
def test_web_help_and_invalid_arguments_never_build_or_bind(monkeypatch, argv):
    monkeypatch.delenv("PURPLESPLOIT_API_TOKEN", raising=False)
    builder = Mock()
    runner = Mock()
    monkeypatch.setattr("purplesploit.services.server.build_application", builder)
    monkeypatch.setattr("uvicorn.run", runner)
    with pytest.raises(SystemExit) as exc:
        _load(PRIMARY["purplesploit-web"])(argv)
    assert exc.value.code == (0 if argv == ["--help"] else 2)
    builder.assert_not_called()
    runner.assert_not_called()

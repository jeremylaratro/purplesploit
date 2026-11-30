"""Console validation uses the operator CLI without leaking arguments to history."""
import json
from unittest.mock import MagicMock, patch

from purplesploit.ui.commands import CommandHandler, redact_command_line


def _handler():
    framework = MagicMock()
    with patch("purplesploit.ui.commands.Display"), patch(
            "purplesploit.ui.commands.InteractiveSelector"):
        handler = CommandHandler(framework)
    handler.display = MagicMock()
    return handler, framework


def test_manual_hop_uses_same_cli_and_redacts_console_history():
    handler, framework = _handler()
    with patch("purplesploit.validation.cli.main", return_value=0) as cli:
        assert handler.execute(
            "validate run PASSWORD-SPRAY --domain lab.example --dc-ip dc.lab.example "
            "--spray-password-file '/private/candidate file' --allow-destructive")
    cli.assert_called_once_with([
        "run", "PASSWORD-SPRAY", "--domain", "lab.example", "--dc-ip", "dc.lab.example",
        "--spray-password-file", "/private/candidate file", "--allow-destructive",
    ])
    framework.session.add_command.assert_called_once_with("validate [redacted]")


def test_automatic_hopping_uses_same_cli_and_gates():
    handler, framework = _handler()
    with patch("purplesploit.validation.cli.main", return_value=0) as cli:
        assert handler.execute(
            "validate autopwn --execute --review-hops --proof-only --as-cred 0")
    cli.assert_called_once_with([
        "autopwn", "--execute", "--review-hops", "--proof-only", "--as-cred", "0",
    ])
    framework.session.add_command.assert_called_once_with("validate [redacted]")


def test_help_and_parser_errors_leave_console_running():
    handler, _ = _handler()
    with patch("purplesploit.validation.cli.main", side_effect=SystemExit(2)) as cli:
        assert handler.execute("validate --bad-option")
    cli.assert_called_once_with(["--bad-option"])
    handler.display.print_warning.assert_called_once()
    with patch("purplesploit.validation.cli.main", side_effect=SystemExit(0)) as cli:
        assert handler.execute("validate")
    cli.assert_called_once_with(["--help"])


def test_validation_exception_does_not_print_private_value():
    handler, framework = _handler()
    with patch("purplesploit.validation.cli.main", side_effect=ValueError("private-value")):
        assert handler.execute("validate run ASREP --password private-value")
    handler.display.print_error.assert_called_once_with("Validation command failed")
    framework.session.add_command.assert_called_once_with("validate [redacted]")
    assert redact_command_line("validate --hash private-value") == "validate [redacted]"


def test_real_ioc_status_uses_validation_cli(capsys):
    handler, framework = _handler()
    assert handler.execute("validate ioc")
    status = json.loads(capsys.readouterr().out)
    assert status["selected"] == status["registered"] == 25
    assert status["gate"] == "open"
    framework.session.add_command.assert_called_once_with("validate [redacted]")

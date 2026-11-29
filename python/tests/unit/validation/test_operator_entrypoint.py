"""The installed operator command reaches the validation engine directly."""
from types import ModuleType
from unittest.mock import Mock, patch

from purplesploit.entrypoint import main


def test_validate_delegates_arguments_and_exit_status():
    with patch("sys.argv", ["purplesploit", "validate", "autopwn", "--help"]), \
         patch("purplesploit.validation.cli.main", return_value=7) as validation_main:
        assert main() == 7
    validation_main.assert_called_once_with(["autopwn", "--help"])


def test_console_remains_default():
    console_module = ModuleType("purplesploit.main")
    console_module.main = Mock(return_value=None)
    with patch("sys.argv", ["purplesploit", "--db", "/tmp/example.db"]), \
         patch.dict("sys.modules", {"purplesploit.main": console_module}):
        assert main() is None
    console_module.main.assert_called_once_with()

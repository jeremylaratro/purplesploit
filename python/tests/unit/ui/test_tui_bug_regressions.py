"""Proving regressions for stream-Q TUI backlog L1--L10."""
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from purplesploit.core.auto_enum import EnumScope
from purplesploit.core.jobs import JobManager
from purplesploit.core.session import Session
from purplesploit.ui.commands import CommandHandler


@pytest.fixture
def console():
    framework = MagicMock()
    framework.session = Session()
    framework.modules = {}
    with patch('purplesploit.ui.commands.InteractiveSelector'):
        handler = CommandHandler(framework)
    output = StringIO()
    handler.display.console = Console(file=output, width=120, color_system=None)
    return handler, framework, output


@pytest.mark.parametrize('exception', [EOFError, KeyboardInterrupt])
@pytest.mark.parametrize('command', ['defaults reset nmap', 'hosts sudo'])
def test_l1_confirmation_interrupt_cancels_without_mutation(console, exception, command):
    handler, framework, output = console
    framework.session.targets.add({'type': 'network', 'ip': '192.0.2.1', 'name': 'dc.lab.test'})
    with patch('builtins.input', side_effect=exception), patch('subprocess.run') as run:
        assert handler.execute(command)
    assert 'cancelled' in output.getvalue()
    assert 'Traceback' not in output.getvalue()
    run.assert_not_called()
    framework.database.delete_all_module_defaults.assert_not_called()


@pytest.mark.parametrize('action', ['status', 'stop'])
def test_l2_unknown_job_has_no_keyerror_quotes(console, action):
    handler, _, output = console
    manager = JobManager()
    handler.services = SimpleNamespace(job_get=manager.get,
                                       job_control=lambda job_id, action: manager.get(job_id))
    with pytest.raises(KeyError) as exc:
        manager.get('1')
    assert exc.value.args == ('Unknown job: 1',)
    assert handler.execute(f'jobs {action} 1')
    assert 'Unknown job: 1' in output.getvalue()
    assert "'Unknown" not in output.getvalue()


@pytest.mark.parametrize('args,expected', [([], 'No sessions'), (['list'], 'No sessions'),
                                         (['active'], 'No active sessions'),
                                         (['elevated'], 'No elevated sessions')])
def test_l3_empty_sessions_grammar(console, args, expected):
    handler, _, output = console
    handler._session_manager = SimpleNamespace(sessions={}, get_active_sessions=lambda: [],
                                              get_elevated_sessions=lambda: [])
    assert handler.cmd_sessions(args)
    assert expected in output.getvalue()
    assert 'No all sessions' not in output.getvalue()


@pytest.mark.parametrize('with_services', [True, False])
def test_l4_invalid_scope_lists_all_valid_scopes_before_execution(console, with_services):
    handler, _, output = console
    handler.services = MagicMock() if with_services else None
    with patch('purplesploit.core.auto_enum.create_auto_enum') as create:
        assert handler.execute('auto 192.0.2.1 --scope bogus')
    for scope in EnumScope:
        assert scope.value in output.getvalue()
    assert 'not a valid EnumScope' not in output.getvalue()
    create.assert_not_called()
    if with_services:
        handler.services.run_auto_enum.assert_not_called()


def test_l5_recent_only_tracks_successful_loads_and_canonical_shortcuts(console):
    handler, framework, output = console
    module = MagicMock(name='module')
    module.name = 'SMB'
    module.has_operations.return_value = False
    framework.modules = {'network/nxc_smb': SimpleNamespace(description='SMB', path='network/nxc_smb')}
    framework.use_module.return_value = module
    assert handler.execute('use smb')
    framework.use_module.return_value = None
    for command in ['use ""', 'use -1', 'use nosuch/module', 'use 0']:
        assert handler.execute(command)
    assert len(framework.session.command_history) == 5  # failures remain in audit history
    output.seek(0)
    output.truncate()
    assert handler.execute('recent')
    assert handler._recent_modules == ['network/nxc_smb']
    assert 'network/nxc_smb' in output.getvalue()
    assert 'nosuch/module' not in output.getvalue()
    assert '-1' not in output.getvalue()
    handler.cmd_recent(['select'])
    handler.interactive.select_module.assert_called_once_with(
        [framework.modules['network/nxc_smb']], auto_load_single=False)


@pytest.mark.parametrize('suffix', ['--template nosuch', '--template'])
def test_l6_invalid_template_never_creates_empty_workflow(console, suffix):
    handler, _, output = console
    engine = MagicMock()
    engine.list_templates.return_value = [{'id': 'recon'}]
    handler.services = SimpleNamespace(workflows=engine)
    assert handler.execute(f'workflow create x {suffix}')
    engine.create_workflow.assert_not_called()
    assert 'template' in output.getvalue()
    if suffix.endswith('nosuch'):
        assert 'recon' in output.getvalue()


@pytest.mark.parametrize('command', ['target notanip!!', 'target 999.2.3.4',
                                     'target https://', 'targets add notanip!!',
                                     'cred :', 'cred x', 'cred :password',
                                     'cred user:', 'creds add :', 'creds add x'])
def test_l7_bad_target_and_credential_inputs_do_not_change_context(console, command):
    handler, framework, output = console
    assert handler.execute(command)
    framework.add_target.assert_not_called()
    framework.add_credential.assert_not_called()
    assert not framework.session.targets.list()
    assert not framework.session.credentials.list()
    assert 'Invalid target' in output.getvalue() or 'required' in output.getvalue() or 'requires' in output.getvalue()


@pytest.mark.parametrize('target', ['dc.lab.test', '192.0.2.1', '192.0.2.0/24',
                                    '2001:db8::1', 'https://lab.test:8443/path'])
def test_l7_valid_target_forms_are_still_accepted(console, target):
    handler, framework, _ = console
    assert handler.execute('target ' + target)
    framework.add_target.assert_called_once()


@pytest.mark.parametrize('action', [[], ['export'], ['append'], ['sudo']])
def test_l7_hosts_rejects_old_garbage_and_hostname_only_targets(console, tmp_path, action):
    handler, framework, output = console
    framework.session.targets.targets = [
        {'ip': 'notanip!!', 'name': 'notanip!!'},
        {'ip': 'dc.lab.test', 'name': 'dc.lab.test'},
        {'ip': '192.0.2.1', 'name': 'bad\nname'},
    ]
    destination = tmp_path / 'hosts'
    args = action + ([str(destination)] if action in [['export'], ['append']] else [])
    with patch('subprocess.run') as run, patch('builtins.input') as prompt:
        assert handler.cmd_hosts(args)
    run.assert_not_called()
    prompt.assert_not_called()
    assert not destination.exists()
    assert 'notanip!!' not in output.getvalue()
    assert 'No valid targets' in output.getvalue()


def test_l8_wordlists_list_filters_category(console):
    handler, framework, output = console
    framework.session.wordlists.wordlists['password'] = [{'path': '/p', 'name': 'password-only'}]
    framework.session.wordlists.wordlists['username'] = [{'path': '/u', 'name': 'username-only'}]
    assert handler.execute('wordlists list password')
    assert 'password-only' in output.getvalue()
    assert 'username-only' not in output.getvalue()


def test_l9_unknown_set_option_explains_and_lists_valid_names(console):
    handler, framework, output = console
    module = MagicMock()
    module.options = {'RHOST': {}, 'PORT': {}}
    module.set_option.return_value = False
    framework.session.current_module = module
    assert handler.execute('set TARGET 192.0.2.1')
    assert 'Unknown option: TARGET' in output.getvalue()
    assert 'Valid options: PORT, RHOST' in output.getvalue()


def test_l9_rejected_known_option_explains_next_step(console):
    handler, framework, output = console
    module = MagicMock()
    module.options = {'PORT': {}}
    module.set_option.return_value = False
    framework.session.current_module = module
    assert handler.execute('set PORT bogus')
    assert 'Module rejected option PORT' in output.getvalue()
    assert "'options'" in output.getvalue()


def test_l10_help_has_no_bogus_agents_entry_at_narrow_width(console):
    handler, _, output = console
    handler.display.console.width = 80
    assert handler.execute('help')
    assert 'agents' not in handler.commands
    assert 'agents' not in output.getvalue()
    assert 'ligolo auto' in output.getvalue()
    assert 'registry run' in output.getvalue()

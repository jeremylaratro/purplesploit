"""Native TUI registry dispatch, bound forms, credentials and broker gates."""
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import warnings

import pytest
from rich.console import Console

from purplesploit.core.session import Session
from purplesploit.registry import CapabilityRegistry
from purplesploit.registry.schema import CanonicalParamSpec
from purplesploit.registry.spec import CapabilitySpec, PreparedCapability, make_job_result
from purplesploit.services.broker import ExecutionBroker, PublicJobResult
from purplesploit.ui.commands import CommandHandler, redact_command_line
from purplesploit.ui.registry_commands import RegistryConsole


SECRET = 'SENTINEL_PRIVATE_MATERIAL'


def spec(cap_id='aranum/fleet-privesc', surface='aranum', **metadata):
    return CapabilitySpec(cap_id, 'Test capability', 'audit', surface, 'sync',
                          cred_requirements=('credential',), metadata=metadata)


@pytest.fixture
def console():
    framework = MagicMock()
    framework.session = Session()
    with patch('purplesploit.ui.commands.InteractiveSelector'):
        handler = CommandHandler(framework)
    output = StringIO()
    handler.display.console = Console(file=output, width=160, color_system=None)
    broker = MagicMock()
    broker.policy = None
    broker.describe.return_value = spec().to_dict()
    broker.form.return_value = {
        'params': [CanonicalParamSpec('scope', 'str', 'Hosts', required=True).to_dict(),
                   CanonicalParamSpec('concurrency', 'int', 'Workers', default=16).to_dict(),
                   CanonicalParamSpec('password', 'str', 'Password', secret=True, resolved=True).to_dict()],
        'defaults': {'concurrency': 16}, 'required': ['scope'], 'cred_requirements': ['credential'],
    }
    broker.run.return_value = PublicJobResult('aranum/fleet-privesc', 'aranum', 'complete',
                                              'public-job', {'host_count': 2})
    handler._registry_console = RegistryConsole(framework, handler.display, broker=broker)
    return handler, framework, broker, output


def feed(answers):
    return patch('builtins.input', side_effect=answers)


def test_list_dispatch_groups_broker_catalog_without_preparing(console):
    handler, _, broker, output = console
    broker.catalog.return_value = [spec().to_dict(),
                                  spec('validation/LAPS', 'technique', technique='LAPS').to_dict(),
                                  spec('module/impacket/secretsdump', 'module').to_dict()]
    assert handler.execute('registry list')
    broker.catalog.assert_called_once_with(None)
    assert all(name in output.getvalue() for name in ['aranum/fleet-privesc', 'validation/LAPS',
                                                     'module/impacket/secretsdump'])
    assert all(f'{surface} / audit' in output.getvalue() for surface in ['aranum', 'module', 'technique'])
    broker.form.assert_not_called()
    broker.run.assert_not_called()


def test_list_surface_filter_and_lazy_shared_composition(console):
    handler, framework, broker, _ = console
    handler._registry_console = None
    services = SimpleNamespace(policy=object())
    handler.services = services
    broker.catalog.return_value = []
    with patch('purplesploit.ui.registry_commands.build_registry') as build, patch(
            'purplesploit.ui.registry_commands.ExecutionBroker', return_value=broker) as create:
        assert handler.execute('registry list aranum')
        assert handler.execute('registry list module')
    build.assert_called_once_with(framework, include_aranum=True, include_fleet=True)
    create.assert_called_once_with(build.return_value, policy=services.policy)
    assert broker.catalog.call_args_list[0].args == ('aranum',)


def test_explain_dispatch_reuses_shared_technique_help_without_live_preparation(console):
    handler, _, broker, output = console
    broker.describe.return_value = spec('validation/LAPS', 'technique', technique='LAPS').to_dict()
    with patch('purplesploit.ui.registry_commands.explain_text', return_value='Shared technique help') as explain:
        assert handler.execute('registry explain validation/LAPS')
    explain.assert_called_once_with('LAPS')
    assert 'Shared technique help' in output.getvalue()
    broker.form.assert_not_called()
    broker.run.assert_not_called()


def test_explain_fleet_uses_shared_descriptor(console):
    handler, _, broker, output = console
    assert handler.execute('registry explain aranum/fleet-privesc')
    assert 'aranum/fleet-privesc' in output.getvalue()
    assert 'cred_requirements' in output.getvalue()
    broker.run.assert_not_called()


@pytest.mark.parametrize('mode', ['none', 'current', 'new'])
def test_run_bound_form_resolves_credentials_and_renders_only_public_result(console, mode, capsys):
    handler, framework, broker, output = console
    if mode == 'current':
        framework.session.credentials.add({'username': 'alice', 'password': SECRET, 'domain': 'lab.test'})
    credential_answers = {'none': ['none'], 'current': ['current'],
                          'new': ['new', 'alice', 'lab.test', 'password']}[mode]
    # Run root/store, credential selection, bound scope/concurrency, confirmation.
    answers = ['', ''] + credential_answers + ['192.0.2.1,192.0.2.2', '8', 'yes']
    with feed(answers), patch('purplesploit.ui.registry_commands.getpass',
                             side_effect=[SECRET, ''] if mode == 'new' else ['']) as hidden:
        assert handler.execute('registry run aranum/fleet-privesc')
    call = broker.run.call_args
    assert call.args[0] == 'aranum/fleet-privesc'
    assert call.args[1].framework is framework
    assert call.kwargs['inputs'] == {'scope': '192.0.2.1,192.0.2.2', 'concurrency': '8'}
    assert call.kwargs['confirm_destructive'] is True
    ref = call.kwargs['credential_ref']
    assert (ref is None) if mode == 'none' else (ref['password'] == SECRET and ref['username'] == 'alice')
    assert broker.form.call_args.args[3] == ref
    assert hidden.called
    broker.release.assert_called_once_with('public-job')
    assert 'host_count' in output.getvalue()
    assert SECRET not in output.getvalue() + repr(framework.session.command_history) + capsys.readouterr().out
    assert redact_command_line('registry run --password ' + SECRET) == 'registry [redacted]'


def test_store_credential_uses_shared_resolver(console, tmp_path):
    handler, _, broker, output = console
    from purplesploit.validation.credential_store import CredentialStore
    from purplesploit.validation.executors.base import Credential, CAP_PASSWORD
    store = CredentialStore(tmp_path / 'creds.json')
    store.upsert([Credential(state='S0', channel=CAP_PASSWORD, value=SECRET,
                             principal='alice', domain='lab.test', secret_type='password')])
    with feed(['', str(tmp_path), 'store', '0', '192.0.2.1', '', 'no']), patch(
            'purplesploit.ui.registry_commands.getpass', return_value=''):
        assert handler.execute('registry run aranum/fleet-privesc')
    assert broker.run.call_args.kwargs['credential_ref']['password'] == SECRET
    assert SECRET not in output.getvalue()


@pytest.mark.parametrize('answer,confirmed', [('yes', True), ('true', False), ('', False), ('no', False)])
def test_confirmation_is_strict_and_policy_context_reaches_broker(console, answer, confirmed):
    handler, _, broker, _ = console
    broker.policy = SimpleNamespace(enforce=True)
    with feed(['', '', 'none', '192.0.2.1', '', 'eng-1', 'approval-1', answer]), patch(
            'purplesploit.ui.registry_commands.getpass', return_value=''):
        assert handler.execute('registry run aranum/fleet-privesc')
    assert broker.run.call_args.kwargs['confirm_destructive'] is confirmed
    assert broker.run.call_args.kwargs['engagement_id'] == 'eng-1'
    assert broker.run.call_args.kwargs['approval_id'] == 'approval-1'


def test_module_run_preserves_target_context(console):
    handler, framework, broker, _ = console
    framework.session.targets.add({'type': 'network', 'ip': '192.0.2.1'})
    broker.describe.return_value = spec('module/impacket/secretsdump', 'module').to_dict()
    broker.form.return_value = {'params': []}
    with feed(['', '', 'none', '', 'no']):
        assert handler.execute('registry run module/impacket/secretsdump')
    assert broker.run.call_args.kwargs['target_or_finding'] == {'type': 'network', 'ip': '192.0.2.1'}


def test_technique_runtime_has_explicit_authorizer_and_bound_config(console):
    handler, _, broker, _ = console
    broker.describe.return_value = spec('validation/LAPS', 'technique', technique='LAPS').to_dict()
    broker.form.return_value = {'params': []}
    with feed(['', '', 'lab.test', '192.0.2.1', 'yes', 'none', 'dc.lab.test', 'no']):
        assert handler.execute('registry run validation/LAPS')
    runtime = broker.run.call_args.args[1]
    assert runtime.validation_config.domain == 'lab.test'
    assert runtime.validation_config.dc_ip == '192.0.2.1'
    assert runtime.authorizer is not None
    assert runtime.validation_config.allow_destructive is False
    assert broker.run.call_args.kwargs['target_or_finding'] == 'dc.lab.test'


@pytest.mark.parametrize('failure', ['describe', 'form', 'run'])
def test_provider_failures_never_render_secret_exception_or_traceback(console, failure, capsys):
    handler, _, broker, output = console
    getattr(broker, failure).side_effect = ValueError(SECRET)
    with feed(['', '', 'none', '192.0.2.1', '', 'no']), patch(
            'purplesploit.ui.registry_commands.getpass', return_value=SECRET):
        assert handler.execute('registry run aranum/fleet-privesc')
    assert 'Registry command failed' in output.getvalue()
    captured = capsys.readouterr()
    assert SECRET not in output.getvalue() + captured.out + captured.err
    assert 'Traceback' not in captured.err


@pytest.mark.parametrize('exception', [EOFError, KeyboardInterrupt])
def test_interrupting_form_does_not_execute(console, exception):
    handler, _, broker, output = console
    with feed(['', '', 'none', exception]):
        assert handler.execute('registry run aranum/fleet-privesc')
    assert 'cancelled' in output.getvalue()
    broker.run.assert_not_called()


def test_hidden_prompt_refuses_getpass_echo_fallback(console):
    handler, _, broker, output = console
    from getpass import GetPassWarning

    def fallback(prompt):
        warnings.warn(SECRET, GetPassWarning)
        return SECRET

    with feed(['', '', 'new', 'alice', 'lab.test', 'password']), patch(
            'purplesploit.ui.registry_commands.getpass', side_effect=fallback):
        assert handler.execute('registry run aranum/fleet-privesc')
    broker.run.assert_not_called()
    assert SECRET not in output.getvalue()


class FakeProvider:
    id = 'aranum/fleet-privesc'

    def __init__(self, **metadata):
        self.metadata = metadata
        self.executions = []

    def describe(self):
        return spec(**self.metadata)

    def prepare(self, runtime, target=None, credential=None):
        def execute(inputs):
            print(SECRET)  # an executor/provider diagnostic is NOT public output
            self.executions.append(inputs)
            return make_job_result(self.id, 'aranum', 'complete', public={'count': 1}, private=SECRET)
        return PreparedCapability(self.describe(), [CanonicalParamSpec('count', 'int', required=True)], execute)


@pytest.mark.parametrize('confirmation,executed,reason', [('no', False, 'destructive_unconfirmed'),
                                                        ('yes', True, 'complete')])
def test_real_broker_keeps_destructive_gate_and_private_products_inside(console, confirmation, executed, reason, capsys):
    handler, _, _, output = console
    registry = CapabilityRegistry()
    provider = FakeProvider(destructive=True)
    registry.register(provider)
    broker = ExecutionBroker(registry)
    handler._registry_console.broker = broker
    with feed(['', '', 'none', '1', confirmation]):
        assert handler.execute('registry run aranum/fleet-privesc')
    assert bool(provider.executions) is executed
    assert reason in output.getvalue()
    assert broker.tracked_ids() == []
    captured = capsys.readouterr()
    assert SECRET not in output.getvalue() + captured.out + captured.err


def test_real_broker_validates_bound_inputs_without_echoing_values(console):
    handler, _, _, output = console
    registry = CapabilityRegistry()
    provider = FakeProvider()
    registry.register(provider)
    handler._registry_console.broker = ExecutionBroker(registry)
    with feed(['', '', 'none', SECRET, 'no']):
        assert handler.execute('registry run aranum/fleet-privesc')
    assert not provider.executions
    assert 'input_invalid' in output.getvalue()
    assert SECRET not in output.getvalue()


@pytest.mark.parametrize('args', ['run', 'list bogus', 'run aranum/fleet-privesc --password secret', 'bogus'])
def test_invalid_registry_syntax_never_executes(console, args):
    handler, _, broker, output = console
    assert handler.execute('registry ' + args)
    broker.run.assert_not_called()
    assert 'Usage:' in output.getvalue()

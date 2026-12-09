"""Interactive registry discovery and forms over the shared execution broker."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from getpass import GetPassWarning, getpass
import os
from pathlib import Path
import warnings

from purplesploit.core.database import canonical_data_dir
from purplesploit.registry import build_full_registry
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.registry_runtime import (
    RegistryRuntimeFactory, consume_registry_result, normalize_registry_target,
    parse_registry_config,
)
from purplesploit.services.credentials import activate_credential
from purplesploit.services.privesc_presentation import present_registry_result
from purplesploit.validation.technique_help import explain_text


class _DiscardOutput:
    """Provider diagnostics may contain secrets; only broker DTOs are rendered."""

    def write(self, value):
        return len(value)

    def flush(self):
        pass


@contextmanager
def _public_output_only():
    sink = _DiscardOutput()
    with redirect_stdout(sink), redirect_stderr(sink):
        yield


def _secret(prompt):
    # Refuse getpass's echoing fallback on terminals without echo control.
    with warnings.catch_warnings():
        warnings.simplefilter('error', GetPassWarning)
        return getpass(prompt)


def _prompt(label, default=None):
    suffix = f" [{default}]" if default is not None else ""
    answer = input(f"{label}{suffix}: ").strip()
    return answer if answer else default


class RegistryConsole:
    """Console composition root; execution stays in the shared broker."""

    def __init__(self, framework, display, *, services=None, broker=None):
        self.framework = framework
        self.display = display
        self.services = services
        self.broker = broker

    def _get_broker(self):
        if self.broker is None:
            self.broker = ExecutionBroker(
                build_full_registry(self.framework),
                policy=getattr(self.services, 'policy', None))
        return self.broker

    @staticmethod
    def _test_only_module(module, module_path) -> bool:
        """Allow old mock-only command tests to exercise their direct fixture.

        A production-looking module path never receives this escape hatch: if it
        is missing from the registry, the console fails closed instead of
        silently returning to Framework.run_module/run_operation.
        """
        class_module = str(getattr(module.__class__, '__module__', ''))
        return (not isinstance(module_path, str) or not module_path
                or module_path.startswith('test/')
                or class_module.startswith(('tests.', 'unittest.mock')))

    def run_loaded_module(self, module, operation=None):
        """Run the legacy ``use ...; run`` selection through the shared broker.

        Returns ``None`` only for an explicitly test-only/synthetic module, which
        lets the unit fixture retain its direct fake. Every production module
        either delegates to the broker or returns a coded fail-closed result.
        """
        module_path = getattr(module, 'module_path', None)
        if self._test_only_module(module, module_path):
            return None

        broker = self._get_broker()
        operation_id = None
        if operation is not None:
            selector = (operation.get('id') or operation.get('name')
                        or operation.get('handler'))
            resolved_operation = self.framework.find_operation(module, selector)
            if resolved_operation is None:
                return {
                    'capability_id': f'module/{module_path}',
                    'surface_kind': 'module', 'status': 'failed',
                    'result': {'success': False, 'outcome': 'rejected',
                               'error_code': 'operation_not_found'},
                }
            operation_id = resolved_operation['id']
        cap_id = f'module/{module_path}'
        if operation_id:
            cap_id += f'#{operation_id}'
        if cap_id not in broker.registry:
            return {
                'capability_id': cap_id, 'surface_kind': 'module', 'status': 'error',
                'result': {'success': False, 'outcome': 'error',
                           'error_code': 'capability_registry_incomplete'},
            }

        spec = broker.describe(cap_id)
        shown = module.show_options()
        inputs = {
            str(name).upper(): item.get('value')
            for name, item in shown.items()
            if isinstance(item, dict) and item.get('value') not in (None, '')
        }

        # An explicitly set target option has legacy precedence over session
        # context. Otherwise bind the canonical currently selected target.
        option_target = next((
            inputs.get(name) for name in ('RHOST', 'URL', 'TARGET')
            if inputs.get(name) not in (None, '')
        ), None)
        current_target = self.framework.session.targets.get_current() or {}
        if option_target:
            target = normalize_registry_target(cap_id, str(option_target))
        elif current_target:
            target = dict(current_target)
        else:
            target = None

        data_dir = canonical_data_dir()
        runtime, resolver = RegistryRuntimeFactory(self.framework, data_dir).build(
            cap_id, surface_kind='module',
        )
        current_credential = self.framework.session.credentials.get_current()
        with _public_output_only():
            resolved = resolver.resolve(current_credential)

        metadata = spec.get('metadata', {})
        requires_confirmation = (
            metadata.get('destructive') is True
            or metadata.get('mutating') is True
        )
        confirmed = False
        if requires_confirmation:
            confirmed = _prompt(
                'Confirm mutating/destructive actions for this run? (yes/no)', 'no'
            ) == 'yes'

        with _public_output_only(), activate_credential(runtime, resolved) as credential_ref:
            result = broker.run(
                cap_id, runtime, target_or_finding=target,
                credential_ref=credential_ref, inputs=inputs,
                confirm_destructive=confirmed,
            )
        try:
            return result.to_dict()
        finally:
            consume_registry_result(broker, result, self.services)

    def execute(self, args):
        """Accept public identifiers only; execution inputs use prompts."""
        try:
            with _public_output_only():
                broker = self._get_broker()
            if not args or args[0] == 'list':
                if len(args) > 2:
                    self._usage()
                    return True
                surface = args[1] if len(args) == 2 else None
                if surface == 'validation':
                    surface = 'technique'
                if surface not in {None, 'technique', 'module', 'aranum'}:
                    self._usage()
                    return True
                with _public_output_only():
                    catalog = broker.catalog(surface)
                self._list(catalog)
            elif len(args) >= 2 and args[0] in {'explain', 'run'}:
                cap_id = args[1]
                with _public_output_only():
                    spec = broker.describe(cap_id)
                if args[0] == 'explain' and len(args) == 2:
                    technique = spec.get('metadata', {}).get('technique')
                    if spec['surface_kind'] == 'technique' and technique:
                        self.display.console.print(explain_text(technique), markup=False)
                    data_dir = Path(os.getenv('PURPLESPLOIT_DATA_DIR') or '.data')
                    with _public_output_only():
                        runtime, _resolver = RegistryRuntimeFactory(
                            self.framework, data_dir
                        ).build(cap_id, illustrative=True,
                                output_dir=data_dir / 'registry-runs' / 'explain',
                                surface_kind=spec['surface_kind'])
                        form = broker.form(cap_id, runtime, None, None)
                    self.display.console.print_json(data={**spec, 'bound_schema': form})
                    self.display.print_info("registry run <id> prompts for the live bound parameters and credentials")
                elif args[0] == 'run':
                    extras = args[2:]
                    if any(
                        (item.startswith('--') and item not in {'--defaults', '--confirm'})
                        or (not item.startswith('--') and '=' not in item)
                        for item in extras
                    ):
                        self._usage()
                    else:
                        self._run(broker, cap_id, spec, extras)
                else:
                    self._usage()
            else:
                self._usage()
        except (EOFError, KeyboardInterrupt):
            self.display.print_info("Registry command cancelled")
        except Exception:
            # Store/provider failures may include secret-bearing exception text.
            self.display.print_error("Registry command failed; check capability ID, credential selection, and inputs")
        return True

    def _usage(self):
        self.display.print_info("Usage: registry list [technique|validation|module|aranum] | explain <id> | run <id> [--defaults] [--confirm] [KEY=VALUE ...] [config.FIELD=VALUE ...] [context.FIELD=VALUE ...]")
        self.display.print_info("Context fields: as_cred, cred_store_file, cred_store_dir, output, target")
        self.display.print_info("Use full registry IDs, e.g. validation/LAPS or aranum/fleet-privesc")

    def _list(self, catalog):
        from rich.table import Table

        if not catalog:
            self.display.print_info("No registry capabilities")
        groups = sorted({(s['surface_kind'], s['category']) for s in catalog})
        for surface, category in groups:
            table = Table(title=f"{surface} / {category}")
            table.add_column("Capability ID")
            table.add_column("Name")
            table.add_column("Mode")
            for spec in sorted(catalog, key=lambda s: s['id']):
                if (spec['surface_kind'], spec['category']) == (surface, category):
                    table.add_row(spec['id'], spec['name'], spec['execution_mode'])
            self.display.console.print(table)
        self.display.print_info("registry explain <id> for technique parameters and operator guides; registry run <id> to execute")

    def _runtime(self, spec, config_overrides=None, *, use_defaults=False,
                 context_overrides=None):
        config = dict(config_overrides or {})
        context = dict(context_overrides or {})
        current = self.framework.session.credentials.get_current() or {}
        data_dir = Path(os.getenv('PURPLESPLOIT_DATA_DIR') or '.data')
        if context.get('output'):
            output = Path(context['output']).expanduser().resolve()
        elif use_defaults:
            output = None
        else:
            output = Path(_prompt("Run output directory", "validation-run")).expanduser().resolve()
        # No second store prompt: absent an explicit compatibility override,
        # registry runs use the framework database shared with web/CLI/TUI.
        store = context.get('cred_store_dir')
        factory = RegistryRuntimeFactory(self.framework, data_dir)
        credential_ref = current or None
        if context.get('as_cred'):
            credential_ref = factory.credential_resolver(
                output_dir=output, cred_store_dir=store,
                cred_store_file=context.get('cred_store_file'),
            ).resolve({'selector': context['as_cred']}).credential_ref
        selected_target = context.get('target')
        if not selected_target:
            target_context = self.framework.session.targets.get_current() or {}
            selected_target = target_context.get('ip') or target_context.get('url')
        config = factory.bind_validation_config(
            spec['id'], config, selected_target, credential_ref,
        )
        domain = config.get('domain', '')
        dc_ip = config.get('dc_ip', '')
        is_secrets_scan = spec['id'] == 'validation/SECRETS-SCAN'
        if spec['surface_kind'] == 'technique' and not is_secrets_scan:
            if not domain and not use_defaults:
                domain = _prompt("AD domain", current.get('domain'))
            if not dc_ip and not use_defaults:
                dc_ip = _prompt("Domain controller IP/host", current.get('dcip') or current.get('dc_ip'))
            if not domain or not dc_ip:
                self.display.print_error("Validation capabilities require domain and DC IP/host")
                return None, None
        if (spec['surface_kind'] == 'technique' and 'authorized' not in config
                and not use_defaults):
            config['authorized'] = _prompt("Confirm this scope is authorized? (yes/no)", 'no') == 'yes'
        if spec['surface_kind'] == 'technique' and not is_secrets_scan:
            config.update(domain=domain, dc_ip=dc_ip)
        return factory.build(
            spec['id'], config, output_dir=output, cred_store_dir=store,
            cred_store_file=context.get('cred_store_file'),
            surface_kind=spec['surface_kind'],
        )

    def _credential(self, resolver):
        current = self.framework.session.credentials.get_current()
        mode = _prompt("Credential source (none/current/store/new)", 'current' if current else 'none')
        if mode == 'none':
            selection = None
        elif mode == 'current' and current:
            selection = current
        elif mode == 'store':
            selection = {'selector': _prompt("Stored credential index or user@domain")}
        elif mode == 'new':
            username = _prompt("Username")
            domain = _prompt("Credential domain (optional)")
            kind = _prompt("Secret type (password/nthash/aeskey)", 'password')
            key = {'password': 'password', 'nthash': 'nt_hash', 'aeskey': 'aes_key'}.get(kind)
            if not username or key is None:
                raise ValueError('credential_selection_invalid')
            value = _secret("Secret (hidden): ")
            if not value:
                raise ValueError('credential_secret_required')
            selection = {'username': username, 'domain': domain, key: value}
        else:
            raise ValueError('credential_selection_invalid')
        with _public_output_only():
            return resolver.resolve(selection)

    def _run(self, broker, cap_id, spec, arguments=()):
        use_defaults = '--defaults' in arguments
        confirm_flag = '--confirm' in arguments
        assignments = {}
        config_assignments = []
        context = {}
        allowed_context = {'as_cred', 'cred_store_file', 'cred_store_dir', 'output', 'target'}
        for item in arguments:
            if item in {'--defaults', '--confirm'}:
                continue
            name, separator, value = item.partition('=')
            if not separator or not name:
                raise ValueError('invalid_parameter_assignment')
            if name.startswith('config.'):
                config_assignments.append(name.removeprefix('config.') + '=' + value)
            elif name.startswith('context.'):
                field = name.removeprefix('context.')
                if field not in allowed_context:
                    raise ValueError('unsupported_context_field')
                context[field] = value
            else:
                assignments[name] = value
        config = parse_registry_config(config_assignments)
        runtime, resolver = self._runtime(
            spec, config, use_defaults=use_defaults, context_overrides=context,
        )
        if runtime is None:
            return
        self.display.console.print("Credential requirements: " + ', '.join(spec['cred_requirements']), markup=False)
        if context.get('as_cred'):
            with _public_output_only():
                resolved = resolver.resolve({'selector': context['as_cred']})
        elif use_defaults:
            with _public_output_only():
                resolved = resolver.resolve(None)
        else:
            resolved = self._credential(resolver)
        credential_ref = resolved.credential_ref if resolved else None
        current = self.framework.session.targets.get_current() or {}
        target = context.get('target') or None
        if spec['surface_kind'] == 'module':
            host = target
            # ``--defaults`` is the TUI equivalent of CLI ``--yes``: it must
            # remain noninteractive even for offline modules that have no
            # meaningful target (for example hashcat).  Operators can still
            # bind context explicitly with ``context.target=...``.
            if not host and not use_defaults:
                host = _prompt("Target IP/host/URL (optional)",
                               current.get('ip') or current.get('url'))
            target = normalize_registry_target(cap_id, host) if host else None
        elif spec['surface_kind'] == 'technique':
            if not target and not use_defaults:
                target = _prompt("Finding host (optional)",
                                 current.get('ip') or current.get('url'))
        # Aranum/fleet scopes and every other provider parameter come from the
        # bound form; no capability-specific schema is copied into this UI.
        with _public_output_only():
            form = broker.form(cap_id, runtime, target, credential_ref)
        self.display.console.print(
            "Bound credential requirements: " + ', '.join(form.get('cred_requirements', [])),
            markup=False)
        inputs = {}
        for param in form['params']:
            name = param['name']
            if name in assignments:
                if param['secret']:
                    raise ValueError('secret_parameter_must_use_hidden_input')
                inputs[name] = assignments.pop(name)
                continue
            if use_defaults and (not param['required'] or param.get('default') not in (None, '')
                                 or param.get('resolved')):
                continue
            self.display.console.print(f"{name} ({param['kind']}): {param['description']}", markup=False)
            secret = param['secret']
            if not secret and param.get('choices') is not None:
                self.display.console.print("Choices: " + ', '.join(map(str, param['choices'])), markup=False)
            if secret:
                bound = ' [already supplied; Enter keeps it]' if param.get('resolved') else ''
                value = _secret(f"{name}{bound} (hidden): ")
            else:
                # Blank keeps defaults on the broker's fresh preparation.
                default = param.get('default')
                label = f"{name}{' (required)' if param['required'] else ''}"
                value = input(label + (f" [{default}]" if default is not None else '') + ': ')
            if value != '':
                inputs[name] = value
        if assignments:
            raise ValueError('unknown_parameter_assignment')
        engagement = approval = None
        if getattr(broker.policy, 'enforce', False) is True:
            engagement = _prompt("Engagement ID")
            approval = _prompt("Approval ID (optional)")
        metadata = spec.get('metadata', {})
        requires_confirmation = (
            metadata.get('destructive') is True
            or metadata.get('mutating') is True
            or metadata.get('technique') == 'NTLM-RELAY'
        )
        # Read-only capabilities never show a destructive prompt.  --defaults
        # remains noninteractive and does not imply consent; --confirm is the
        # only noninteractive opt-in for a mutating/destructive run.
        confirm = confirm_flag
        if requires_confirmation and not confirm and not use_defaults:
            confirm = _prompt(
                "Confirm mutating/destructive actions for this run? (yes/no)", 'no'
            ) == 'yes'
        with _public_output_only(), activate_credential(runtime, resolved) as credential_ref:
            result = broker.run(cap_id, runtime, target_or_finding=target,
                                credential_ref=credential_ref, inputs=inputs,
                                engagement_id=engagement, approval_id=approval,
                                confirm_destructive=confirm)
        try:
            self.display.console.print_json(
                data=present_registry_result(result.to_dict())
            )
        finally:
            consume_registry_result(broker, result, self.services)

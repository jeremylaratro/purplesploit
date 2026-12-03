"""Interactive registry discovery and forms over the shared execution broker."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from getpass import GetPassWarning, getpass
from pathlib import Path
import warnings

from purplesploit.registry import Runtime, build_registry
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.credentials import CredentialResolver
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors.base import AuthorizedLabProvider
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
                build_registry(self.framework, include_aranum=True, include_fleet=True),
                policy=getattr(self.services, 'policy', None))
        return self.broker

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
                if surface not in {None, 'technique', 'module', 'aranum'}:
                    self._usage()
                    return True
                with _public_output_only():
                    catalog = broker.catalog(surface)
                self._list(catalog)
            elif len(args) == 2 and args[0] in {'explain', 'run'}:
                cap_id = args[1]
                with _public_output_only():
                    spec = broker.describe(cap_id)
                if args[0] == 'explain':
                    if spec['surface_kind'] == 'technique':
                        self.display.console.print(explain_text(spec['metadata']['technique']), markup=False)
                    else:
                        self.display.console.print_json(data=spec)
                    self.display.print_info("registry run <id> prompts for the live bound parameters and credentials")
                else:
                    self._run(broker, cap_id, spec)
            else:
                self._usage()
        except (EOFError, KeyboardInterrupt):
            self.display.print_info("Registry command cancelled")
        except Exception:
            # Store/provider failures may include secret-bearing exception text.
            self.display.print_error("Registry command failed; check capability ID, credential selection, and inputs")
        return True

    def _usage(self):
        self.display.print_info("Usage: registry list [technique|module|aranum] | explain <id> | run <id>")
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

    def _runtime(self, spec):
        current = self.framework.session.credentials.get_current() or {}
        output = Path(_prompt("Run output directory", "validation-run"))
        store = _prompt("Credential store directory", str(output / 'cred-store'))
        domain, dc_ip = '', ''
        authorized = False
        if spec['surface_kind'] == 'technique':
            domain = _prompt("AD domain", current.get('domain'))
            dc_ip = _prompt("Domain controller IP/host", current.get('dcip') or current.get('dc_ip'))
            if not domain or not dc_ip:
                self.display.print_error("Validation capabilities require domain and DC IP/host")
                return None, None
            authorized = _prompt("Confirm this scope is authorized? (yes/no)", 'no') == 'yes'
        if spec['surface_kind'] != 'technique':
            return (Runtime(framework=self.framework, output_dir=output),
                    CredentialResolver(CredentialStore(Path(store) / 'creds.json')))
        config = ValidationConfig(domain=domain, dc_ip=dc_ip, output_dir=output,
                                  cred_store_dir=store, authorized=authorized)
        runtime = Runtime(framework=self.framework, output_dir=output,
                          validation_config=config,
                          authorizer=AuthorizedLabProvider(config.authorized))
        return runtime, CredentialResolver.from_config(config)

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

    def _run(self, broker, cap_id, spec):
        runtime, resolver = self._runtime(spec)
        if runtime is None:
            return
        self.display.console.print("Credential requirements: " + ', '.join(spec['cred_requirements']), markup=False)
        resolved = self._credential(resolver)
        credential_ref = resolved.credential_ref if resolved else None
        current = self.framework.session.targets.get_current() or {}
        target = None
        if spec['surface_kind'] == 'module':
            host = _prompt("Target IP/host/URL (optional)", current.get('ip') or current.get('url'))
            if host:
                target = {'type': 'web' if '://' in host else 'network',
                          'url' if '://' in host else 'ip': host}
        elif spec['surface_kind'] == 'technique':
            target = _prompt("Finding host (optional)", current.get('ip') or current.get('url'))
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
        engagement = approval = None
        if getattr(broker.policy, 'enforce', False) is True:
            engagement = _prompt("Engagement ID")
            approval = _prompt("Approval ID (optional)")
        # Always ask, including variants whose static metadata understates risk.
        # Only an explicit yes becomes the broker's strict boolean.
        confirm = _prompt("Confirm mutating/destructive actions for this run? (yes/no)", 'no') == 'yes'
        with _public_output_only():
            result = broker.run(cap_id, runtime, target_or_finding=target,
                                credential_ref=credential_ref, inputs=inputs,
                                engagement_id=engagement, approval_id=approval,
                                confirm_destructive=confirm)
        try:
            self.display.console.print_json(data=result.to_dict())
        finally:
            # No private-result consumer: release products after public rendering.
            broker.release(result.job_id)

"""
Base Module Class for PurpleSploit

All PurpleSploit modules inherit from BaseModule and implement the required
abstract methods and properties.
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional, Union
from dataclasses import dataclass
from purplesploit.core.parameters import (
    get_parameter_registry,
    get_profile_registry,
    Parameter,
)


@dataclass
class ModuleMetadata:
    """Metadata for a module"""
    path: str
    name: str
    category: str
    description: str
    author: str
    instance: Any = None  # Reference to the module class


class BaseModule(ABC):
    """
    Base class for all PurpleSploit modules.

    All modules must inherit from this class and implement the required
    abstract methods.
    """

    # Compatibility modules can remain importable without being exposed as
    # runnable framework capabilities. Discovery only registers classes that
    # leave this flag enabled.
    discoverable = True

    def __init__(self, framework):
        """
        Initialize the module.

        Args:
            framework: Reference to the main Framework instance
        """
        self.framework = framework
        self.options = {}
        self.options_locked: set[str] = set()
        self.execution_request = None
        self.execution_records = []
        self.parameters: Dict[str, Parameter] = {}
        self._parameter_registry = get_parameter_registry()
        self._profile_registry = get_profile_registry()
        self._init_options()
        self._init_parameters()
        self._load_defaults_from_db()

    @property
    @abstractmethod
    def name(self) -> str:
        """Module display name"""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """Module description"""
        pass

    @property
    @abstractmethod
    def author(self) -> str:
        """Module author"""
        pass

    @property
    @abstractmethod
    def category(self) -> str:
        """
        Module category. Valid categories:
        - web: Web application testing
        - network: Network testing (NXC)
        - impacket: Impacket protocol tools
        - recon: Reconnaissance and scanning
        - c2: Command and control
        - post: Post-exploitation
        - ai: AI-assisted automation
        """
        pass

    @property
    def required_options(self) -> List[str]:
        """
        List of required option keys that must be set before running.
        Override in subclass if needed.
        """
        return []

    @property
    def parameter_profiles(self) -> List[str]:
        """
        List of parameter profile names to use for this module.

        Override in subclass to specify which parameter profiles this module uses.
        Profiles define which parameters are relevant for this module.

        Examples:
            - ["web_scan_basic"] - Basic web scanning
            - ["smb_auth", "smb_shares"] - SMB authentication and share operations
            - ["ldap_query"] - LDAP query operations

        Returns:
            List of profile names from ProfileRegistry
        """
        return []

    @property
    def custom_parameters(self) -> List[str]:
        """
        List of custom parameter names to add beyond profiles.

        Override in subclass to add additional parameters not in any profile.

        Returns:
            List of parameter names from ParameterRegistry
        """
        return []

    def _init_options(self):
        """
        Initialize module options. Override in subclass to add custom options.

        DEPRECATED: Use parameter_profiles and custom_parameters properties instead.

        Option format:
        {
            "OPTION_NAME": {
                "value": <current_value>,
                "required": <bool>,
                "description": "<description>",
                "default": <default_value>
            }
        }
        """
        # Legacy support: Common options that most modules use
        # New modules should use parameter_profiles instead
        if not self.parameter_profiles and not self.custom_parameters:
            self.options = {
                "RHOST": {
                    "value": None,
                    "required": False,
                    "description": "Target host IP address",
                    "default": None
                },
                "RPORT": {
                    "value": None,
                    "required": False,
                    "description": "Target port",
                    "default": None
                },
                "URL": {
                    "value": None,
                    "required": False,
                    "description": "Target URL",
                    "default": None
                },
            }

    def _init_parameters(self):
        """
        Initialize module parameters from profiles.

        This method loads parameters based on the parameter_profiles and
        custom_parameters properties. Parameters are loaded from the central
        registry and only relevant parameters are shown.
        """
        # If module uses legacy options system, convert to parameters
        if self.options and not self.parameter_profiles:
            return

        # Load parameters from profiles
        for profile_name in self.parameter_profiles:
            profile = self._profile_registry.get(profile_name)
            if profile:
                params = profile.get_parameters(self._parameter_registry)
                self.parameters.update(params)

        # Load custom parameters
        for param_name in self.custom_parameters:
            param = self._parameter_registry.get_copy(param_name)
            if param:
                self.parameters[param_name] = param

        # Convert parameters to legacy options format for backward compatibility
        for name, param in self.parameters.items():
            self.options[name] = param.to_dict()

    def _load_defaults_from_db(self):
        """
        Load default option values from the database.

        This method loads user-configured defaults from the database and applies
        them to options that haven't been explicitly set. This allows users to
        customize default values for module options persistently.
        """
        if not hasattr(self.framework, 'database'):
            return

        # Get module identifier (use category/name as module_name)
        module_identifier = self.category
        if hasattr(self, '__class__'):
            module_identifier = self.__class__.__name__.replace('Module', '').lower()

        # Load all defaults for this module
        defaults = self.framework.database.get_module_defaults(module_identifier)

        # Apply defaults to options that haven't been set
        for option_name, default_value in defaults.items():
            if option_name in self.options:
                # Only apply if the current value is None or matches the hardcoded default
                current_value = self.options[option_name].get("value")
                if current_value is None:
                    self.options[option_name]["value"] = default_value
                    self.options[option_name]["default"] = default_value

                    # Also update parameter if using new system
                    if option_name in self.parameters:
                        self.parameters[option_name].value = default_value
                        self.parameters[option_name].default = default_value

    def set_option(self, key: str, value: Any) -> bool:
        """
        Set an option value.

        Args:
            key: Option name
            value: Option value

        Returns:
            True if successful, False otherwise
        """
        key = key.upper()
        if getattr(self, '_populating_context', False) and key in self.options_locked:
            return True
        if key not in self.options:
            self.log(f"Unknown option: {key}", "error")
            return False

        # Update both legacy options and new parameters
        self.options[key]["value"] = value

        if key in self.parameters:
            self.parameters[key].value = value

        return True

    def get_option(self, key: str) -> Any:
        """
        Get an option value.

        Args:
            key: Option name

        Returns:
            Option value or default
        """
        key = key.upper()
        if key not in self.options:
            return None

        # Prefer parameter system if available
        if key in self.parameters:
            return self.parameters[key].get_value()

        # Fall back to legacy options
        option = self.options[key]
        value = option.get("value")

        # Return value if set, otherwise return default
        if value is not None:
            return value
        return option.get("default")

    def option_enabled(self, key: str) -> bool:
        """Interpret boolean-style options consistently across CLI and JSON callers."""
        value = self.get_option(key)
        if isinstance(value, bool):
            return value
        if value is None:
            return False
        return str(value).strip().lower() in {"1", "true", "yes", "on", "enabled"}

    def validate_options(self, option_names=None) -> tuple[bool, str]:
        """
        Validate that all required options are set.

        Returns:
            Tuple of (is_valid, error_message)
        """
        selected = set(option_names) if option_names is not None else None

        # Validate new parameter system if available
        if self.parameters:
            for name, param in self.parameters.items():
                if selected is not None and name not in selected:
                    continue
                is_valid, error = param.validate()
                if not is_valid:
                    return False, error

        # Fall back to legacy validation
        else:
            for key, option in self.options.items():
                if selected is not None and key not in selected:
                    continue
                if option.get("required", False):
                    value = option.get("value")
                    if value is None or value == "":
                        return False, f"Required option not set: {key}"

        return True, ""

    def show_options(self) -> Dict[str, Any]:
        """
        Get all options for display.

        Returns:
            Dictionary of all options
        """
        return self.options

    def get_default_command(self) -> str:
        """
        Get the default command that would be executed with current options.
        Override in subclass to provide command preview.

        Returns:
            Command string or empty string if not applicable
        """
        return ""

    def log(self, message: str, level: str = "info"):
        """
        Log a message through the framework.

        Args:
            message: Message to log
            level: Log level (info, success, warning, error)
        """
        if hasattr(self.framework, 'log'):
            self.framework.log(message, level)
        else:
            print(f"[{level.upper()}] {message}")

    @abstractmethod
    def run(self) -> Dict[str, Any]:
        """
        Execute the module.

        This method must be implemented by all modules. It should perform
        the module's main functionality and return results.

        Returns:
            Dictionary containing results. Common keys:
            - success: bool indicating if module ran successfully
            - output: Command output or results
            - error: Error message if success is False
            - data: Additional data (can include tables, lists, etc.)
        """
        pass

    def check(self) -> Dict[str, Any]:
        """
        Check if the module can run successfully without actually running it.
        Used for validation and testing.

        Returns:
            Dictionary with check results
        """
        valid, error = self.validate_options()
        if not valid:
            return {"success": False, "error": error}

        return {"success": True, "message": "Module is ready to run"}

    def cleanup(self):
        """
        Perform any cleanup after module execution.
        Override in subclass if needed.
        """
        pass

    def get_context(self) -> Dict[str, Any]:
        """
        Get current context from framework (targets, creds, etc.).

        Returns:
            Dictionary with current context
        """
        if hasattr(self.framework, 'session'):
            return {
                'current_target': self.framework.session.get_current_target(),
                'current_cred': self.framework.session.get_current_credential(),
                'workspace': self.framework.session.workspace,
            }
        return {}

    def auto_set_from_context(self):
        """
        Automatically set options from current context.
        Called before running to populate options from persistent context.
        """
        self._populating_context = True
        try:
            self._populate_context_options()
        finally:
            self._populating_context = False

    def _populate_context_options(self):
        context = self.get_context()

        # Auto-set target if available
        if context.get('current_target'):
            target = context['current_target']
            if isinstance(target, dict):
                # Determine the target value (IP or URL)
                target_value = target.get('ip') or target.get('url')

                if target_value:
                    # Auto-set common target options (only if not already set by user)
                    # RHOST - common for network modules
                    if 'ip' in target and target['ip'] and 'RHOST' in self.options and not self.get_option('RHOST'):
                        self.set_option('RHOST', target['ip'])

                    # TARGET - used by some modules like auto_enum
                    if 'TARGET' in self.options and not self.get_option('TARGET'):
                        self.set_option('TARGET', target_value)

                    # URL - used by web modules
                    if 'url' in target and target['url'] and 'URL' in self.options and not self.get_option('URL'):
                        self.set_option('URL', target['url'])

        # Auto-set credentials if available
        if context.get('current_cred'):
            cred = context['current_cred']
            if isinstance(cred, dict):
                # Auto-populate all credential fields (only if not already set)
                cred_mappings = {
                    'username': 'USERNAME',
                    'password': 'PASSWORD',
                    'domain': 'DOMAIN',
                    'dcip': 'DCIP',
                    'dns': 'DNS',
                    'hash': 'HASH'
                }
                for cred_key, option_key in cred_mappings.items():
                    if cred_key in cred and cred[cred_key] and option_key in self.options and not self.get_option(option_key):
                        self.set_option(option_key, cred[cred_key])

    def get_operations(self) -> List[Dict[str, Any]]:
        """
        Get list of operations/submenus for this module.
        Override in subclass to provide granular operation selection.

        Returns:
            List of operation dictionaries with keys:
            - name: Operation name
            - description: Short description
            - handler: Method name (string) or callable
            - subcategory: Optional subcategory (e.g., 'authentication', 'shares', 'enumeration')

        If this returns an empty list, the module uses traditional run() method.
        If it returns operations, the user must select an operation before running.
        """
        return []

    def has_operations(self) -> bool:
        """Check if module has granular operations/submenu."""
        return len(self.get_operations()) > 0

    def get_operation_manifest(self) -> List[Dict[str, Any]]:
        """Return normalized catalog metadata for legacy and current operations."""
        from .execution import normalize_operation
        return [normalize_operation(operation, self) for operation in self.get_operations()]

    def get_subcategories(self) -> List[str]:
        """
        Get list of unique subcategories from operations.

        Returns:
            Sorted list of unique subcategory names
        """
        operations = self.get_operations()
        subcategories = set()
        for op in operations:
            if 'subcategory' in op and op['subcategory']:
                subcategories.add(op['subcategory'])
        return sorted(subcategories)

    def get_operations_by_subcategory(self, subcategory: str = None) -> List[Dict[str, Any]]:
        """
        Get operations filtered by subcategory.

        Args:
            subcategory: Subcategory to filter by (None returns all)

        Returns:
            List of operation dictionaries
        """
        operations = self.get_operations()
        if subcategory is None:
            return operations

        return [op for op in operations
                if op.get('subcategory', '').lower() == subcategory.lower()]


class ExternalToolModule(BaseModule):
    """
    Base class for modules that wrap external tools.

    Provides helper methods for executing external commands and parsing output.
    """

    def __init__(self, framework):
        super().__init__(framework)
        self.tool_name = None  # Set in subclass
        self.tool_path = None  # Auto-detected or set in subclass

        # Add SWITCHES option for custom CLI switches
        if "SWITCHES" not in self.options:
            self.options["SWITCHES"] = {
                "value": "",
                "required": False,
                "description": "Custom command-line switches to append to command",
                "default": ""
            }

    def check_tool_installed(self) -> bool:
        """
        Check if the external tool is installed.

        Returns:
            True if tool is available
        """
        import shutil
        if self.tool_path:
            return True

        candidates = (self.tool_name, *getattr(self, "tool_alternatives", ()))
        self.tool_path = next((path for name in candidates if name
                               for path in (shutil.which(name),) if path), None)
        return self.tool_path is not None

    def build_command(self) -> str:
        """
        Build the command to execute. Must be implemented by subclass.

        Returns:
            Command string to execute
        """
        raise NotImplementedError("Subclass must implement build_command()")

    @staticmethod
    def quote_arg(value: Any) -> str:
        """Quote a single command argument for the shell-free argv parser."""
        import shlex
        return shlex.quote(str(value))

    def execute_command(self, command: Union[str, List[str]], timeout: Optional[int] = None, background: bool = False) -> Dict[str, Any]:
        """
        Execute an external command.

        Args:
            command: Command to execute
            timeout: Timeout in seconds
            background: If True, run in background and return immediately

        Returns:
            Dictionary with execution results
        """
        import shlex
        import subprocess
        from pathlib import Path
        from .execution import ExecutionRequest, ExecutionResult, ExecutionOutcome, utc_now

        request = self.execution_request or getattr(self, '_execution_context_request', None) or ExecutionRequest(
            module_path=getattr(self, 'module_path', self.__class__.__module__),
            timeout_s=timeout, background=background,
        )
        if self.execution_request is not None:
            timeout = request.timeout_s if request.timeout_s is not None else timeout
            background = request.background
        record = ExecutionResult(
            request_id=request.request_id, module_path=request.module_path,
            operation_name=request.operation_name, correlation_id=request.correlation_id,
            engagement_id=request.engagement_id, approval_id=request.approval_id,
            job_id=request.job_id, targets=list(request.targets),
            resolved_targets=list(request.resolved_targets),
            action_risk=request.action_risk,
            side_effects=list(request.side_effects), tool=self.tool_name,
            auth_context=request.auth_context,
        )

        def finish(results):
            record.finished_at = None if results.get('background') else utc_now()
            record.exit_code = results.get('returncode')
            record.timed_out = bool(results.get('timed_out', False))
            record.cancelled = bool(results.get('cancelled', False))
            record.success = record.exit_code == 0 and not record.timed_out and not record.cancelled and bool(results.get('success'))
            if results.get('background'):
                record.outcome = ExecutionOutcome.RUNNING
            elif record.cancelled:
                record.outcome = ExecutionOutcome.CANCELLED
            elif record.timed_out:
                record.outcome = ExecutionOutcome.TIMED_OUT
            else:
                record.outcome = ExecutionOutcome.SUCCESS if record.success else ExecutionOutcome.FAILED
            record.error = results.get('error')
            if request.run_dir and not results.get('background'):
                run_path = Path(request.run_dir)
                run_path.mkdir(parents=True, exist_ok=True)
                suffix = str(len(self.execution_records))
                for stream in ('stdout', 'stderr'):
                    artifact = run_path / f'{request.request_id}-{suffix}.{stream}'
                    artifact.write_text(str(results.get(stream, '')), encoding='utf-8')
                    setattr(record, f'{stream}_ref', str(artifact))
                    record.artifacts.append(str(artifact))
            results['execution'] = record.to_dict()
            self.execution_records.append(results['execution'])
            return results

        # Append custom switches if provided
        try:
            argv = list(command) if isinstance(command, (list, tuple)) else shlex.split(command)
            switches = self.get_option("SWITCHES")
            if switches:
                argv.extend(shlex.split(str(switches)))
        except ValueError as e:
            return finish({"success": False, "error": f"Unable to parse command: {e}"})
        if not argv:
            return finish({"success": False, "error": "Command cannot be empty"})
        # A distribution may expose the same tool under a compatibility name
        # (for example psexec.py instead of impacket-psexec). Detection records
        # the concrete executable once; execution must use that exact path.
        if self.tool_path and argv[0] == self.tool_name:
            argv[0] = self.tool_path
        request.argv = list(argv)

        sensitive_flags = {
            "-p", "--password", "-H", "--hash", "--api-token", "--token",
            "--client-secret", "--secret", "--key",
        }
        display_argv = list(argv)
        for index, value in enumerate(display_argv[:-1]):
            if value in sensitive_flags:
                display_argv[index + 1] = "[redacted]"
        display_command = shlex.join(display_argv)
        record.argv_display = display_argv
        runner_cwd = request.cwd or request.run_dir
        runner_env = dict(request.env) or None
        runner_stdin = None
        if request.run_dir:
            Path(request.run_dir).mkdir(parents=True, exist_ok=True)
        if self.execution_request is not None and request.stdin == 'none':
            runner_stdin = subprocess.DEVNULL

        # All external commands share one runner seam.  Registry execution
        # installs an invocation-scoped runner on its isolated Framework view;
        # direct/legacy execution uses the production subprocess adapter.
        # ``vars`` avoids proxy/mock __getattr__ fabricating a runner.
        runner = vars(self.framework).get('command_runner')
        if runner is None:
            from purplesploit.validation.executors.base import SubprocessRunner
            runner = SubprocessRunner()

        try:
            self.log(f"Executing: {display_command}", "info")

            if background:
                streams = []
                try:
                    if request.run_dir:
                        for stream in ('stdout', 'stderr'):
                            artifact = Path(request.run_dir) / f'{request.request_id}-{len(self.execution_records)}.{stream}'
                            streams.append(artifact.open('w', encoding='utf-8'))
                            setattr(record, f'{stream}_ref', str(artifact))
                            record.artifacts.append(str(artifact))
                    process = runner.start(
                        argv, env=runner_env, cwd=runner_cwd,
                        stdin=runner_stdin,
                        stdout=streams[0] if streams else subprocess.DEVNULL,
                        stderr=streams[1] if streams else subprocess.DEVNULL,
                    )
                finally:
                    for stream in streams:
                        stream.close()
                self.background_process = process
                record.pid = process.pid

                self.log(f"Started in background (PID: {process.pid})", "success")

                return finish({
                    "success": False,
                    "background": True,
                    "pid": process.pid,
                    "message": f"Command running in background (PID: {process.pid})",
                    "command": display_command
                })
            else:
                run_result = runner.run(
                    argv,
                    env=runner_env,
                    timeout=timeout,
                    cwd=runner_cwd,
                    input_data=None,
                    stdin=runner_stdin,
                )
                return finish({
                    "success": getattr(run_result, 'returncode', None) == 0
                               and not bool(getattr(run_result, 'timed_out', False)),
                    "returncode": getattr(run_result, 'returncode', None),
                    "stdout": getattr(run_result, 'stdout', '') or '',
                    "stderr": getattr(run_result, 'stderr', '') or '',
                    "timed_out": bool(getattr(run_result, 'timed_out', False)),
                    "error": (
                        f"Command timed out after {timeout} seconds"
                        if getattr(run_result, 'timed_out', False)
                        else getattr(run_result, 'error', None)
                    ),
                    "command": display_command,
                })
        except subprocess.TimeoutExpired as exc:
            return finish({
                "success": False,
                "timed_out": True,
                "stdout": exc.stdout.decode(errors='replace') if isinstance(exc.stdout, bytes) else exc.stdout or '',
                "stderr": exc.stderr.decode(errors='replace') if isinstance(exc.stderr, bytes) else exc.stderr or '',
                "error": f"Command timed out after {timeout} seconds",
                "command": display_command
            })
        except Exception as e:
            return finish({
                "success": False,
                "error": str(e),
                "command": display_command
            })

    def get_default_command(self) -> str:
        """
        Get the default command that would be executed.

        Returns:
            Command string
        """
        try:
            return self.build_command()
        except Exception:
            return ""

    def run(self) -> Dict[str, Any]:
        """
        Default run implementation for external tools.
        """
        # Check tool is installed
        if not self.check_tool_installed():
            return {
                "success": False,
                "error": f"Tool not found: {self.tool_name}. Please install it first."
            }

        # Build and execute command
        try:
            command = self.build_command()
            result = self.execute_command(command)

            # Parse output if method exists
            if hasattr(self, 'parse_output'):
                result['parsed'] = self.parse_output(result.get('stdout', ''))

            return result
        except Exception as e:
            return {
                "success": False,
                "error": f"Error running module: {str(e)}"
            }

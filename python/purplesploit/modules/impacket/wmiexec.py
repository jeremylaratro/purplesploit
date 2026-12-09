"""
Impacket WMIExec Module

Remote command execution via WMI.
"""

from .common import ImpacketAdapter


class ImpacketWMIExecModule(ImpacketAdapter):
    """
    Impacket WMIExec - Semi-interactive shell via WMI.

    Uses Windows Management Instrumentation for command execution.
    """

    def __init__(self, framework):
        super().__init__(framework)
        self.tool_name = "impacket-wmiexec"
        # Debian's system wrapper can exist even when its matching Python
        # package is absent.  Prefer a working upstream-style entry point when
        # available, just as the PSExec adapter does.
        self.tool_alternatives = ("wmiexec.py",)

    def check_tool_installed(self) -> bool:
        """Prefer the self-contained upstream script over distro shims.

        Some hosts leave ``/usr/bin/impacket-wmiexec`` behind without the
        system ``impacket`` package, while a working user/venv ``wmiexec.py``
        is present.  The generic resolver prefers the canonical name, which in
        that layout selects the broken shim.
        """
        import shutil

        if self.tool_path:
            return True
        candidates = (*self.tool_alternatives, self.tool_name)
        self.tool_path = next((path for name in candidates
                               for path in (shutil.which(name),) if path), None)
        return self.tool_path is not None

    @property
    def name(self) -> str:
        return "Impacket WMIExec"

    @property
    def description(self) -> str:
        return "Remote command execution via WMI (stealthier than PSExec)"

    @property
    def author(self) -> str:
        return "PurpleSploit Team"

    @property
    def category(self) -> str:
        return "impacket"

    def _init_options(self):
        """Initialize module-specific options."""
        super()._init_options()

        self.options.update({
            "RHOST": {
                "value": None,
                "required": True,
                "description": "Target host IP address",
                "default": None
            },
            "USERNAME": {
                "value": None,
                "required": True,
                "description": "Username for authentication",
                "default": None
            },
            "PASSWORD": {
                "value": None,
                "required": False,
                "description": "Password for authentication",
                "default": None
            },
            "DOMAIN": {
                "value": ".",
                "required": False,
                "description": "Domain name (use '.' for local)",
                "default": "."
            },
            "HASH": {
                "value": None,
                "required": False,
                "description": "NTLM hash (LM:NT format)",
                "default": None
            },
            "COMMAND": {
                "value": None,
                "required": False,
                "description": "Command to execute (if not interactive)",
                "default": None
            },
            "CODEC": {
                "value": "utf-8",
                "required": False,
                "description": "Output encoding codec",
                "default": "utf-8"
            }
        })

    emits = ("session",)
    interactive = True

    def build_argv(self) -> list[str]:
        """
        Build the impacket-wmiexec command.

        Returns:
            Command string to execute
        """
        command = self.get_option("COMMAND")
        codec = self.get_option("CODEC")

        # wmiexec's command positional consumes the remainder of argv, so all
        # optional flags must precede the authentication target.  Putting
        # ``-codec`` (or ``-hashes``) after the target makes current Impacket
        # reject the real command as an unrecognized argument.
        auth = self.authentication_argv()
        cmd = [auth[0], *auth[2:]]

        # Codec
        if codec:
            cmd += ["-codec", str(codec)]

        cmd.append(auth[1])

        # Command execution
        if command:
            cmd.append(str(command))

        return cmd

    def parse_output(self, output: str) -> dict:
        """
        Parse wmiexec output.

        Args:
            output: Command stdout

        Returns:
            Parsed results dictionary
        """
        results = {
            "success": False,
            "shell_obtained": False,
            "command_output": [],
        }

        # Parse output
        for line in output.split('\n'):
            if "C:\\>" in line:
                results["shell_obtained"] = True
                results["success"] = True

            if line.strip() and not line.startswith('['):
                results["command_output"].append(line)

        return self.execution_observations(results)

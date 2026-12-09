"""
NetExec (NXC) WinRM Module

WinRM protocol operations using NetExec.
"""

from purplesploit.core.module import ExternalToolModule
from typing import Dict, Any, List
from purplesploit.modules.network.nxc_common import NXCModuleMixin


class NXCWinRMModule(NXCModuleMixin, ExternalToolModule):
    """NetExec WinRM module for Windows Remote Management operations."""

    def __init__(self, framework):
        super().__init__(framework)
        self.tool_name = "nxc"

    @property
    def name(self) -> str:
        return "NetExec WinRM"

    @property
    def description(self) -> str:
        return "WinRM operations with 7 commands"

    @property
    def author(self) -> str:
        return "PurpleSploit Team"

    @property
    def category(self) -> str:
        return "network"

    def _init_options(self):
        super()._init_options()
        self.options.update({
            "RHOST": {"value": None, "required": True, "description": "Target host IP", "default": None},
            "USERNAME": {"value": None, "required": False, "description": "Username", "default": None},
            "PASSWORD": {"value": None, "required": False, "description": "Password", "default": None},
            "DOMAIN": {"value": None, "required": False, "description": "Domain", "default": "WORKGROUP"},
            "HASH": {"value": None, "required": False, "description": "NTLM hash", "default": None},
            "COMMAND": {"value": None, "required": False, "description": "Command executed through cmd.exe", "default": None},
            "POWERSHELL_COMMAND": {"value": None, "required": False, "description": "Command executed through PowerShell", "default": None},
        })

    def get_operations(self) -> List[Dict[str, Any]]:
        return self._operation_manifest([
            {"name": "Test Authentication", "description": "Test WinRM authentication", "handler": "op_test_auth"},
            {"name": "Execute Command", "description": "Execute Windows command", "handler": "op_exec_cmd"},
            {"name": "Execute PowerShell", "description": "Execute PowerShell command", "handler": "op_exec_ps"},
            {"name": "Get System Info", "description": "Run systeminfo", "handler": "op_sysinfo"},
            {"name": "Check Privileges", "description": "Check user privileges", "handler": "op_privs"},
            {"name": "List Local Users", "description": "List local users", "handler": "op_users"},
            {"name": "Network Configuration", "description": "Get ipconfig", "handler": "op_ipconfig"},
        ], emits={"op_users": ["user"]})

    def _build_auth(self) -> str:
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        hash_val = self.get_option("HASH")
        if not username:
            return ""
        auth = f"-u {self.quote_arg(username)}"
        if hash_val:
            auth += f" -H {self.quote_arg(hash_val)}"
        elif password:
            auth += f" -p {self.quote_arg(password)}"
        else:
            auth += " -p ''"
        return auth

    def _execute_nxc(self, extra_args="") -> Dict[str, Any]:
        return self._run_nxc("winrm", extra_args, timeout=180)

    def op_test_auth(self) -> Dict[str, Any]:
        return self._execute_nxc()

    def op_exec_cmd(self) -> Dict[str, Any]:
        cmd = self.get_option("COMMAND")
        if not cmd:
            return {"success": False, "error": "Command required"}
        return self._execute_nxc(["-x", cmd])

    def op_exec_ps(self) -> Dict[str, Any]:
        ps = self.get_option("POWERSHELL_COMMAND")
        if not ps:
            return {"success": False, "error": "PowerShell command required"}
        return self._execute_nxc(["-X", ps])

    def op_sysinfo(self) -> Dict[str, Any]:
        return self._execute_nxc("-x 'systeminfo'")

    def op_privs(self) -> Dict[str, Any]:
        return self._execute_nxc("-x 'whoami /priv'")

    def op_users(self) -> Dict[str, Any]:
        return self._execute_nxc("-x 'net user'")

    def op_ipconfig(self) -> Dict[str, Any]:
        return self._execute_nxc("-x 'ipconfig /all'")

    def run(self) -> Dict[str, Any]:
        return self.op_test_auth()

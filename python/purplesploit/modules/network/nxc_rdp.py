"""
NetExec (NXC) RDP Module

RDP protocol operations using NetExec.
"""

from purplesploit.core.module import ExternalToolModule
from typing import Dict, Any, List
from purplesploit.modules.network.nxc_common import NXCModuleMixin


class NXCRDPModule(NXCModuleMixin, ExternalToolModule):
    """NetExec RDP module for Remote Desktop Protocol testing."""

    def __init__(self, framework):
        super().__init__(framework)
        self.tool_name = "nxc"

    @property
    def name(self) -> str:
        return "NetExec RDP"

    @property
    def description(self) -> str:
        return "RDP authentication and enumeration with 4 operations"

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
            "DOMAIN": {"value": None, "required": False, "description": "Domain", "default": None},
            "HASH": {"value": None, "required": False, "description": "NTLM hash", "default": None},
        })

    def get_operations(self) -> List[Dict[str, Any]]:
        return self._operation_manifest([
            {"name": "Test Authentication", "description": "Test RDP authentication", "handler": "op_test_auth"},
            {"name": "Test with Domain", "description": "Test with domain", "handler": "op_test_domain"},
            {"name": "Pass-the-Hash", "description": "PTH authentication", "handler": "op_pth"},
            {"name": "Check NLA Status", "description": "Check Network Level Authentication", "handler": "op_nla"},
        ])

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
        return self._run_nxc("rdp", extra_args, timeout=60)

    def op_test_auth(self) -> Dict[str, Any]:
        return self._execute_nxc()

    def op_test_domain(self) -> Dict[str, Any]:
        domain = self.get_option("DOMAIN") or "WORKGROUP"
        self.set_option("DOMAIN", domain)
        return self._execute_nxc(["-d", domain])

    def op_pth(self) -> Dict[str, Any]:
        hash_val = self.get_option("HASH")
        username = self.get_option("USERNAME")
        if not hash_val or not username:
            return {"success": False, "error": "Username and NTLM hash required"}
        self.set_option("USERNAME", username)
        self.set_option("HASH", hash_val)
        return self._execute_nxc()

    def op_nla(self) -> Dict[str, Any]:
        return self._run_nxc("rdp", timeout=60, authenticate=False)

    def run(self) -> Dict[str, Any]:
        return self.op_test_auth()

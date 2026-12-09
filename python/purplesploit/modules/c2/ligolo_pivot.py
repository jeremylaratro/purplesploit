"""Unified Ligolo deployment and proxy-management module.

Deployment is deliberately delegated to :mod:`purplesploit.modules.deploy.ligolo`
so the C2 category cannot drift from the canonical transport implementation.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Dict, List

from purplesploit.core.module import BaseModule
from purplesploit.modules.deploy.ligolo import LigoloDeployModule
from purplesploit.modules.deploy.ligolo_auto import (
    LigoloAPI,
    LigoloAutoError,
    _runtime_dir,
)


class LigoloPivotModule(BaseModule):
    """Expose canonical Ligolo transports plus authenticated proxy state."""

    @property
    def name(self) -> str:
        return "Ligolo Pivot"

    @property
    def description(self) -> str:
        return "Deploy and manage ligolo-ng agents through the shared Ligolo backend"

    @property
    def author(self) -> str:
        return "PurpleSploit Team"

    @property
    def category(self) -> str:
        return "c2"

    def _init_options(self):
        super()._init_options()
        self.options.pop("RPORT", None)
        self.options.pop("URL", None)
        self.options.update({
            "RHOST": {
                "value": None, "required": False,
                "description": "Target host IP address", "default": None,
            },
            "USERNAME": {
                "value": None, "required": False,
                "description": "Username for authentication", "default": None,
            },
            "PASSWORD": {
                "value": None, "required": False,
                "description": "Password for authentication", "default": None,
            },
            "DOMAIN": {
                "value": "", "required": False,
                "description": "Domain for Windows authentication", "default": "",
            },
            "HASH": {
                "value": None, "required": False,
                "description": "NTLM hash for authentication", "default": None,
            },
            "SSH_KEY": {
                "value": None, "required": False,
                "description": "SSH private key path", "default": None,
            },
            "AGENT_BINARY": {
                "value": None, "required": False,
                "description": "Path to ligolo-ng agent binary", "default": None,
            },
            "LIGOLO_SERVER": {
                "value": "127.0.0.1:11601", "required": False,
                "description": "Ligolo-ng proxy server address", "default": "127.0.0.1:11601",
            },
            "PIVOT_NETWORK": {
                "value": None, "required": False,
                "description": "Network to route through the pivot", "default": None,
            },
            "INTERFACE": {
                "value": "ligolo", "required": False,
                "description": "Ligolo interface name", "default": "ligolo",
            },
        })

    def get_operations(self) -> List[Dict[str, Any]]:
        return [
            {"name": "Deploy via SMB", "description": "Upload over SMB and launch with WMIExec",
             "handler": self.deploy_via_smb,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["PASSWORD", "DOMAIN", "LIGOLO_SERVER"]},
            {"name": "Deploy via PsExec", "description": "Deploy with Impacket PSExec",
             "handler": self.deploy_via_psexec,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["PASSWORD", "DOMAIN", "HASH", "LIGOLO_SERVER"]},
            {"name": "Deploy via WMIExec", "description": "Deploy with Impacket WMIExec",
             "handler": self.deploy_via_wmiexec,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["PASSWORD", "DOMAIN", "HASH", "LIGOLO_SERVER"]},
            {"name": "Deploy via SSH", "description": "Deploy over verified OpenSSH",
             "handler": self.deploy_via_ssh,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["SSH_KEY", "LIGOLO_SERVER"]},
            {"name": "Deploy via NetExec", "description": "Deploy with NetExec SMB",
             "handler": self.deploy_via_nxc,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["PASSWORD", "DOMAIN", "HASH", "LIGOLO_SERVER"]},
            {"name": "Deploy via WinRM", "description": "Upload and launch over WinRM",
             "handler": self.deploy_via_winrm,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["PASSWORD", "DOMAIN", "HASH", "LIGOLO_SERVER"]},
            {"name": "Deploy via SMBExec", "description": "Upload over SMB and launch with SMBExec",
             "handler": self.deploy_via_smbexec,
             "requires": ["RHOST", "USERNAME", "AGENT_BINARY"],
             "optional": ["PASSWORD", "DOMAIN", "HASH", "LIGOLO_SERVER"]},
            {"name": "List Connected Agents", "description": "Read authenticated Ligolo API state",
             "handler": self.list_agents, "requires": [], "optional": []},
            {"name": "Create Pivot Route", "description": "Configure a route through the Ligolo API",
             "handler": self.create_pivot_route, "requires": ["PIVOT_NETWORK"],
             "optional": ["INTERFACE"]},
        ]

    def _canonical(self) -> LigoloDeployModule:
        module = LigoloDeployModule(self.framework)
        module.module_path = "deploy/ligolo"
        module.execution_request = self.execution_request
        for source, destination in {
            "RHOST": "RHOST", "USERNAME": "USERNAME", "PASSWORD": "PASSWORD",
            "DOMAIN": "DOMAIN", "HASH": "HASH", "SSH_KEY": "SSH_KEY",
            "AGENT_BINARY": "LOCAL_FILE", "LIGOLO_SERVER": "LIGOLO_SERVER",
        }.items():
            module.set_option(destination, self.get_option(source))
        return module

    def _deploy(self, handler: str) -> dict:
        return getattr(self._canonical(), handler)()

    def deploy_via_smb(self) -> dict:
        return self._deploy("deploy_via_smb")

    def deploy_via_psexec(self) -> dict:
        return self._deploy("deploy_via_psexec")

    def deploy_via_wmiexec(self) -> dict:
        return self._deploy("deploy_via_wmiexec")

    def deploy_via_ssh(self) -> dict:
        return self._deploy("deploy_via_ssh")

    def deploy_via_nxc(self) -> dict:
        return self._deploy("deploy_via_nxc")

    def deploy_via_winrm(self) -> dict:
        return self._deploy("deploy_via_winrm")

    def deploy_via_smbexec(self) -> dict:
        return self._deploy("deploy_via_smbexec")

    @staticmethod
    def _api() -> LigoloAPI:
        state_file = _runtime_dir() / "state.json"
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
            api = LigoloAPI(int(state["api_port"]), str(state["password"]))
            api.authenticate()
            return api
        except (OSError, ValueError, KeyError, TypeError, LigoloAutoError):
            raise LigoloAutoError("ligolo_proxy_not_ready") from None

    def list_agents(self) -> dict:
        try:
            agents = self._api().agents()
        except LigoloAutoError as exc:
            return {"success": False, "error": str(exc)}
        return {"success": True, "agents": agents, "count": len(agents)}

    def create_pivot_route(self) -> dict:
        network = self.get_option("PIVOT_NETWORK")
        interface = str(self.get_option("INTERFACE") or "ligolo")
        if not network:
            return {"success": False, "error": "PIVOT_NETWORK is required"}
        try:
            canonical = str(ipaddress.ip_network(str(network), strict=True))
        except ValueError:
            return {"success": False, "error": "PIVOT_NETWORK must be a canonical CIDR"}
        try:
            api = self._api()
            api.ensure_interface_routes(interface, [canonical])
        except LigoloAutoError as exc:
            return {"success": False, "error": str(exc)}
        return {
            "success": True, "interface": interface, "routes": [canonical],
            "active": api.routes_active(interface, [canonical]),
        }

    def run(self) -> dict:
        return {"success": True, "message": "Select a Ligolo operation"}

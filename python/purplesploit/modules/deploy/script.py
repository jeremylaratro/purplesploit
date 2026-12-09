"""
Script Deployment Module

Deploy enumeration scripts (WinPEAS, LinPEAS, custom scripts) to target systems.
Supports multiple deployment methods: NXC, SSH, SMB, PSExec.
"""

from purplesploit.core.module import BaseModule
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, List
from ._ssh import deploy_over_ssh, split_arguments


class ScriptDeployModule(BaseModule):
    """
    Script Deployment - Deploy enumeration scripts to targets.

    Deploys enumeration scripts like WinPEAS, LinPEAS, or custom scripts
    to target systems with automatic execution and output capture.
    """

    def __init__(self, framework):
        super().__init__(framework)

    @property
    def name(self) -> str:
        return "Script Deploy"

    @property
    def description(self) -> str:
        return "Deploy enumeration scripts (WinPEAS, LinPEAS, custom) to targets"

    @property
    def author(self) -> str:
        return "PurpleSploit Team"

    @property
    def category(self) -> str:
        return "deploy"

    def get_operations(self) -> List[Dict[str, Any]]:
        """Return list of script deployment operations."""
        return [
            {
                "name": "Deploy WinPEAS via NXC",
                "description": "Deploy WinPEAS enumeration script using NetExec - Windows targets",
                "handler": self.deploy_winpeas_nxc,
                "optional": ["USERNAME", "PASSWORD", "DOMAIN", "HASH", "SAVE_OUTPUT", "OUTPUT_FILE"],
            },
            {
                "name": "Deploy WinPEAS via SMB",
                "description": "Deploy WinPEAS via SMB share upload - Windows targets",
                "handler": self.deploy_winpeas_smb,
                "optional": ["USERNAME", "PASSWORD", "DOMAIN", "SAVE_OUTPUT", "OUTPUT_FILE"],
            },
            {
                "name": "Deploy WinPEAS via PSExec",
                "description": "Deploy WinPEAS using Impacket PSExec - Windows targets",
                "handler": self.deploy_winpeas_psexec,
                "optional": ["USERNAME", "PASSWORD", "DOMAIN", "HASH", "SAVE_OUTPUT", "OUTPUT_FILE"],
            },
            {
                "name": "Deploy LinPEAS via SSH",
                "description": "Deploy LinPEAS enumeration script via SSH - Linux/Unix targets",
                "handler": self.deploy_linpeas_ssh,
                "optional": ["USERNAME", "SSH_KEY", "SAVE_OUTPUT", "OUTPUT_FILE"],
            },
            {
                "name": "Deploy LinPEAS via NXC",
                "description": "Deploy LinPEAS using NetExec SSH module - Linux/Unix targets",
                "handler": self.deploy_linpeas_nxc,
                "optional": ["USERNAME", "PASSWORD", "SSH_KEY", "SAVE_OUTPUT", "OUTPUT_FILE"],
            },
            {
                "name": "Deploy Custom Script via NXC",
                "description": "Deploy custom script using NetExec (auto-detects OS)",
                "handler": self.deploy_script_nxc,
                "optional": ["USERNAME", "PASSWORD", "DOMAIN", "HASH", "REMOTE_PATH",
                             "EXECUTE", "EXEC_ARGS", "TARGET_OS"],
            },
            {
                "name": "Deploy Custom Script via SSH",
                "description": "Deploy custom script via SSH - Linux/Unix targets",
                "handler": self.deploy_script_ssh,
                "optional": ["USERNAME", "SSH_KEY", "REMOTE_PATH", "EXECUTE", "EXEC_ARGS"],
            },
            {
                "name": "Deploy Custom Script via SMB",
                "description": "Deploy custom script via SMB - Windows targets",
                "handler": self.deploy_script_smb,
                "optional": ["USERNAME", "PASSWORD", "DOMAIN", "REMOTE_PATH", "EXECUTE", "EXEC_ARGS"],
            },
        ]

    def _init_options(self):
        """Initialize module-specific options."""
        super()._init_options()
        # The base class's generic URL/port fields do not apply to deployment.
        self.options.pop("RPORT", None)
        self.options.pop("URL", None)

        self.options.update({
            "RHOST": {
                "value": None,
                "required": True,
                "description": "Target host IP address",
                "default": None
            },
            "USERNAME": {
                "value": None,
                "required": False,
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
                "value": "",
                "required": False,
                "description": "Domain for Windows authentication",
                "default": ""
            },
            "HASH": {
                "value": None,
                "required": False,
                "description": "NTLM hash for authentication",
                "default": None
            },
            "SSH_KEY": {
                "value": None,
                "required": False,
                "description": "SSH private key path (for SSH deployment)",
                "default": None
            },
            "LOCAL_FILE": {
                "value": None,
                "required": True,
                "description": "Path to script file to deploy",
                "default": None
            },
            "REMOTE_PATH": {
                "value": None,
                "required": False,
                "description": "Remote path where script will be deployed",
                "default": None
            },
            "EXECUTE": {
                "value": True,
                "required": False,
                "description": "Execute the script after deployment",
                "default": True
            },
            "EXEC_ARGS": {
                "value": "",
                "required": False,
                "description": "Arguments to pass when executing the script",
                "default": ""
            },
            "TARGET_OS": {
                "value": "windows",
                "required": False,
                "description": "Target OS (windows, linux)",
                "default": "windows"
            },
            "SAVE_OUTPUT": {
                "value": True,
                "required": False,
                "description": "Save script output to local file",
                "default": True
            },
            "OUTPUT_FILE": {
                "value": None,
                "required": False,
                "description": "Local file path to save output",
                "default": None
            }
        })

    def deploy_winpeas_nxc(self) -> Dict[str, Any]:
        """Deploy WinPEAS via NetExec."""
        self.log("Deploying WinPEAS via NetExec...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        domain = self.get_option("DOMAIN")
        hash_val = self.get_option("HASH")
        local_file = self.get_option("LOCAL_FILE")
        save_output = self.get_option("SAVE_OUTPUT")
        output_file = self.get_option("OUTPUT_FILE")

        if not local_file:
            return {
                "success": False,
                "error": "LOCAL_FILE not set. Please provide path to winPEAS executable/script"
            }

        if not all([rhost, username]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME"
            }

        try:
            remote_path = "C:\\Windows\\Temp\\winpeas.exe"
            upload_path = "Windows\\Temp\\winpeas.exe"

            # Upload WinPEAS
            cmd = ["nxc", "smb", rhost, "-u", username]

            if domain:
                cmd.extend(["-d", domain])

            if hash_val:
                cmd.extend(["-H", hash_val])
            elif password:
                cmd.extend(["-p", password])
            else:
                return {"success": False, "error": "No PASSWORD or HASH provided"}

            cmd.extend(["--put-file", local_file, upload_path])

            self.log(f"Uploading WinPEAS to {rhost}...")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            if not self._nxc_confirmed(result, r"\[\+\].*Created file\b"):
                return {
                    "success": False,
                    "error": "Upload failed or was not confirmed by NXC",
                    "stage": "upload",
                }

            # Execute WinPEAS
            exec_cmd = ["nxc", "smb", rhost, "-u", username]

            if domain:
                exec_cmd.extend(["-d", domain])

            if hash_val:
                exec_cmd.extend(["-H", hash_val])
            else:
                exec_cmd.extend(["-p", password])

            exec_cmd.extend(["-x", remote_path])

            self.log("Executing WinPEAS...")
            exec_result = subprocess.run(exec_cmd, capture_output=True, text=True, timeout=300)

            output = exec_result.stdout

            if not self._nxc_confirmed(
                exec_result, r"\[\+\].*Executed command(?: via\b)?",
            ):
                return {
                    "success": False,
                    "error": "WinPEAS execution failed or was not confirmed by NXC",
                    "stage": "launch",
                }

            # Save output if requested
            if save_output and output_file:
                with open(output_file, 'w') as f:
                    f.write(output)
                self.log(f"Output saved to {output_file}", "success")

            self.log("WinPEAS execution completed", "success")
            return {
                "success": True,
                "output": output,
                "method": "nxc",
                "remote_path": remote_path
            }

        except Exception as e:
            return {
                "success": False,
                "error": f"WinPEAS deployment failed: {str(e)}"
            }

    def deploy_winpeas_smb(self) -> Dict[str, Any]:
        """Deploy WinPEAS via SMB."""
        self.log("Deploying WinPEAS via SMB...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        domain = self.get_option("DOMAIN")
        local_file = self.get_option("LOCAL_FILE")
        save_output = self.get_option("SAVE_OUTPUT")
        output_file = self.get_option("OUTPUT_FILE")

        if not local_file:
            return {
                "success": False,
                "error": "LOCAL_FILE not set. Please provide path to winPEAS executable"
            }

        if not all([rhost, username, password]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME, PASSWORD"
            }

        try:
            # Upload via SMB
            upload_result = self._upload_via_smb(
                rhost, username, password, domain, local_file, "winpeas.exe"
            )

            if not upload_result["success"]:
                return upload_result

            # Execute via WMI
            exec_result = self._execute_via_wmi(
                rhost, username, password, domain, None,
                upload_result["remote_path"],
                ""
            )

            if exec_result["success"]:
                output = exec_result.get("output", "")

                # Save output if requested
                if save_output and output_file:
                    with open(output_file, 'w') as f:
                        f.write(output)
                    self.log(f"Output saved to {output_file}", "success")

                self.log("WinPEAS execution completed", "success")

            return exec_result

        except Exception as e:
            return {
                "success": False,
                "error": f"WinPEAS deployment failed: {str(e)}"
            }

    def deploy_winpeas_psexec(self) -> Dict[str, Any]:
        """Deploy WinPEAS via PSExec."""
        self.log("Deploying WinPEAS via PSExec...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        domain = self.get_option("DOMAIN")
        hash_val = self.get_option("HASH")
        local_file = self.get_option("LOCAL_FILE")
        save_output = self.get_option("SAVE_OUTPUT")
        output_file = self.get_option("OUTPUT_FILE")

        if not local_file:
            return {
                "success": False,
                "error": "LOCAL_FILE not set. Please provide path to winPEAS executable"
            }

        if not all([rhost, username]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME"
            }

        try:
            if not hash_val and not password:
                return {"success": False, "error": "No PASSWORD or HASH provided"}
            tool = self._impacket_tool("psexec")
            if not tool:
                return {"success": False, "error": "PSExec dependency is not installed"}
            target, auth_flags = self._impacket_target(
                str(rhost), str(username), password, str(domain or ""), hash_val,
            )

            # Execute via PSExec
            cmd = [
                tool,
                target,
                *auth_flags,
                "-c", local_file,
                "winpeas.exe"
            ]

            self.log("Executing WinPEAS via PSExec...")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            output = result.stdout

            if result.returncode == 0:
                # Never persist output from a failed tool invocation as if it were
                # a successful WinPEAS result.
                if save_output and output_file:
                    with open(output_file, 'w') as f:
                        f.write(output)
                    self.log(f"Output saved to {output_file}", "success")
                self.log("WinPEAS execution completed", "success")
                return {
                    "success": True,
                    "output": output,
                    "method": "psexec"
                }
            else:
                return {
                    "success": False,
                    "error": f"PSExec failed: {result.stderr}"
                }

        except Exception as e:
            return {
                "success": False,
                "error": f"WinPEAS deployment failed: {str(e)}"
            }

    def deploy_linpeas_ssh(self) -> Dict[str, Any]:
        """Deploy LinPEAS via SSH."""
        self.log("Deploying LinPEAS via SSH...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        local_file = self.get_option("LOCAL_FILE")
        save_output = self.get_option("SAVE_OUTPUT")
        output_file = self.get_option("OUTPUT_FILE")

        if not local_file:
            return {
                "success": False,
                "error": "LOCAL_FILE not set. Please provide path to linPEAS script"
            }

        if not all([rhost, username]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME"
            }

        result = deploy_over_ssh(
            self, host=rhost, username=username, local_file=local_file,
            remote_path="/tmp/linpeas.sh", execute=True, timeout=300,
        )
        result.setdefault("method", "ssh")
        if result.get("success") and save_output and output_file:
            Path(output_file).write_text(result.get("output", ""), encoding="utf-8")
        return result

    def deploy_linpeas_nxc(self) -> Dict[str, Any]:
        """Deploy LinPEAS via NetExec SSH."""
        self.log("Deploying LinPEAS via NetExec SSH...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        ssh_key = self.get_option("SSH_KEY")
        local_file = self.get_option("LOCAL_FILE")
        save_output = self.get_option("SAVE_OUTPUT")
        output_file = self.get_option("OUTPUT_FILE")

        if not local_file:
            return {
                "success": False,
                "error": "LOCAL_FILE not set. Please provide path to linPEAS script"
            }

        if not all([rhost, username]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME"
            }

        try:
            remote_path = "/tmp/linpeas.sh"

            # Build NXC SSH command
            cmd = ["nxc", "ssh", rhost, "-u", username]

            if ssh_key:
                cmd.extend(["--key-file", ssh_key])
            elif password:
                cmd.extend(["-p", password])
            else:
                return {"success": False, "error": "No PASSWORD or SSH_KEY provided"}

            # Upload file
            cmd.extend(["--put-file", local_file, remote_path])

            self.log(f"Uploading LinPEAS to {rhost}...")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            if not self._nxc_confirmed(result, r"\[\+\].*Created file\b"):
                return {
                    "success": False,
                    "error": "Upload failed or was not confirmed by NXC",
                    "stage": "upload",
                }

            # Execute LinPEAS
            exec_cmd = ["nxc", "ssh", rhost, "-u", username]

            if ssh_key:
                exec_cmd.extend(["--key-file", ssh_key])
            else:
                exec_cmd.extend(["-p", password])

            exec_cmd.extend(["-x", f"chmod +x {remote_path} && {remote_path}"])

            self.log("Executing LinPEAS...")
            exec_result = subprocess.run(exec_cmd, capture_output=True, text=True, timeout=300)

            output = exec_result.stdout

            if not self._nxc_confirmed(
                exec_result, r"\[\+\].*Executed command(?: via\b)?",
            ):
                return {
                    "success": False,
                    "error": "LinPEAS execution failed or was not confirmed by NXC",
                    "stage": "launch",
                }

            # Save output if requested
            if save_output and output_file:
                with open(output_file, 'w') as f:
                    f.write(output)
                self.log(f"Output saved to {output_file}", "success")

            self.log("LinPEAS execution completed", "success")
            return {
                "success": True,
                "output": output,
                "method": "nxc_ssh",
                "remote_path": remote_path
            }

        except Exception as e:
            return {
                "success": False,
                "error": f"LinPEAS deployment failed: {str(e)}"
            }

    def deploy_script_nxc(self) -> Dict[str, Any]:
        """Deploy custom script via NetExec."""
        self.log("Deploying custom script via NetExec...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        domain = self.get_option("DOMAIN")
        hash_val = self.get_option("HASH")
        local_file = self.get_option("LOCAL_FILE")
        remote_path = self.get_option("REMOTE_PATH")
        execute = self.get_option("EXECUTE")
        exec_args = self.get_option("EXEC_ARGS")
        target_os = self.get_option("TARGET_OS")

        if not all([rhost, username, local_file]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME, LOCAL_FILE"
            }

        try:
            filename = Path(local_file).name

            # Determine protocol based on OS
            if target_os.lower() == "windows":
                protocol = "smb"
                if not remote_path:
                    remote_path = f"C:\\Windows\\Temp\\{filename}"
                upload_path = self._smb_upload_path(remote_path)
                if upload_path is None:
                    return {
                        "success": False,
                        "error": "NXC SMB deployment requires a path on the C: drive",
                    }
            else:
                protocol = "ssh"
                if not remote_path:
                    remote_path = f"/tmp/{filename}"
                upload_path = remote_path

            # Build NXC upload command
            cmd = ["nxc", protocol, rhost, "-u", username]

            if protocol == "smb":
                if domain:
                    cmd.extend(["-d", domain])

                if hash_val:
                    cmd.extend(["-H", hash_val])
                elif password:
                    cmd.extend(["-p", password])
                else:
                    return {"success": False, "error": "No PASSWORD or HASH provided"}
            else:  # SSH
                if password:
                    cmd.extend(["-p", password])
                else:
                    return {"success": False, "error": "No PASSWORD provided for SSH"}

            cmd.extend(["--put-file", local_file, upload_path])

            self.log(f"Uploading script to {rhost}...")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            if not self._nxc_confirmed(result, r"\[\+\].*Created file\b"):
                return {
                    "success": False,
                    "error": "Upload failed or was not confirmed by NXC",
                    "stage": "upload",
                }

            output = result.stdout

            # Execute if requested
            if execute:
                exec_cmd = ["nxc", protocol, rhost, "-u", username]

                if protocol == "smb":
                    if domain:
                        exec_cmd.extend(["-d", domain])
                    if hash_val:
                        exec_cmd.extend(["-H", hash_val])
                    else:
                        exec_cmd.extend(["-p", password])

                    exec_command = f"{remote_path} {exec_args}".strip()
                else:  # SSH
                    exec_cmd.extend(["-p", password])
                    exec_command = f"chmod +x {remote_path} && {remote_path} {exec_args}".strip()

                exec_cmd.extend(["-x", exec_command])

                self.log("Executing script...")
                exec_result = subprocess.run(exec_cmd, capture_output=True, text=True, timeout=120)
                output += "\n" + (exec_result.stdout or "")
                if not self._nxc_confirmed(
                    exec_result, r"\[\+\].*Executed command(?: via\b)?",
                ):
                    return {
                        "success": False,
                        "error": "Script execution failed or was not confirmed by NXC",
                        "stage": "launch",
                    }

            self.log("Script deployed successfully", "success")
            return {
                "success": True,
                "output": output,
                "method": f"nxc_{protocol}",
                "remote_path": remote_path
            }

        except Exception as e:
            return {
                "success": False,
                "error": f"NXC deployment failed: {str(e)}"
            }

    def deploy_script_ssh(self) -> Dict[str, Any]:
        """Deploy custom script via SSH."""
        self.log("Deploying custom script via SSH...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        local_file = self.get_option("LOCAL_FILE")
        remote_path = self.get_option("REMOTE_PATH")
        execute = self.get_option("EXECUTE")
        exec_args = self.get_option("EXEC_ARGS")

        if not all([rhost, username, local_file]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME, LOCAL_FILE"
            }

        if not remote_path:
            remote_path = f"/tmp/{Path(local_file).name}"
        result = deploy_over_ssh(
            self, host=rhost, username=username, local_file=local_file,
            remote_path=remote_path, arguments=split_arguments(exec_args),
            execute=execute, timeout=120,
        )
        result.setdefault("method", "ssh")
        return result

    def deploy_script_smb(self) -> Dict[str, Any]:
        """Deploy custom script via SMB."""
        self.log("Deploying custom script via SMB...")

        rhost = self.get_option("RHOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        domain = self.get_option("DOMAIN")
        local_file = self.get_option("LOCAL_FILE")
        configured_remote_path = self.get_option("REMOTE_PATH")
        execute = self.get_option("EXECUTE")
        exec_args = self.get_option("EXEC_ARGS")

        if not all([rhost, username, password, local_file]):
            return {
                "success": False,
                "error": "Missing required options: RHOST, USERNAME, PASSWORD, LOCAL_FILE"
            }

        try:
            filename = Path(local_file).name

            # Upload via SMB
            upload_result = self._upload_via_smb(
                rhost, username, password, domain, local_file, filename,
                configured_remote_path,
            )

            if not upload_result["success"]:
                return upload_result

            # Execute if requested
            if execute:
                exec_result = self._execute_via_wmi(
                    rhost, username, password, domain, None,
                    upload_result["remote_path"],
                    exec_args
                )

                if exec_result["success"]:
                    self.log("Script deployed and executed successfully", "success")

                return exec_result
            else:
                self.log("Script uploaded successfully", "success")
                return {
                    "success": True,
                    "output": "Script uploaded (not executed)",
                    "method": "smb",
                    "remote_path": upload_result["remote_path"]
                }

        except Exception as e:
            return {
                "success": False,
                "error": f"SMB deployment failed: {str(e)}"
            }

    def _upload_via_smb(self, rhost: str, username: str, password: str,
                        domain: str, local_file: str, remote_filename: str,
                        configured_remote_path: str | None = None) -> Dict[str, Any]:
        """Helper method to upload file via SMB."""
        share = "C$"
        if configured_remote_path:
            remote_path = self._smb_upload_path(configured_remote_path)
            if remote_path is None:
                return {
                    "success": False,
                    "error": "SMB deployment requires REMOTE_PATH on the C: drive",
                }
            full_remote_path = f"C:\\{remote_path}"
        else:
            remote_path = f"Windows\\Temp\\{remote_filename}"
            full_remote_path = f"C:\\{remote_path}"

        auth_user = f"{domain}/{username}" if domain else username
        auth_string = f"{auth_user}%{password}"

        cmd = [
            "smbclient",
            f"//{rhost}/{share}",
            "-U", auth_string,
            "-c", f"put {local_file} {remote_path}"
        ]

        self.log(f"Uploading via SMB to {rhost}...")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

        if result.returncode == 0:
            self.log("Upload successful", "success")
            return {
                "success": True,
                "remote_path": full_remote_path,
                "method": "smb"
            }
        else:
            return {
                "success": False,
                "error": f"SMB upload failed: {result.stderr}"
            }

    @staticmethod
    def _result_text(result: subprocess.CompletedProcess) -> str:
        return "\n".join((result.stdout or "", result.stderr or ""))

    @classmethod
    def _nxc_confirmed(cls, result: subprocess.CompletedProcess,
                       confirmation: str) -> bool:
        """Require both process success and an explicit per-host NXC acknowledgement."""
        text = cls._result_text(result)
        return (
            result.returncode == 0
            and re.search(confirmation, text, re.IGNORECASE) is not None
        )

    @staticmethod
    def _smb_upload_path(remote_path: str) -> str | None:
        """Translate a C: path into the share-relative path NXC SMB expects.

        The result is interpolated into smbclient's ``-c "put <local> <remote>"``
        command string, whose interpreter treats ``;`` as a command separator and
        ``!`` as a local-shell escape. Reject any path that is not a plain
        backslash-separated Windows path of safe filename characters so a crafted
        REMOTE_PATH cannot inject smbclient commands or local shell execution.
        """
        match = re.fullmatch(r"[Cc]:[\\/](.+)", str(remote_path))
        if match:
            candidate = match.group(1).replace("/", "\\")
        elif re.match(r"^[A-Za-z]:", str(remote_path)):
            return None
        else:
            candidate = str(remote_path).lstrip("\\/").replace("/", "\\")
        # Safe: non-empty backslash-separated components of [A-Za-z0-9._-]; no spaces,
        # quotes, or smbclient/shell metacharacters (; ! & | $ ` < > etc.).
        if not re.fullmatch(r"[A-Za-z0-9._\\-]+", candidate) or ".." in candidate.split("\\"):
            return None
        return candidate

    @staticmethod
    def _impacket_tool(name: str) -> str | None:
        """Resolve both distro and pip names from the active Python environment."""
        for candidate in (f"impacket-{name}", f"{name}.py"):
            found = shutil.which(candidate)
            if found:
                return found
        sibling = Path(sys.executable).with_name(f"{name}.py")
        return str(sibling) if sibling.is_file() else None

    @staticmethod
    def _impacket_target(rhost: str, username: str, password: str | None,
                         domain: str, hash_val: str | None) -> tuple[str, List[str]]:
        identity = f"{domain}/{username}" if domain else username
        if password and not hash_val:
            identity += f":{password}"
        identity += f"@{rhost}"
        flags: List[str] = []
        if hash_val:
            hashes = str(hash_val) if ":" in str(hash_val) else f":{hash_val}"
            flags.extend(["-hashes", hashes])
        return identity, flags

    def _execute_via_wmi(self, rhost: str, username: str, password: str,
                         domain: str, hash_val: str, remote_path: str,
                         args: str) -> Dict[str, Any]:
        """Helper method to execute file via WMI."""
        if not hash_val and not password:
            return {"success": False, "error": "No PASSWORD or HASH provided"}
        tool = self._impacket_tool("wmiexec")
        if not tool:
            return {"success": False, "error": "WMIExec dependency is not installed"}
        target, auth_flags = self._impacket_target(
            str(rhost), str(username), password, str(domain or ""), hash_val,
        )

        exec_command = f"{remote_path} {args}".strip()

        cmd = [
            tool,
            target,
            *auth_flags,
            exec_command
        ]

        self.log("Executing via WMI...")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

        if result.returncode == 0:
            self.log("Execution successful", "success")
            return {
                "success": True,
                "output": result.stdout,
                "method": "wmiexec"
            }
        else:
            return {
                "success": False,
                "error": f"WMI execution failed: {result.stderr}"
            }

    def run(self) -> Dict[str, Any]:
        """Run the module."""
        return {
            "success": True,
            "message": "Select a deployment operation to continue"
        }

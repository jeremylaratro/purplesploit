"""LSA recovery threads only independently authenticated account credentials."""
import json
from pathlib import Path

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.executors.lsa_dump import parse_lsa_credentials
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import POSTURE_PROBES, PROBE_REGISTRY


HOST = "192.0.2.23"
PASSWORD = "service-secret"
HASH = "ab" * 16
OUTPUT = (
    f"SMB  {HOST}  445  MEMBER  [*] Dumping LSA secrets\n"
    f"SMB  {HOST}  445  MEMBER  LAB\\MEMBER$:" + "ad" * 16 + f":{HASH}:::\n"
    f"SMB  {HOST}  445  MEMBER  lab.example\\sql_svc:{PASSWORD}\n"
    f"SMB  {HOST}  445  MEMBER  lab.example/user:$DCC2$10240#user#" + "cd" * 16 + "\n"
    f"SMB  {HOST}  445  MEMBER  dpapi_machinekey:0x" + "de" * 16 + "\n"
    f"SMB  {HOST}  445  MEMBER  [+] Dumped 4 LSA secrets to private files\n"
)


class Runner:
    def __init__(self, machine_auth=True, service_auth=True, output=OUTPUT):
        self.machine_auth = machine_auth
        self.service_auth = service_auth
        self.output = output
        self.calls = []
        self.paths = []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        path = kwargs.get("env", {}).get("NXC_PATH")
        assert path and Path(path).is_dir()
        self.paths.append(path)
        Path(path, "transient-secret").write_text("private")
        if "--lsa" in argv:
            return RunResult(0, stdout=self.output)
        if "--local-auth" in argv or ("-u" in argv and "operator" in argv):
            return RunResult(0, stdout=f"SMB  {HOST}  445  MEMBER  [+] LAB\\operator (Pwn3d!)")
        if "MEMBER$" in argv:
            suffix = f"[+] LAB\\MEMBER$:{HASH}" if self.machine_auth else "[-] rejected"
        else:
            suffix = (f"[+] lab.example\\sql_svc:{PASSWORD}" if self.service_auth
                      else "[-] rejected")
        return RunResult(0, stdout=f"SMB  {HOST}  445  MEMBER  {suffix}")


def context(tmp_path, runner=None):
    config = ValidationConfig(domain="lab.example", dc_ip="192.0.2.10",
                              username="operator", password="input-secret",
                              output_dir=tmp_path,
                              host_aliases={HOST: {"host_id": "MEMBER", "domain": "lab.example"}})
    return ExecutorContext(config, runner or Runner(), AuthorizedLabProvider(True), tmp_path)


def finding():
    return NormalizedFinding(source={}, finding_id="lsa", host=HOST,
                             technique="LSA-DUMP", technique_class="credential_access",
                             entity={})


def test_parse_only_usable_lsa_account_types():
    found = parse_lsa_credentials(OUTPUT)
    assert {(item.kind, item.principal, item.value) for item in found} == {
        ("nt_hash", "LAB\\MEMBER$", HASH),
        ("password", "lab.example\\sql_svc", PASSWORD),
    }


def test_lsa_live_contract_private_and_verified(tmp_path):
    ctx = context(tmp_path)
    result = get_executor("LSA-DUMP").run_composable(ctx, finding())
    assert result.complete and result.receipt["terminal_fact"]["ok"]
    assert result.receipt["terminal_fact"]["account_count"] == 2
    assert result.receipt["terminal_fact"]["verified_count"] == 2
    assert all(secret not in json.dumps(result.receipt)
               for secret in (PASSWORD, HASH, "input-secret"))
    creds = {cap.state: cap for cap in result.capabilities}
    assert creds[states.cred_for("LAB\\MEMBER$")].auth_usable
    assert creds[states.cred_for("lab.example\\sql_svc")].auth_usable
    assert len(ctx.runner.paths) == 3 and len(set(ctx.runner.paths)) == 1
    assert not Path(ctx.runner.paths[0]).exists()


def test_failed_auth_keeps_recovered_secret_unusable(tmp_path):
    ctx = context(tmp_path, Runner(machine_auth=False, service_auth=False))
    result = get_executor("LSA-DUMP").run_composable(ctx, finding())
    assert result.complete and result.receipt["terminal_fact"]["verified_count"] == 0
    assert all(not cap.auth_usable for cap in result.capabilities)


def test_probe_admin_prerequisite_without_lsa_read(tmp_path):
    assert "LSA-DUMP" in POSTURE_PROBES
    ctx = context(tmp_path)
    probe = PROBE_REGISTRY["LSA-DUMP"]().check(ctx, finding())
    assert probe.viable and not probe.unknown
    assert len(ctx.runner.calls) == 1 and "--lsa" not in ctx.runner.calls[0]
    assert not Path(ctx.runner.paths[0]).exists()

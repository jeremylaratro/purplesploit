"""GPO baseline, dual-version write/readback, and rollback behavior.

The fake runner models remote SYSVOL bytes and LDAP attributes. Live client
execution remains a separate IOC gate.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional
from xml.etree import ElementTree

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.findings import map_finding
from purplesploit.validation.executors import get_executor, is_implemented
from purplesploit.validation.executors.base import (
    ExecutorContext, CommandRunner, RunResult, AuthorizedLabProvider,
    NonInteractiveDestructiveConfirmer,
)
from purplesploit.validation import proof
from purplesploit.validation.probes import get_probe
from purplesploit.validation.recommend import ParamValidationError
from purplesploit.validation.executors.gpo_abuse import _task_xml, _sysvol_gpt_unc


class _FakeRunner(CommandRunner):
    """dacledit/bloodyAD responses are scripted via simple flags; nxc
    --get-file/--put-file simulate a real remote file store keyed by remote
    path, exactly like a real SMB share would behave."""

    def __init__(self):
        self.store: dict[str, bytes] = {
            _unc(_cfg()): b"<ScheduledTasks><!-- existing baseline --></ScheduledTasks>",
            _sysvol_gpt_unc(_cfg().domain, _GPO_GUID): b"[General]\r\nVersion=5\r\n",
        }
        self.dirs = {path.rsplit("\\", 1)[0] for path in self.store}
        self.dirs.add(_unc(_cfg()).rsplit("\\", 2)[0])
        self.calls: list[list[str]] = []
        self.dacledit_ok: Optional[bool] = True     # True/False/None (unreadable)
        self.exercise_succeeds = False
        self.task_exists = False
        self.winrm_unavailable = False
        self.version_number = 5
        self.machine_extensions = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
        self.extension_history = []
        self.extension_get_fails = False
        self.version_get_fails = False
        self.version_set_fails = False
        self.gpt_get_fails_after_write = False
        self.get_errors: set[str] = set()
        self.put_errors: set[str] = set()
        # remote path -> N: the (N+1)-th and later PUTs to that path are
        # silently no-ops (the call "succeeds" but the store never updates),
        # simulating a restore that issues cleanly but never actually sticks.
        self.freeze_remote_after: dict[str, int] = {}
        self._put_counts: dict[str, int] = {}
        self.fail_mkdir = False
        self.fail_rmdir = False

    def run(self, argv, *, env=None, timeout=None, cwd=None) -> RunResult:
        self.calls.append(list(argv))
        tool = Path(argv[0]).name
        if tool == "impacket-dacledit":
            return self._dacledit()
        if tool == "bloodyAD":
            return self._bloodyad(argv)
        if tool == "nxc":
            if len(argv) > 1 and argv[1] == "winrm":
                return self._winrm(argv)
            return self._nxc(argv)
        if tool == "smbclient":
            return self._smbclient(argv)
        return RunResult(returncode=1, stderr=f"unexpected tool {tool}")

    def _smbclient(self, argv) -> RunResult:
        action, relative = argv[-1].split(" ", 1)
        share = argv[1].rsplit("/", 1)[1]
        remote = ("SYSVOL\\" + relative if share == "SYSVOL" else
                  "C:\\" + relative)
        if action == "ls":
            return (RunResult(0, stdout="listed") if
                    remote in self.store or remote in self.dirs else
                    RunResult(1, stderr="NT_STATUS_OBJECT_NAME_NOT_FOUND"))
        if action == "mkdir":
            if self.fail_mkdir:
                return RunResult(1, stderr="NT_STATUS_ACCESS_DENIED")
            self.dirs.add(remote)
        elif action == "del":
            self.store.pop(remote, None)
        elif action == "rmdir":
            if self.fail_rmdir:
                return RunResult(1, stderr="NT_STATUS_ACCESS_DENIED")
            if any(p.startswith(remote + "\\") for p in self.store):
                return RunResult(1, stderr="NT_STATUS_DIRECTORY_NOT_EMPTY")
            self.dirs.discard(remote)
        return RunResult(0)

    def _dacledit(self) -> RunResult:
        if self.dacledit_ok is None:
            return RunResult(0, stdout="")
        rights = "GenericAll" if self.dacledit_ok else "ReadProperty"
        return RunResult(0, stdout=f"ACCESS ALLOWED ACE\n  Trustee: jon.snow  Rights: {rights}\n")

    def _bloodyad(self, argv) -> RunResult:
        if "get" in argv:
            if "gPCMachineExtensionNames" in argv:
                if self.extension_get_fails:
                    return RunResult(0, stdout="[*] no such attribute")
                return RunResult(0, stdout=f"gPCMachineExtensionNames: {self.machine_extensions}")
            if self.version_get_fails:
                return RunResult(0, stdout="[*] no such attribute")
            return RunResult(0, stdout=f"versionNumber: {self.version_number}")
        if "set" in argv:
            if self.version_set_fails:
                return RunResult(1, stdout="", stderr="attribute update failed")
            i = argv.index("-v")
            if "gPCMachineExtensionNames" in argv:
                self.machine_extensions = argv[i + 1]
                self.extension_history.append(self.machine_extensions)
            else:
                self.version_number = int(argv[i + 1])
            return RunResult(0, stdout="[+] Attribute versionNumber successfully updated")
        return RunResult(returncode=1, stderr="unexpected bloodyAD invocation")

    def _nxc(self, argv) -> RunResult:
        prefix = "SYSVOL\\" if "--share" in argv and argv[argv.index("--share") + 1] == "SYSVOL" else ""
        if "--get-file" in argv:
            i = argv.index("--get-file")
            remote = prefix + argv[i + 1]
            if not prefix and remote.startswith("Windows\\"):
                remote = "C:\\" + remote
            return self._get(remote, argv[i + 2])
        if "--put-file" in argv:
            i = argv.index("--put-file")
            return self._put(prefix + argv[i + 2], argv[i + 1])
        return RunResult(returncode=1, stderr="unexpected nxc invocation")

    def _winrm(self, argv) -> RunResult:
        if self.winrm_unavailable:
            return RunResult(1, stderr="WINRM connection refused")
        command = argv[-1]
        if "schtasks /query /tn " in command:
            name = command.split("/tn ", 1)[1].split()[0]
            return (RunResult(0, stdout=f"TaskName: \\{name}") if self.task_exists
                    else RunResult(0, stdout="ERROR: The system cannot find the path specified."))
        if "schtasks /delete /tn " in command:
            self.task_exists = False
            return RunResult(0, stdout="SUCCESS: task deleted")
        return RunResult(1, stderr="unexpected winrm command")

    def _get(self, remote: str, local: str) -> RunResult:
        if remote in self.get_errors:
            return RunResult(returncode=None, error="OSError: transport failure")
        if remote.startswith("C:\\Windows\\Temp\\t3_gpo_abuse_"):
            if self.exercise_succeeds:
                Path(local).write_bytes(b"nt authority\\system\n")
                self.store[remote] = b"nt authority\\system\n"
                return RunResult(0, stdout=f"[*] marker found on {remote}")
            return RunResult(0, stdout=f"[-] {remote}: file not found")
        data = self.store.get(remote)
        if data is not None:
            Path(local).write_bytes(data)
            if self.gpt_get_fails_after_write and remote.endswith("gpt.ini"):
                return RunResult(1, stderr="transfer reported failure")
            return RunResult(0, stdout=f"[*] Copying {remote} to {local}")
        return RunResult(0, stdout=f"[-] {remote}: file not found")

    def _put(self, remote: str, local: str) -> RunResult:
        if remote in self.put_errors:
            return RunResult(returncode=None, error="OSError: transport failure")
        n = self._put_counts.get(remote, 0) + 1
        self._put_counts[remote] = n
        threshold = self.freeze_remote_after.get(remote)
        if threshold is not None and n > threshold:
            return RunResult(0, stdout=f"[*] Copying {local} to {remote} (frozen no-op)")
        self.store[remote] = Path(local).read_bytes()
        if remote.endswith("ScheduledTasks.xml"):
            self.task_exists = True
        return RunResult(0, stdout=f"[*] Copying {local} to {remote}")


def _cfg(**kw) -> ValidationConfig:
    base = dict(domain="north.sevenkingdoms.local", dc_ip="10.0.0.11",
                username="jon.snow", password="iknownothing")
    base.update(kw)
    return ValidationConfig(**base)


_GPO_GUID = "31B2F340-016D-11D2-945F-00C04FB984F9"


def _finding(gpo_guid=_GPO_GUID, linked_host=""):
    line = f"jon.snow has WriteGPO over {{{gpo_guid}}}"
    if linked_host:
        line += f", linked to {linked_host}"
    return map_finding({
        "finding_id": "AR-acl7", "host": gpo_guid, "category": "acl",
        "severity": "high", "line": line,
    })


def _unc(cfg, gpo_guid=_GPO_GUID) -> str:
    return (f"SYSVOL\\{cfg.domain}\\Policies\\{{{gpo_guid}}}\\Machine\\Preferences\\"
            "ScheduledTasks\\ScheduledTasks.xml")


def _ctx(cfg, runner, tmp_path, authorizer=None, destructive_confirmer=None):
    return ExecutorContext(cfg, runner=runner,
                           authorizer=authorizer or AuthorizedLabProvider(True),
                           output_dir=tmp_path,
                           destructive_confirmer=destructive_confirmer)


class _Deny(AuthorizedLabProvider):
    def __init__(self, op):
        super().__init__(True)
        self._op = op

    def authorize(self, op, detail):
        return "denied" if op == self._op else "not_required"


def _approved_confirmer():
    return NonInteractiveDestructiveConfirmer(allowed=True)


# ======================================================================= mapping
def test_gpoabuse_maps_and_is_implemented():
    f = _finding()
    assert f.technique == "GPO-ABUSE" and f.entity.get("gpo_guid") == _GPO_GUID
    assert is_implemented("GPO-ABUSE")


def test_gpoabuse_mapping_extracts_linked_host():
    f = _finding(linked_host="winsrv01.north.sevenkingdoms.local")
    assert f.entity.get("linked_host") == "winsrv01.north.sevenkingdoms.local"


def test_gpoabuse_param_specs_defaults(tmp_path):
    cfg = _cfg()
    ex = get_executor("GPO-ABUSE")
    ctx = _ctx(cfg, _FakeRunner(), tmp_path)
    specs = {s.name: s for s in ex.param_specs(
        ctx, _finding(linked_host="winsrv01.north.sevenkingdoms.local"))}
    assert specs["gpo_guid"].recommended == _GPO_GUID
    assert specs["dc_host"].recommended == cfg.dc_ip
    assert specs["linked_host"].recommended == "winsrv01.north.sevenkingdoms.local"
    assert specs["linked_host"].required is False
    assert specs["gpo_guid"].required is True


def test_gpo_guid_rejects_smb_command_metacharacters_before_execution(tmp_path):
    ex = get_executor("GPO-ABUSE")
    runner = _FakeRunner()
    with pytest.raises(ParamValidationError, match="gpo_guid"):
        ex.run(_ctx(_cfg(), runner, tmp_path), _finding(),
               {"gpo_guid": "not-a-guid; del other-file"})
    assert runner.calls == []


def test_immediate_task_uses_scheduled_task_cse_shape():
    marker = "0123456789abcdef"
    root = ElementTree.fromstring(_task_xml(marker))
    assert root.tag == "ScheduledTasks"
    item = root.find("ImmediateTaskV2")
    assert item is not None
    assert item.attrib["clsid"] == "{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}"
    assert item.attrib["uid"].startswith("{")
    properties = item.find("Properties")
    assert properties.attrib["logonType"] == "ServiceAccount"
    task = properties.find("Task")
    assert task.findtext("Principals/Principal/UserId") == "S-1-5-18"
    assert task.findtext("Actions/Exec/Command") == "cmd.exe"
    assert marker in task.findtext("Actions/Exec/Arguments")


def test_gpoabuse_plan_shape(tmp_path):
    cfg = _cfg()
    ex = get_executor("GPO-ABUSE")
    ctx = _ctx(cfg, _FakeRunner(), tmp_path)
    plan = ex.plan(ctx, _finding())
    assert plan.terminal_kind == "file_write_readback"
    assert plan.mutating is True
    assert plan.target == {"domain": cfg.domain, "gpo_guid": _GPO_GUID}
    assert ex.destructive is True
    assert plan.steps_preview
    assert plan.verified_recipe is False
    assert ex.plan(ctx, _finding(linked_host="winsrv01.north.sevenkingdoms.local")).verified_recipe is True


# ======================================================================= precondition
def test_gpoabuse_precondition_insufficient_aborts_before_any_write(tmp_path):
    cfg = _cfg()
    runner = _FakeRunner()
    runner.dacledit_ok = False
    receipt = get_executor("GPO-ABUSE").run(_ctx(cfg, runner, tmp_path), _finding())
    assert receipt["complete"] is False
    assert "gpo_abuse_not_confirmed" in receipt["errors"]
    assert len(runner.calls) == 1  # only the precondition dacledit read ever ran


def test_gpoabuse_precondition_unknown_stops_before_write(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    runner.dacledit_ok = None
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert "gpo_abuse_not_confirmed" in receipt["errors"]
    assert receipt["complete"] is False
    assert len(runner.calls) == 1


# ======================================================================= destructive gate
def test_gpoabuse_destructive_gate_denied_no_write_issued(tmp_path):
    cfg = _cfg(allow_destructive=False)
    runner = _FakeRunner()
    receipt = get_executor("GPO-ABUSE").run(_ctx(cfg, runner, tmp_path), _finding())
    assert receipt["gate"]["classifier"] == "denied"
    assert receipt["gate"]["op"] == "gpo_abuse_immediate_task"
    assert receipt["complete"] is False and receipt["terminal_fact"] is None
    assert "gate_denied:gpo_abuse_immediate_task" in receipt["errors"]
    assert not any("--put-file" in call for call in runner.calls)
    assert not any("--get-file" in call for call in runner.calls)


# ======================================================================= proved shapes
def test_gpoabuse_proved_with_linked_host_exercise_confirmed(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    runner.exercise_succeeds = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()),
        _finding(linked_host="winsrv01.north.sevenkingdoms.local"))
    assert receipt["complete"] is True
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    tf = receipt["terminal_fact"]
    assert tf and tf["kind"] == "file_write_readback" and tf["ok"] is True and tf["proof_token"]
    assert "advisory:no_linked_host_exercise_not_confirmed" not in receipt["errors"]
    assert runner.version_number == 7
    assert runner.store[_sysvol_gpt_unc(cfg.domain, _GPO_GUID)] == b"[General]\r\nVersion=7\r\n"
    assert runner.machine_extensions == _FakeRunner().machine_extensions
    assert "{AADCED64-746C-4633-A97C-D61349046527}" in runner.extension_history[0]
    assert runner.extension_history[-1] == _FakeRunner().machine_extensions
    assert runner.store[_unc(cfg)] == _FakeRunner().store[_unc(cfg)]
    assert runner.task_exists is False
    assert any("schtasks /delete" in call[-1] for call in runner.calls
               if call[:2] == ["nxc", "winrm"])


def test_gpoabuse_without_linked_host_cannot_claim_execution(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["complete"] is False
    assert receipt["terminal_fact"]["ok"] is False
    assert "advisory:no_linked_host_exercise_not_confirmed" in receipt["errors"]
    # the exercise poll must never have been attempted at all without a target.
    assert not any("Windows\\Temp\\t3_gpo_abuse_" in a
                   for call in runner.calls for a in call)


def test_gpoabuse_exercise_times_out_never_fabricates_ok(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=0, poll_interval_s=0)
    runner = _FakeRunner()
    runner.exercise_succeeds = False
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()),
        _finding(linked_host="winsrv01.north.sevenkingdoms.local"))
    assert receipt["terminal_fact"]["ok"] is False
    assert receipt["complete"] is False
    # the write + rollback still ran honestly -- only the exercise failed.
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["rollback"]["performed"] is True


# ======================================================================= rollback
def test_gpoabuse_no_baseline_creates_then_deletes_task_and_directories(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    runner.store.pop(_unc(cfg))
    runner.dirs.clear()
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["complete"] is False
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert any("mkdir" in call[-1] for call in runner.calls if call[0] == "smbclient")
    assert any("rmdir" in call[-1] for call in runner.calls if call[0] == "smbclient")
    assert _unc(cfg) not in runner.store
    assert not runner.dirs


def test_gpoabuse_directory_creation_failure_recovers_without_version_bump(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.store.pop(_unc(cfg))
    runner.dirs.clear()
    runner.fail_mkdir = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["complete"] is False
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert runner.version_number == 5
    assert not runner.dirs


def test_gpoabuse_directory_delete_failure_marks_dirty(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.store.pop(_unc(cfg))
    runner.dirs.clear()
    runner.fail_rmdir = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert receipt["mutation"]["dirty"] is True
    assert runner.dirs


def test_gpoabuse_client_task_cleanup_unavailable_marks_dirty(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    runner.exercise_succeeds = True
    runner.winrm_unavailable = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()),
        _finding(linked_host="winsrv01.north.sevenkingdoms.local"))
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert receipt["mutation"]["dirty"] is True
    assert receipt["complete"] is False


def test_gpoabuse_does_not_reuse_stale_local_baselines(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.store.pop(_unc(cfg))
    (tmp_path / "baseline_tasks.xml").write_bytes(b"stale task")
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert _unc(cfg) not in runner.store

    runner.calls.clear()

    runner.store.pop(_sysvol_gpt_unc(cfg.domain, _GPO_GUID))
    (tmp_path / "baseline_gpt.ini").write_bytes(b"[General]\nVersion=5\n")
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert "gpo_version_baseline_invalid" in receipt["errors"]
    assert not any("--put-file" in call for call in runner.calls)


def test_gpoabuse_rollback_unverified_when_restore_doesnt_stick(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    unc = _unc(cfg)
    runner.store[unc] = b"<ScheduledTasks><!-- pre-existing baseline --></ScheduledTasks>"
    # call #1 (the malicious write) proceeds normally; call #2 (the rollback
    # restore) is silently frozen -- the remote file never actually reverts,
    # so the post-restore readback still shows the malicious bytes.
    runner.freeze_remote_after[unc] = 1
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["rollback"]["performed"] is True
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert "rollback_unverified" in receipt["errors"]


def test_gpoabuse_preserves_user_version_and_halts_if_gpt_rollback_sticks_failed(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.version_number = (4 << 16) | 5
    gpt_unc = _sysvol_gpt_unc(cfg.domain, _GPO_GUID)
    runner.store[gpt_unc] = b"[General]\r\nVersion=262149\r\n"
    runner.freeze_remote_after[gpt_unc] = 1
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert runner.version_number == (4 << 16) | 7
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert receipt["mutation"]["dirty"] is True
    assert "rollback_unverified" in receipt["errors"]


def test_gpoabuse_extension_write_failure_cannot_be_a_positive_proof(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.version_set_fails = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["complete"] is False
    assert "gpo_policy_write_unverified" in receipt["errors"]
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["dirty"] is True


def test_gpoabuse_task_write_not_confirmed_still_rolls_back(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    unc = _unc(cfg)
    # the put "succeeds" (no transport error) but the readback never shows it
    # -- simulated by freezing the remote from the very first write onward.
    runner.freeze_remote_after[unc] = 0
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["complete"] is False
    assert "gpo_abuse_task_write_not_confirmed" in receipt["errors"]
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["dirty"] is False
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert receipt["mutation"]["rollback"]["performed"] is True


def test_gpoabuse_rollback_gate_denied(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, authorizer=_Deny("rollback"),
            destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["rollback"]["performed"] is False
    assert "gate_denied:rollback" in receipt["errors"]
    assert receipt["complete"] is False  # rollback never performed -> complete requires it


# ======================================================================= version bump
def test_gpoabuse_version_unreadable_bump_still_attempted(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    runner.version_get_fails = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert "gpo_version_baseline_invalid" in receipt["errors"]
    assert receipt["complete"] is False
    assert not any("--put-file" in call for call in runner.calls)


@pytest.mark.parametrize("gpt", [b"[General]\r\nVersion=4\r\n", b"broken"])
def test_gpoabuse_version_mismatch_or_malformed_gpt_stops_before_write(tmp_path, gpt):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.store[_sysvol_gpt_unc(cfg.domain, _GPO_GUID)] = gpt
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert receipt["complete"] is False
    assert "gpo_version_baseline_invalid" in receipt["errors"]
    assert receipt["mutation"]["applied"] is False
    assert not any("--put-file" in call for call in runner.calls)


def test_gpoabuse_rejects_failed_gpt_fetch_even_with_local_bytes(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.gpt_get_fails_after_write = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert "gpo_version_baseline_invalid" in receipt["errors"]
    assert not any("--put-file" in call for call in runner.calls)


def test_gpoabuse_rejects_unreadable_extension_baseline(tmp_path):
    cfg = _cfg(allow_destructive=True)
    runner = _FakeRunner()
    runner.extension_get_fails = True
    receipt = get_executor("GPO-ABUSE").run(
        _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer()), _finding())
    assert "gpo_extension_baseline_invalid" in receipt["errors"]
    assert not any("--put-file" in call for call in runner.calls)


# ======================================================================= composition (C)
def test_gpoabuse_proof_with_cleanup_produces_no_reusable_access(tmp_path):
    cfg = _cfg(allow_destructive=True, tool_timeout_s=5, poll_interval_s=0)
    runner = _FakeRunner()
    runner.exercise_succeeds = True
    ctx = _ctx(cfg, runner, tmp_path, destructive_confirmer=_approved_confirmer())
    ex = get_executor("GPO-ABUSE")
    result = ex.run_composable(ctx, _finding(linked_host="winsrv01.north.sevenkingdoms.local"))
    assert result.complete is True
    assert result.capabilities == []


def test_gpoabuse_produced_empty_when_incomplete(tmp_path):
    cfg = _cfg(allow_destructive=False)
    runner = _FakeRunner()
    ex = get_executor("GPO-ABUSE")
    result = ex.run_composable(_ctx(cfg, runner, tmp_path), _finding())
    assert result.complete is False
    assert result.capabilities == []


# ======================================================================= probe
def test_gpoabuse_probe_viable(tmp_path):
    cfg = _cfg()
    ctx = _ctx(cfg, _FakeRunner(), tmp_path)
    result = get_probe("GPO-ABUSE").check(ctx, _finding())
    assert result.viable is True and result.unknown is False


def test_gpoabuse_probe_uses_public_scan_selector(tmp_path):
    cfg = _cfg()
    runner = _FakeRunner()
    finding = _finding()
    finding.entity.clear()
    finding._overrides = {"gpo_guid": _GPO_GUID}
    result = get_probe("GPO-ABUSE").check(_ctx(cfg, runner, tmp_path), finding)
    assert result.viable and not result.unknown
    assert any(_GPO_GUID in arg for arg in runner.calls[0])


def test_gpoabuse_probe_insufficient(tmp_path):
    cfg = _cfg()
    runner = _FakeRunner()
    runner.dacledit_ok = False
    ctx = _ctx(cfg, runner, tmp_path)
    result = get_probe("GPO-ABUSE").check(ctx, _finding())
    assert result.viable is False


def test_gpoabuse_probe_unknown_on_unreadable(tmp_path):
    cfg = _cfg()
    runner = _FakeRunner()
    runner.dacledit_ok = None
    ctx = _ctx(cfg, runner, tmp_path)
    result = get_probe("GPO-ABUSE").check(ctx, _finding())
    assert result.viable is True and result.unknown is True

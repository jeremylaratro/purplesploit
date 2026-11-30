"""ValidationExecutor registry: technique -> executor class.

Fully implemented (ALL eleven techniques): RBCD (``rbcd.py``), KERBEROAST + ASREP
(``roast.py``), LAPS (``laps.py``), CONSTRAINED-DELEG-PT (``constrained_deleg.py``),
OPENSHARES-WRITE (``openshares.py``), SHADOW-CREDS (``shadow_creds.py``), ADCS-ESC1
(``adcs_esc1.py``), and the listener trio COERCION (``coercion.py``), NTLM-RELAY
(``ntlm_relay.py``), UNCONSTRAINED-DELEG (``unconstrained_deleg.py``) on the
``ProcessManager`` chassis (``process_manager.py``, ADR-001). No stubs remain
(``stubs.py``'s ``STUB_EXECUTORS`` is empty). The orchestrator looks executors up
here by the technique the finding mapper attached.
"""
from __future__ import annotations

from typing import Optional

from .base import (ValidationExecutor, ExecutorContext, CommandRunner,
                   SubprocessRunner, AuthorizationProvider, AuthorizedLabProvider,
                   ValidationPlan, StepRecord, RunResult, StubNotImplemented,
                   redact_argv, ToolAttempt, first_successful,
                   ProcessManager, SubprocessProcessManager, ProcHandle,
                   poll_for_capture,
                   DestructiveConfirmationProvider, InteractiveDestructiveConfirmer,
                   NonInteractiveDestructiveConfirmer)
from .rbcd import RBCDExecutor
from .roast import KerberoastExecutor, ASREPExecutor
from .laps import LAPSExecutor
from .constrained_deleg import ConstrainedDelegExecutor
from .openshares import OpenSharesExecutor
from .shadow_creds import ShadowCredsExecutor
from .adcs_esc1 import ADCSESC1Executor
from .adcs_esc2 import ADCSESC2Executor
from .adcs_esc3 import ADCSESC3Executor
from .adcs_esc6 import ADCSESC6Executor
from .adcs_esc4 import ADCSESC4Executor
from .adcs_esc5 import ADCSESC5Executor
from .adcs_esc5_ca_computer import ADCSESC5CAComputerExecutor
from .adcs_esc7 import ADCSESC7Executor
from .adcs_esc7_pending import ADCSESC7PendingExecutor
from .adcs_esc7_officer import ADCSESC7OfficerExecutor
from .adcs_weak_mapping import ADCSESC9Executor, ADCSESC16Executor
from .adcs_esc9_rewrite import ADCSESC9AccountRewriteExecutor
from .adcs_esc10 import ADCSESC10Executor
from .adcs_esc10_rewrite import ADCSESC10AccountRewriteExecutor
from .adcs_esc15 import ADCSESC15Executor
from .adcs_esc15_client_auth import ADCSESC15ClientAuthExecutor
from .adcs_esc13 import ADCSESC13Executor
from .coercion import CoercionExecutor
from .ntlm_relay import NTLMRelayExecutor
from .unconstrained_deleg import UnconstrainedDelegExecutor
from .esc8 import ESC8Executor
from .esc11 import ESC11Executor
from .certifried import CertifriedExecutor
from .dcsync import DCSyncExecutor
from .dpapi_backup_key import DPAPIBackupKeyExecutor
from .ntds_dump import NTDSDumpExecutor
from .write_dacl import WriteDaclExecutor
from .write_owner import WriteOwnerExecutor
from .add_member import AddMemberExecutor
from .targeted_kerberoast import TargetedKerberoastExecutor
from .force_change_password import ForceChangePasswordExecutor
from .generic_all import GenericAllExecutor
from .gpo_abuse import GpoAbuseExecutor
from .golden_ticket import GoldenTicketExecutor
from .golden_cert import GoldenCertExecutor
from .silver_ticket import SilverTicketExecutor
from .diamond_ticket import DiamondTicketExecutor
from .sapphire_ticket import SapphireTicketExecutor
from .share_loot import ShareLootExecutor
from .bronze_bit import BronzeBitExecutor
from .s4u2self import S4U2SelfExecutor
from .signing_relay import SigningRelayExecutor
from .gmsa_read import GMSAReadExecutor
from .sam_dump import SAMDumpExecutor
from .lsa_dump import LSADumpExecutor
from .pass_the_hash import PassTheHashExecutor
from .password_spray import PasswordSprayExecutor
from .timeroast import TimeRoastExecutor
from .onhost_search import OnHostSearchExecutor
from .ca_key_backup import CAKeyBackupExecutor
from .adcs_esc14 import ADCSESC14Executor
from .adcs_esc14_email import ADCSESC14EmailExecutor
from .adcs_esc14_subject import ADCSESC14IssuerSubjectExecutor, ADCSESC14SubjectOnlyExecutor
from .adcs_esc14_user_subject import (
    ADCSESC14UserIssuerSubjectExecutor, ADCSESC14UserSubjectOnlyExecutor,
)
from .stubs import STUB_EXECUTORS

# Full executors win over any stub key of the same technique.
_FULL: tuple[type[ValidationExecutor], ...] = (
    RBCDExecutor, KerberoastExecutor, ASREPExecutor, LAPSExecutor,
    ConstrainedDelegExecutor, OpenSharesExecutor, ShadowCredsExecutor,
    ADCSESC1Executor, CoercionExecutor, NTLMRelayExecutor, UnconstrainedDelegExecutor,
    # ADCS T2 A1 -- template requests (recipe-known; not yet lab-proven).
    ADCSESC2Executor, ADCSESC3Executor, ADCSESC6Executor,
    # ADCS T2 A2 -- template and CA changes (recipe-known; not yet lab-proven).
    ADCSESC4Executor, ADCSESC5Executor, ADCSESC5CAComputerExecutor,
    ADCSESC7Executor, ADCSESC7PendingExecutor,
    ADCSESC7OfficerExecutor,
    ADCSESC9Executor, ADCSESC9AccountRewriteExecutor, ADCSESC16Executor,
    ADCSESC10Executor, ADCSESC10AccountRewriteExecutor,
    ADCSESC13Executor, ADCSESC15Executor,
    ADCSESC15ClientAuthExecutor,
    # N1 -- ADCS relay fronts + the reusable DCSync terminal (b1).
    ESC8Executor, ESC11Executor, CertifriedExecutor, DCSyncExecutor,
    DPAPIBackupKeyExecutor, NTDSDumpExecutor,
    # T3 -- ACL / object-takeover edges. All 7 now real (GPO-ABUSE built last,
    # per the plan's own implementation order -- it was the most UNVERIFIED).
    WriteDaclExecutor, WriteOwnerExecutor, AddMemberExecutor,
    TargetedKerberoastExecutor, ForceChangePasswordExecutor, GenericAllExecutor,
    GpoAbuseExecutor,
    # T4 -- Kerberos ticket forging. Reuse the DCSync KRBTGT output; S_PERSISTENCE
    # terminal (Silver is service-scoped). Non-mutating (offline forge + reauth).
    GoldenTicketExecutor, GoldenCertExecutor, SilverTicketExecutor, DiamondTicketExecutor, SapphireTicketExecutor,
    # SHARELOOT S1 -- read-only SMB share discovery + crawl (first joint Win/Linux module).
    ShareLootExecutor,
    # T6 -- delegation extras. BRONZE-BIT (CVE-2020-17049; classifies exploited/kdc_patched)
    # + S4U2SELF (self-ticket -> local admin). Both reuse the getST S4U machinery.
    BronzeBitExecutor, S4U2SelfExecutor,
    # SIGNING-RELAY -- SMB/LDAP signing-posture + relay/reflection exposure (CVE-2025-33073 /
    # -54918 surface). Read-only detection of where signing is not enforced (relayable).
    SigningRelayExecutor,
    GMSAReadExecutor,
    SAMDumpExecutor,
    LSADumpExecutor,
    PassTheHashExecutor,
    PasswordSprayExecutor,
    TimeRoastExecutor,
    OnHostSearchExecutor,
    CAKeyBackupExecutor,
    ADCSESC14Executor, ADCSESC14EmailExecutor,
    ADCSESC14IssuerSubjectExecutor, ADCSESC14SubjectOnlyExecutor,
    ADCSESC14UserIssuerSubjectExecutor, ADCSESC14UserSubjectOnlyExecutor,
)

# Technique -> executor class.
REGISTRY: dict[str, type[ValidationExecutor]] = {
    **STUB_EXECUTORS, **{cls.technique: cls for cls in _FULL},
}

# Techniques whose recipe is fully wired end-to-end (not a stub).
IMPLEMENTED: frozenset[str] = frozenset(cls.technique for cls in _FULL)


def get_executor(technique: Optional[str]) -> Optional[ValidationExecutor]:
    """Instantiate the executor for ``technique``, or ``None`` if unregistered."""
    cls = REGISTRY.get(technique or "")
    return cls() if cls is not None else None


def is_implemented(technique: Optional[str]) -> bool:
    return technique in IMPLEMENTED


__all__ = [
    "ValidationExecutor", "ExecutorContext", "CommandRunner", "SubprocessRunner",
    "AuthorizationProvider", "AuthorizedLabProvider", "ValidationPlan", "StepRecord",
    "RunResult", "StubNotImplemented", "redact_argv", "ToolAttempt", "first_successful",
    "ProcessManager", "SubprocessProcessManager", "ProcHandle", "poll_for_capture",
    "DestructiveConfirmationProvider", "InteractiveDestructiveConfirmer",
    "NonInteractiveDestructiveConfirmer",
    "RBCDExecutor",
    "KerberoastExecutor", "ASREPExecutor", "LAPSExecutor",
    "ConstrainedDelegExecutor", "OpenSharesExecutor", "ShadowCredsExecutor",
    "ADCSESC1Executor", "ADCSESC2Executor", "ADCSESC3Executor", "ADCSESC6Executor",
    "ADCSESC4Executor", "ADCSESC5Executor", "ADCSESC5CAComputerExecutor",
    "ADCSESC7Executor", "ADCSESC7PendingExecutor",
    "ADCSESC9Executor", "ADCSESC9AccountRewriteExecutor", "ADCSESC16Executor",
    "ADCSESC10Executor", "ADCSESC10AccountRewriteExecutor",
    "ADCSESC13Executor", "ADCSESC15Executor",
    "ADCSESC15ClientAuthExecutor",
    "CoercionExecutor", "NTLMRelayExecutor",
    "UnconstrainedDelegExecutor",
    "ESC8Executor", "ESC11Executor", "CertifriedExecutor", "DCSyncExecutor",
    "DPAPIBackupKeyExecutor",
    "NTDSDumpExecutor",
    "GenericAllExecutor", "WriteDaclExecutor", "WriteOwnerExecutor",
    "GoldenCertExecutor",
    "AddMemberExecutor", "ForceChangePasswordExecutor",
    "TargetedKerberoastExecutor", "GpoAbuseExecutor",
    "REGISTRY", "IMPLEMENTED", "get_executor", "is_implemented",
    "GMSAReadExecutor",
    "SAMDumpExecutor",
    "LSADumpExecutor",
    "TimeRoastExecutor",
    "CAKeyBackupExecutor",
    "ADCSESC14Executor",
    "ADCSESC14EmailExecutor",
    "ADCSESC14IssuerSubjectExecutor", "ADCSESC14SubjectOnlyExecutor",
    "ADCSESC14UserIssuerSubjectExecutor", "ADCSESC14UserSubjectOnlyExecutor",
]

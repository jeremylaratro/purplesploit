"""Operator playbook generator (01DEC2026): the command book is accurate by
construction -- every emitted ``run <TECH>`` is a real technique, every ``--target``
hint is driven by the authoritative ``inputs.TARGET_PARAM`` map (not a hand copy),
mutating techniques carry the destructive-confirm flags, section numbering is
sequential, and the engagement secret is substituted (so the book is sensitive)."""
import argparse
import re

import pytest

from purplesploit.validation import playbook
from purplesploit.validation.inputs import TARGET_PARAM


def _args(**kw):
    base = dict(domain="essos.local", dc_ip="192.168.56.12", user="daenerys.targaryen",
                password="S3cr3t!", hash=None, dns_server="192.168.56.12",
                as_cred=None, output_dir="/srv/loot/essos", output_file=None,
                interactive=False)
    base.update(kw)
    return argparse.Namespace(**base)


IOC25 = {
    "SHARE-LOOT", "PASSWORD-SPRAY", "ASREP", "KERBEROAST", "TARGETED-KERBEROAST",
    "PASS-THE-HASH", "SAM-DUMP", "LSA-DUMP", "NTDS-DUMP", "GMSA-READ", "LAPS",
    "GENERIC-ALL", "FORCE-CHANGE-PASSWORD", "ADD-MEMBER", "WRITE-DACL", "GPO-ABUSE",
    "SHADOW-CREDS", "RBCD", "CONSTRAINED-DELEG-PT", "UNCONSTRAINED-DELEG",
    "ADCS-ESC1", "ADCS-ESC4", "ESC8", "NTLM-RELAY", "DCSYNC",
}


def test_all_ioc25_techniques_emitted_and_catalog_names_are_real():
    book = playbook.render(_args())
    emitted = set(re.findall(r"validate run ([A-Z0-9\-]+) ", book))
    assert IOC25 <= emitted, f"missing: {IOC25 - emitted}"
    # Every technique the catalog names must be a real contract technique.
    catalog_names = {t.name for _phase, techs in playbook.CATALOG for t in techs}
    assert catalog_names <= set(TARGET_PARAM), catalog_names - set(TARGET_PARAM)


def test_target_hint_is_driven_by_live_target_param():
    # The generator must use the imported contract map, not drift from it.
    assert playbook.TARGET_PARAM == dict(TARGET_PARAM)
    # DCSYNC's target is dc_host; the rendered DCSYNC line must annotate that.
    book = playbook.render(_args())
    m = re.search(r"### DCSYNC .*?\n```\n(.*?)\n```\n> (.*)", book, re.S)
    assert m, "DCSYNC block not found"
    assert "--target <DC_FQDN_OR_IP>" in m.group(1)
    assert "= dc_host" in m.group(2)


def test_frozen_fallback_matches_live_contract_for_ioc25():
    # The doc-build fallback must not disagree with the live map on any IOC25 row.
    for tech in IOC25:
        assert playbook._FROZEN_TARGET_PARAM[tech] == TARGET_PARAM[tech], tech


@pytest.mark.parametrize("tech", sorted(IOC25))
def test_mutating_techniques_carry_destructive_flags(tech):
    mutating = {t.name: t.mutating for _p, techs in playbook.CATALOG for t in techs}
    if not mutating.get(tech):
        return
    book = playbook.render(_args())
    block = re.search(rf"### {re.escape(tech)} .*?\n```\n(.*?)\n```", book, re.S)
    assert block, f"{tech} block missing"
    assert "--allow-destructive --yes" in block.group(1)


def test_secret_is_substituted_and_shell_quoted():
    book = playbook.render(_args(password="has space!"))
    assert "'has space!'" in book            # shlex-quoted so copy-paste is safe
    book_h = playbook.render(_args(password=None, hash=":deadbeef"))
    assert "--hash :deadbeef" in book_h
    assert "--password" not in re.search(r"### KERBEROAST.*?```\n(.*?)\n```", book_h, re.S).group(1)


def test_section_numbering_is_sequential_and_unique():
    book = playbook.render(_args())
    nums = [int(m) for m in re.findall(r"^## (\d+)\.", book, re.M)]
    assert nums == sorted(nums), nums
    assert len(nums) == len(set(nums)), f"duplicate section number: {nums}"


def test_share_loot_has_smb_and_nfs_variants():
    book = playbook.render(_args())
    assert "--share-protocol smb" in book
    assert "--share-protocol nfs" in book
    assert "--share-access-mode mount" in book

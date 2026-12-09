"""The pair inventory covers the whole registry without fabricating compatibility."""
from pathlib import Path

from purplesploit.validation.executors import IMPLEMENTED
from purplesploit.validation.handoff_inventory import inventory, ioc25_reviewed_pairs


def test_every_ordered_pair_is_accounted_for_without_proof_inflation():
    report = inventory()
    names = set(IMPLEMENTED)
    pairs = report["pairs"]
    assert report["summary"]["techniques"] == len(names)
    assert report["summary"]["ordered_pairs"] == len(names) ** 2
    assert {(pair["source"], pair["successor"]) for pair in pairs} == {
        (source, successor) for source in names for successor in names}
    assert {pair["status"] for pair in pairs} <= {"candidate", "unestablished"}
    assert report["summary"]["candidates"] + report["summary"]["unestablished"] == len(pairs)
    assert all(row["probe_registered"] for row in report["techniques"].values())


def test_known_handoff_shapes_remain_candidates_until_target_and_proof_review():
    pairs = {(row["source"], row["successor"]): row for row in inventory()["pairs"]}
    share_to_dcsync = pairs["SHARE-LOOT", "DCSYNC"]
    assert share_to_dcsync["status"] == "candidate"
    assert "credential_rescan_candidate" in share_to_dcsync["signals"]
    assert not share_to_dcsync["shared_states"]

    standalone = pairs["SIGNING-RELAY", "SHARE-LOOT"]
    assert standalone["status"] == "unestablished"

    retained = pairs["ADCS-ESC13", "SHARE-LOOT"]
    assert retained["status"] == "unestablished"
    assert "conditional_identity_gain_requires_review" in retained["signals"]

    dynamic = pairs["CA-KEY-BACKUP", "GOLDEN-CERT"]
    assert dynamic["status"] == "candidate"
    assert "credential_rescan_candidate" in dynamic["signals"]
    assert "dynamic_state_requires_finding" in dynamic["signals"]


def test_ioc25_review_accounts_for_every_pair_without_promoting_candidates():
    report = ioc25_reviewed_pairs()
    names = set(report["techniques"])
    assert len(names) == 25
    assert len(report["pairs"]) == 25 ** 2
    assert {(row["source"], row["successor"]) for row in report["pairs"]} == {
        (source, successor) for source in names for successor in names}
    assert report["summary"] == {"ordered_pairs": 625, "compatible": 19,
                                 "incompatible": 25, "unknown": 581}
    pairs = {(row["source"], row["successor"]): row for row in report["pairs"]}
    assert pairs["UNCONSTRAINED-DELEG", "PASS-THE-HASH"]["status"] == "compatible"
    assert pairs["PASS-THE-HASH", "LSA-DUMP"]["status"] == "compatible"
    assert pairs["PASS-THE-HASH", "SAM-DUMP"]["status"] == "compatible"
    assert pairs["SAM-DUMP", "LSA-DUMP"]["status"] == "compatible"
    assert pairs["LSA-DUMP", "GMSA-READ"]["status"] == "compatible"
    assert pairs["GENERIC-ALL", "GENERIC-ALL"]["status"] == "compatible"
    assert pairs["SHADOW-CREDS", "GENERIC-ALL"]["status"] == "compatible"
    assert pairs["ADCS-ESC1", "PASS-THE-HASH"]["status"] == "compatible"
    assert pairs["ADCS-ESC4", "DCSYNC"]["status"] == "compatible"
    assert pairs["NTLM-RELAY", "PASS-THE-HASH"]["status"] == "compatible"
    assert pairs["GPO-ABUSE", "DCSYNC"] == {
        "source": "GPO-ABUSE", "successor": "DCSYNC", "status": "incompatible",
        "basis": "terminal_no_typed_product"}
    assert pairs["LAPS", "DCSYNC"]["status"] == "unknown"
    project = Path(__file__).resolve().parents[4]
    for row in report["pairs"]:
        if row["status"] == "compatible":
            evidence = row["evidence"]
            if evidence.startswith("https://"):
                assert evidence.startswith(
                    "https://github.com/jeremylaratro/ad-lab-harness/blob/")
            else:
                assert (project / evidence).is_file()

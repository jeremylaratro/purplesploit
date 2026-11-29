"""The pair inventory covers the whole registry without fabricating compatibility."""
from purplesploit.validation.executors import IMPLEMENTED
from purplesploit.validation.handoff_inventory import inventory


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
    assert dynamic["status"] == "unestablished"
    assert "dynamic_state_requires_finding" in dynamic["signals"]

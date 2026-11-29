"""Tests for the OCD AD mind-map capability registry."""
import json
import hashlib
from pathlib import Path

import pytest

from purplesploit.capabilities import ocd


def test_registry_has_17_categories():
    doc = ocd.load_registry()
    assert len(doc["categories"]) == 17


def test_all_statuses_valid():
    for c in ocd.categories():
        assert c.module_status in ocd.STATUSES
        assert c.subjects  # every category names its subjects


def test_backing_modules_all_resolve():
    # The registry must not claim a backing module that does not exist on disk.
    assert ocd.validate_backing_modules() == []


def test_coverage_report_runs():
    report = ocd.coverage_report()
    assert "capability coverage" in report
    assert "crack_hash" in report
    assert "Subject audit:" in report
    assert "Item audit:" in report


def test_item_index_matches_every_pinned_taxonomy_item():
    source = Path(__file__).resolve().parents[4] / "docs/research/data/ocd-ad-mindmap-2025.03.taxonomy.json"
    raw = source.read_bytes()
    taxonomy = json.loads(raw)
    index = json.loads(ocd._ITEM_INDEX_PATH.read_text(encoding="utf-8"))
    expected = [
        (f"{category}/{subject_index}/{item_index}", category, subject["title"],
         item["d"], item["cmd"], item["t"])
        for category, group in taxonomy["categories"].items() if category != "authors"
        for subject_index, subject in enumerate(group["subjects"])
        for item_index, item in enumerate(subject["items"])
    ]
    actual = [(item["id"], item["category"], item["subject"], item["depth"],
               item["command"], item["text"]) for item in index["items"]]
    assert index["source_sha256"] == hashlib.sha256(raw).hexdigest()
    assert actual == expected
    assert len(actual) == 707


def test_item_claims_are_exact_and_unmapped_items_stay_visible():
    rows = ocd.item_coverage()
    assert len(rows) == 707
    by_id = {row.id: row for row in rows}
    assert by_id["acl/0/2"].executors == ("DCSYNC",)
    assert by_id["acl/0/2"].recipe_verified
    assert by_id["no_creds/2/0"].modules == ("recon/dns",)
    assert not by_id["no_creds/2/0"].recipe_verified
    assert by_id["adcs/0/2"].modules == ("validation/adcs_inventory",)
    assert by_id["adcs/0/2"].module_scope == "IMPLEMENTED"
    assert by_id["low_access/3/0"].module_scope == "PARTIAL"
    assert by_id["low_access/3/0"].executors == ("HOST-FILE-SEARCH",)
    assert by_id["low_access/3/0"].recipe_verified
    assert "OCD items: 707 total" in ocd.item_report()


def test_validation_module_ref_resolves_without_directory_escape():
    assert ocd._module_file("validation/adcs_inventory").is_file()
    assert not ocd._module_file("validation/../../capabilities/ocd").is_file()


def test_item_claims_reject_unknown_duplicate_and_stale_refs(tmp_path):
    path = tmp_path / "claims.json"
    claim = {"id": "no_creds/2/0", "scope": "IMPLEMENTED", "modules": ["recon/dns"]}
    def write(claims):
        path.write_text(json.dumps({"schema": "ocd-item-coverage/1", "claims": claims}))
    write([{**claim, "id": "no_creds/999/0"}])
    with pytest.raises(ValueError, match="unknown or duplicate item"):
        ocd.item_coverage(path)
    write([claim, claim])
    with pytest.raises(ValueError, match="unknown or duplicate item"):
        ocd.item_coverage(path)
    write([{**claim, "modules": ["recon/not_a_module"]}])
    with pytest.raises(ValueError, match="missing refs"):
        ocd.item_coverage(path)


def test_subject_audit_matches_source_taxonomy():
    source = Path(__file__).resolve().parents[4] / "docs/research/data/ocd-ad-mindmap-2025.03.taxonomy.json"
    taxonomy = json.loads(source.read_text())
    expected = {(key, subject["title"])
                for key, category in taxonomy["categories"].items() if key != "authors"
                for subject in category["subjects"]}
    rows = ocd.subject_coverage()
    assert len(rows) == len(expected) == 128
    assert {(row.category, row.subject) for row in rows} == expected
    assert sum(row.module_scope == "UNMAPPED" for row in rows) > 0
    assert "OCD subjects: 128 total" in ocd.subject_report()


def test_subject_audit_rejects_stale_executor_and_duplicate(tmp_path):
    claim = {"category": "valid_user", "subject": "ASREPRoast",
             "module_scope": "COMPLETE", "executors": ["NO-SUCH-EXECUTOR"]}
    path = tmp_path / "claims.json"
    path.write_text(json.dumps({"schema": "ocd-subject-coverage/1", "claims": [claim]}))
    with pytest.raises(ValueError, match="unimplemented executors"):
        ocd.subject_coverage(path)
    claim["executors"] = ["ASREP"]
    path.write_text(json.dumps({"schema": "ocd-subject-coverage/1",
                                "claims": [claim, claim]}))
    with pytest.raises(ValueError, match="duplicate subject"):
        ocd.subject_coverage(path)
    claim["executors"] = []
    claim["modules"] = ["recon/does_not_exist"]
    path.write_text(json.dumps({"schema": "ocd-subject-coverage/1", "claims": [claim]}))
    with pytest.raises(ValueError, match="absent modules"):
        ocd.subject_coverage(path)


def test_subject_recipe_verification_does_not_inflate_broad_scope():
    by_key = {(row.category, row.subject): row for row in ocd.subject_coverage()}
    certifried = by_key[("know_vuln_auth", "Certifried (CVE-2022-26923)")]
    assert certifried.module_scope == "PARTIAL"
    assert certifried.recipe_verified is False
    assert by_key[("adcs", "Misconfigured Certificate Authority")].module_scope == "PARTIAL"
    assert by_key[("no_creds", "Poisoning")].module_scope == "UNMAPPED"

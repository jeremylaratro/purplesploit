"""End-to-end tests for the ad-auto command."""
import json

from purplesploit.interop.ad_auto_cli import main


DOM = "S-1-5-21-77-88-99"
ALICE = f"{DOM}-1105"
DA = f"{DOM}-512"


def _bh_dir(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    users = {"meta": {"type": "users", "version": 5, "count": 1}, "data": [
        {"ObjectIdentifier": ALICE, "Properties": {"name": "ALICE@CORP.LOCAL"},
         "Aces": [{"PrincipalSID": ALICE, "PrincipalType": "User",
                   "RightName": "GenericAll"}]},
    ]}
    groups = {"meta": {"type": "groups", "version": 5, "count": 1}, "data": [
        {"ObjectIdentifier": DA,
         "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True},
         "Aces": [{"PrincipalSID": ALICE, "PrincipalType": "User",
                   "RightName": "GenericAll"}]},
    ]}
    (tmp_path / "corp_users.json").write_text(json.dumps(users), encoding="utf-8")
    (tmp_path / "corp_groups.json").write_text(json.dumps(groups), encoding="utf-8")
    return tmp_path


def test_ad_auto_writes_report_graph_and_paths_and_warns_without_owned(tmp_path, capsys):
    source = _bh_dir(tmp_path / "bloodhound")
    output = tmp_path / "out"

    assert main([str(source), "-o", str(output)]) == 0

    captured = capsys.readouterr()
    assert "no --owned given: analyzing from all principals" in captured.err
    report = output / "bloodhound-report.html"
    assert report.is_file()
    assert (output / "graph.json").is_file()
    assert (output / "paths.json").is_file()
    assert (output / "playbooks.json").is_file()
    paths = json.loads((output / "paths.json").read_text(encoding="utf-8"))
    assert paths["path_count"] >= 1
    assert "DOMAIN ADMINS@CORP.LOCAL" in report.read_text(encoding="utf-8")
    assert all(str(path) in captured.out for path in (report, output / "graph.json",
                                                      output / "paths.json"))


def test_ad_auto_with_owned_does_not_warn(tmp_path, capsys):
    source = _bh_dir(tmp_path / "bloodhound")
    output = tmp_path / "out"

    assert main([str(source), "--owned", ALICE, "-o", str(output)]) == 0

    assert "no --owned given" not in capsys.readouterr().err


def test_ad_auto_rejects_missing_source_cleanly(tmp_path, capsys):
    missing = tmp_path / "missing.zip"

    assert main([str(missing), "-o", str(tmp_path / "out")]) == 2

    assert "source does not exist" in capsys.readouterr().err


def test_ad_auto_rejects_malformed_archive_cleanly(tmp_path, capsys):
    malformed = tmp_path / "broken.zip"
    malformed.write_text("not a zip archive", encoding="utf-8")

    assert main([str(malformed), "-o", str(tmp_path / "out")]) == 2

    assert "ad-auto: error:" in capsys.readouterr().err


def test_unified_cli_dispatches_ad_auto(monkeypatch):
    from unittest.mock import Mock

    from purplesploit import cli

    delegated = Mock(return_value=7)
    monkeypatch.setattr("purplesploit.interop.ad_auto_cli.main", delegated)

    assert cli.main(["ad-auto", "dump.zip", "--json"]) == 7
    delegated.assert_called_once_with(["dump.zip", "--json"])

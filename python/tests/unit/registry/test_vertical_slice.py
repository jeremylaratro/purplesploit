"""VERTICAL SLICE: drive ONE module operation + ONE validation technique through
CLI + TUI + web surface drivers over the SAME registry, plus the aranum provider
spike. This is the empirical proof that the describe/prepare/submit lifecycle +
PreparedCapability fits both worlds and renders on every surface."""
from __future__ import annotations

import json

from purplesploit.registry import CapabilityRegistry
from purplesploit.registry.adapters import (ExecutorCapabilityAdapter,
                                             ModuleCapabilityAdapter,
                                             AranumEnumCapabilityAdapter)
from purplesploit.registry.drivers import (RegistryDriver, render_cli_list,
                                           render_cli_result, render_tui_rows,
                                           render_tui_result, render_web_catalog,
                                           render_web_result)
from purplesploit.validation.executors import REGISTRY as EXECUTORS

from ._helpers import (make_framework, make_runtime, make_validation_config,
                       ScriptedLapsRunner, SliceEnumModule)


def _slice_registry(fw):
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule,
                                         operation="scan"))
    reg.register(AranumEnumCapabilityAdapter())
    return reg


def test_same_registry_drives_all_three_surfaces(tmp_path):
    fw = make_framework(tmp_path)
    reg = _slice_registry(fw)
    driver = RegistryDriver(reg)

    # One runtime carries both worlds' handles.
    rt = make_runtime(framework=fw,
                      validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner())

    # --- CLI surface (text) ------------------------------------------------
    cli_listing = render_cli_list(driver)
    assert "validation/LAPS" in cli_listing
    assert "module/test/slice_enum#scan" in cli_listing
    cli_tech = driver.run("validation/LAPS", rt, {}, {"host": "dc01.lab.local"})
    cli_mod = driver.run("module/test/slice_enum#scan", rt, {"RHOST": "10.9.9.9"})
    cli_text = render_cli_result(cli_tech) + "\n" + render_cli_result(cli_mod)
    assert "complete" in cli_text and "success" in cli_text

    # --- TUI surface (structured rows) -------------------------------------
    rows = render_tui_rows(driver)
    row_ids = {r["id"] for r in rows}
    assert {"validation/LAPS", "module/test/slice_enum#scan"} <= row_ids
    tui_tech = render_tui_result(driver.run("validation/LAPS", rt, {},
                                            {"host": "dc01.lab.local"}))
    tui_mod = render_tui_result(driver.run("module/test/slice_enum#scan", rt,
                                           {"RHOST": "10.9.9.9"}))
    assert tui_tech["status"] == "complete"
    assert tui_mod["status"] == "success"

    # --- Web surface (JSON) ------------------------------------------------
    catalog = render_web_catalog(driver)
    assert json.dumps(catalog)  # fully JSON-serializable
    assert catalog["surfaces"]["technique"] >= 1
    web_tech = render_web_result(driver.run("validation/LAPS", rt, {},
                                            {"host": "dc01.lab.local"}))
    web_mod = render_web_result(driver.run("module/test/slice_enum#scan", rt,
                                           {"RHOST": "10.9.9.9"}))
    assert json.dumps(web_tech) and json.dumps(web_mod)

    # Parity: the SAME capability id and status on every surface.
    assert cli_tech.capability_id == tui_tech["capability_id"] == web_tech["capability_id"]
    assert tui_tech["status"] == web_tech["status"] == "complete"
    assert tui_mod["status"] == web_mod["status"] == "success"


def test_bound_schema_renders_as_a_form_on_any_surface(tmp_path):
    fw = make_framework(tmp_path)
    reg = _slice_registry(fw)
    driver = RegistryDriver(reg)
    rt = make_runtime(framework=fw,
                      validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner())
    form = driver.form("validation/LAPS", rt, {"host": "dc01.lab.local"})
    assert {p["name"] for p in form["params"]} == {"target_host", "computer_name", "local_admin"}
    assert form["defaults"]["computer_name"] == "dc01"
    assert json.dumps(form)  # a web form can serialize it directly

    mform = driver.form("module/test/slice_enum#scan", rt)
    assert {p["name"] for p in mform["params"]} == {"RHOST", "PORTS"}
    assert "RHOST" in mform["required"]


def test_aranum_provider_spike_contract(tmp_path):
    reg = CapabilityRegistry()
    reg.register(AranumEnumCapabilityAdapter())

    captured = {}

    def fake_aranum(argv):
        captured["argv"] = argv
        return {"findings_path": str(tmp_path / "enum" / "findings.json"),
                "summary": "2 hosts, 5 findings"}

    rt = make_runtime(aranum_runner=fake_aranum)
    spec = reg.describe("aranum/network-enum")
    assert spec.surface_kind == "aranum"

    prepared = reg.prepare("aranum/network-enum", rt,
                           {"nmap_input": str(tmp_path / "scan.xml"),
                            "output_dir": str(tmp_path)},
                           {"domain": "lab.local", "dc_ip": "10.0.0.1",
                            "username": "svc", "password": "ArAnUmP@ss"})
    # bound schema exposes the enum params with seeded defaults; the SECRET
    # password is never a public default (BLOCKER-1).
    assert prepared.defaults()["domain"] == "lab.local"
    assert prepared.defaults()["password"] is None
    result = prepared.submit({})
    assert result.surface_kind == "aranum"
    assert result.status == "complete"
    # registry-owned findings reference is public; the password AND the runner's
    # own output stay out of the public envelope (BLOCKER-2).
    blob = json.dumps(result.to_dict())
    assert "findings.json" in blob
    assert "ArAnUmP@ss" not in blob
    assert "findings_path" not in blob      # runner-returned path not surfaced
    # the password IS in the private argv (the contract carries it privately)
    assert "ArAnUmP@ss" in str(result.private["argv"])
    assert captured["argv"][0:2] == ["aranum", "run"]

"""Deterministic data projections for three original declared NativeRead slots.

These functions do not execute a producer or grant execution authority. The caller
must capture and validate the selected original producer reports, owners and files.
The original repository consumers independently validate every emitted slot.
"""
from __future__ import annotations

import copy
import hashlib
import json


FALSE_FIELDS = (
    "whole_worker_release_qualified", "ordinary_mcp_worker_qualified",
    "subject_publication_authorized", "cold_qualified", "installed_worker_qualified",
    "release_or_recovery_qualified", "final_release_pair_qualified",
)
FAMILIES = ("request", "business", "store", "artifact", "carrier")
NATIVE = {
    "request": (18, "hepta.hia.current-native-read-request-development-build.v1",
                "declared-native-read-request-development-v1"),
    "business": (15, "hepta.hia.declared-native-business-development-build.v1",
                 "declared-native-read-business-development-v1"),
    "store": (49, "hepta.hia.declared-native-store-development-build.v1",
              "declared-native-read-store-development-v1"),
    "artifact": (4, "hepta.hia.declared-native-artifact-development-build.v1",
                 "declared-native-read-artifact-development-v1"),
    "carrier": (14, "hepta.hia.declared-native-carrier-development-build.v1",
                "declared-native-read-carrier-development-v1"),
    "collection": (13, "hepta.hia.declared-hiaset01-component.v1",
                   "declared-native-hiaset01-development-v1"),
    "launcher": (3, "hepta.hia.declared-native-launcher-development-build.v1",
                 "declared-retained-read-launcher-development-v1"),
}
INVENTORY_SCHEMA = "hepta.hia.current-native-read-component-inventory-inputs.v1"
INVENTORY_PROFILE = "declared-native-read-component-inventory-development-v1"
INSTALL_SCHEMA = "hepta.hia.current-native-read-set-install-development.v1"
INSTALL_PROFILE = "declared-native-read-set-install-development-v1"
CAPSULE_SCHEMA = "hepta.hia.declared-native-read-capsule-inputs.v1"
CAPSULE_PROFILE = "declared-native-read-capsule-development-v1"
CURRENT_FIELDS = ("core", "core_snapshot", "catalog", "retained_B3")
BASELINE_CAPSULE_FIELDS = (
    "authority_image", "launcher_platform", "role_names", "identity_domains",
    "integer_decimal_limit", "native_helpers_present", "catalog_path",
    "capsule_included_in_release_set", "python_installation_identity_used",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def pin(raw):
    require(type(raw) is bytes, "complete bytes required")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate input key")
        result[key] = value
    return result


def decode(raw):
    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite input")))
    require(type(value) is dict and wire(value) == raw, "complete canonical original object required")
    return value


def header(report, current, schema, profile):
    require(report.get("schema") == schema and report.get("profile") == profile
            and report.get("passed") is True and report.get("phase") == "completed"
            and report.get("source_after") is True and report.get("cleanup_errors") == []
            and type(report.get("complete_core_source_files")) is int
            and report["complete_core_source_files"] == current["core_files"]
            and report.get("complete_core_snapshot") == current["core_snapshot"]
            and report.get("core") == current["core"]
            and report.get("catalog") == current["catalog"]
            and all(report.get(k) is False for k in FALSE_FIELDS),
            "original producer completion or independent source differs")


def native_header(report, current, family):
    count, schema, profile = NATIVE[family]
    header(report, current, schema, profile)
    field = "native_compile_calls" if family == "collection" else "native_compile_or_pack_calls"
    require(type(report.get(field)) is int and report[field] == count
            and len(report.get("native_calls", [])) == count
            and report.get("mappings_closed") is True
            and report.get("retained_B3") == current["retained_B3"]
            and report.get("fresh_cold_campaign") is None,
            "original complete native producer differs")
    return count, schema, profile


def selector(value, parts):
    require(type(parts) is list and parts and all(type(p) is str for p in parts),
            "fixed original report selector required")
    for part in parts:
        require(type(value) is dict and part in value, "original result selector missing")
        value = value[part]
    return value


def bind_current(template, current, schema, profile):
    require(type(current) is dict and set(current) == {*CURRENT_FIELDS, "producer", "core_files"},
            "closed independent source selection required")
    value = copy.deepcopy(template)
    for key in CURRENT_FIELDS:
        value[key] = copy.deepcopy(current[key])
    value.update(schema=schema, profile=profile)
    require(all(value.get(k) is False for k in FALSE_FIELDS), "historical authority must remain false")
    return value


def inventory_inputs(template, current, report_bytes, physical, cost_image):
    require(set(report_bytes) == set(FAMILIES), "five complete original producers required")
    require(len(template["physical_files"]) == 26 and set(physical) == set(template["physical_files"])
            and len(template["role_names"]) == len(set(template["role_names"])) == 19
            and set(template["role_names"]) < set(physical), "closed original 26/19 inventory required")
    value = bind_current(template, current, INVENTORY_SCHEMA, INVENTORY_PROFILE)
    reports = {name: decode(raw) for name, raw in report_bytes.items()}
    for name, report in reports.items():
        count, schema, profile = native_header(report, current, name)
        value["components"][name] = {
            "native_compile_or_pack_calls": count, "schema": schema, "profile": profile,
            "producer": copy.deepcopy(current["producer"]), "report": pin(report_bytes[name]),
        }
    for family in ("request", "business"):
        names = {n for n, row in template["physical_files"].items() if row["component"] == family}
        require(set(reports[family].get("native_executables", {})) == names,
                "original executable role set differs")
    require(set(reports["store"].get("engine", {}).get("modules", {})) == {"0", "1", "2", "3"},
            "all four original Store companions required")
    for name, original in template["physical_files"].items():
        actual = pin(physical[name])
        require(0 < actual["bytes"] <= 8 << 20, "bounded complete physical member required")
        selected = selector(reports[original["component"]], original["report_selector"])
        require((type(selected) is str and selected == actual["sha256"])
                or (type(selected) is dict and {k: selected.get(k) for k in actual} == actual),
                "original producer selector and physical bytes differ: " + name)
        value["physical_files"][name] = {**original, **actual}
    old_flat = template["cost_flat"]
    require(old_flat["component"] == "store", "original cost component differs")
    calls = [c for c in reports["store"]["native_calls"] if c.get("case") == old_flat["report_case"]]
    require(len(calls) == 1 and calls[0].get("image") == pin(cost_image),
            "unique original Store cost image differs")
    value["cost_flat"] = {**old_flat, "image": pin(cost_image)}
    require(all(value.get(k) is False for k in (
        "historical_full_worker_authority_selected", "component_results_promoted",
        "launcher_included", "capsule_included")), "component authority changed")
    return value


def expected_inventory(inputs):
    return {"schema": "hepta.hia.current-native-read-physical-inventory.v1",
            "profile": inputs["profile"], "core": inputs["core"], "catalog": inputs["catalog"],
            "source_manifest": pin(wire(inputs)), "core_snapshot": inputs["core_snapshot"],
            "retained_B3": inputs["retained_B3"], "components": inputs["components"],
            "role_names": inputs["role_names"],
            "files": {name: {k: row[k] for k in ("bytes", "sha256", "mode", "kind", "component")}
                      for name, row in inputs["physical_files"].items()},
            "physical_files": 26, "native_target_entries": 0, "launcher_included": False,
            "capsule_included": False, "historical_full_worker_authority_selected": False,
            "component_results_promoted": False, **{key: False for key in FALSE_FIELDS}}


def read_set_inputs(template, current, inventory_raw, reports_raw, inventory_bytes,
                    launcher_bytes, collection_products, current_outer):
    inv = decode(inventory_raw)
    require(set(reports_raw) == {"inventory", "launcher", "collection"}, "three original producers required")
    require(inv["schema"] == INVENTORY_SCHEMA and inv["profile"] == INVENTORY_PROFILE
            and all(inv[k] == current[k] for k in CURRENT_FIELDS), "same-source inventory input required")
    reports = {name: decode(raw) for name, raw in reports_raw.items()}
    header(reports["inventory"], current, "hepta.hia.current-native-read-inventory-staging.v1", INVENTORY_PROFILE)
    for name in ("launcher", "collection"):
        native_header(reports[name], current, name)
    staged = reports["inventory"]
    require(staged.get("source_manifest") == pin(inventory_raw)
            and staged.get("components") == inv["components"]
            and staged.get("inventory") == pin(inventory_bytes)
            and staged.get("native_target_entries") == 0
            and staged.get("component_inputs_after") is True
            and staged.get("copied_outputs_after") is True,
            "actual zero-entry inventory capture differs")
    record = decode(inventory_bytes)
    require(record == expected_inventory(inv), "full original staged inventory projection differs")
    launcher = reports["launcher"]
    require({k: launcher.get("executable", {}).get(k) for k in ("bytes", "sha256")} == pin(launcher_bytes)
            and launcher.get("full_elf_and_compiled_authority_checked") is True
            and launcher.get("capsule_issued") is False and launcher.get("complete_role_set_loaded") is False,
            "actual baseline launcher construction differs")
    collection = reports["collection"]
    require(set(collection_products) == set(template["collection_products"]) == set(collection.get("products", {}))
            and len(collection_products) == 4, "four original collection products required")
    for name, raw in collection_products.items():
        row = collection["products"][name]
        require({k: row.get(k) for k in ("bytes", "sha256")} == pin(raw)
                and row.get("complete_elf_comparison") is True, "actual collection product differs")
    require(type(current_outer) is dict and set(current_outer) == {
        "after_ECHILD", "cleanup_seconds", "job_id", "report", "status", "wall_seconds"}
        and current_outer["after_ECHILD"] is True and current_outer["cleanup_seconds"] == 3
        and current_outer["wall_seconds"] == 150 and current_outer["status"] == "succeeded",
        "original completed 150/3 collection owner required")
    value = bind_current(template, current, INSTALL_SCHEMA + ".inputs", INSTALL_PROFILE)
    value["inventory_source_manifest"] = pin(inventory_raw)
    value["inventory"] = pin(inventory_bytes)
    value["role_names"] = list(inv["role_names"])
    value["physical_files"] = {
        name: {k: row[k] for k in ("bytes", "sha256", "mode", "kind")}
        for name, row in inv["physical_files"].items()
    }
    value["physical_files"]["hia-agent-read-launcher"] = {
        **pin(launcher_bytes), "mode": "0500", "kind": "ELF"}
    value["collection_products"] = {name: pin(raw) for name, raw in collection_products.items()}
    for name, report in reports.items():
        value["components"][name] = {
            **current["producer"], "profile": report["profile"], "schema": report["schema"],
            "report": pin(reports_raw[name]),
        }
    value["collection_current_outer_observer"] = copy.deepcopy(current_outer)
    require(value["collection_original_outer_observer"] == template["collection_original_outer_observer"],
            "original failed outer observation changed")
    require(value["budgets"] == {"wall_seconds": 20, "cleanup_seconds": 3, "CPU_seconds": 10,
        "address_bytes": 2 << 30, "output_bytes": 32 << 20}, "original installation budgets changed")
    return value


def capsule_inputs(template, retained, current, inventory_raw, read_set_raw,
                   installation_raw, collection, installed, authority, platform):
    inv, read_set, build = map(decode, (inventory_raw, read_set_raw, installation_raw))
    require(all(row[k] == current[k] for row in (inv, read_set) for k in CURRENT_FIELDS),
            "current capsule predecessor source differs")
    require(inv["schema"] == INVENTORY_SCHEMA and inv["profile"] == INVENTORY_PROFILE
            and read_set["schema"] == INSTALL_SCHEMA + ".inputs" and read_set["profile"] == INSTALL_PROFILE
            and read_set["inventory_source_manifest"] == pin(inventory_raw),
            "current capsule input binding differs")
    header(build, current, INSTALL_SCHEMA, INSTALL_PROFILE)
    require(build.get("source_manifest") == pin(read_set_raw)
            and build.get("collection") == pin(collection)
            and build.get("completed_native_operations") == 4
            and build.get("native_target_entries") == 4
            and len(build.get("native_calls", [])) == 4
            and all(row.get("passed") is True for row in build["native_calls"])
            and all(build.get(k) is True for k in ("installed_collection_byte_exact",
                "original_inputs_after", "copied_outputs_after", "installed_outputs_after")),
            "four actual original native installation operations required")
    require(set(installed) == set(read_set["physical_files"]) and len(installed) == 27,
            "complete original installed closure required")
    for name, raw in installed.items():
        require(pin(raw) == {k: read_set["physical_files"][name][k] for k in ("bytes", "sha256")},
                "complete installed member differs: " + name)
    require(pin(authority) == retained["authority_image"] and pin(platform) == retained["launcher_platform"],
            "original capsule authority or ABI bytes changed")
    value = bind_current(template, current, CAPSULE_SCHEMA, CAPSULE_PROFILE)
    for name in BASELINE_CAPSULE_FIELDS:
        require(template[name] == retained[name], "original capsule ABI relation changed")
    require(inv["role_names"] == read_set["role_names"] == retained["role_names"], "original role order differs")
    value["base_inventory"] = pin(inventory_raw)
    value["installation_inputs"] = pin(read_set_raw)
    value["installation_source"] = copy.deepcopy(current["producer"])
    value["components"] = copy.deepcopy(inv["components"])
    selected = read_set["components"]["launcher"]
    require({k: selected[k] for k in ("commit", "tree")} == current["producer"],
            "current launcher producer differs")
    value["components"]["launcher"] = {
        "native_compile_or_pack_calls": 3, "producer": copy.deepcopy(current["producer"]),
        **{k: selected[k] for k in ("profile", "schema", "report")},
    }
    value["physical_files"] = {
        name: {k: row[k] for k in ("bytes", "sha256", "mode", "kind", "component")}
        for name, row in inv["physical_files"].items()
    }
    value["physical_files"]["hia-agent-read-launcher"] = {
        **read_set["physical_files"]["hia-agent-read-launcher"], "component": "launcher"}
    require(value["retained_capsule_manifest"] == pin(wire(retained)), "original retained capsule bytes differ")
    require({n: {k: r[k] for k in ("bytes", "sha256", "mode", "kind")}
             for n, r in value["physical_files"].items()} == read_set["physical_files"],
            "capsule installation inventory differs")
    return value

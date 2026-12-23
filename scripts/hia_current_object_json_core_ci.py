#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Consume the seventh profile's original object/Core/JSON observations.

The sixth profile remains separate. These readers require its whole original
lineage before the two new bounded owners, three interruptions, fresh recovery,
ordinary Worker and real Rust MCP observations. Serialized observations grant
no mapping, execution, publication or compiler-correctness authority.
"""
from __future__ import annotations
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re

_spec = importlib.util.spec_from_file_location("hia_current_object_json_ci_sixth",
    Path(__file__).resolve().with_name("hia_current_object_compiler_ci.py"))
sixth = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sixth)
base = sixth.base
require, same, fields = sixth.require, sixth.same, sixth.fields
wire, digest, record, snapshot, pinned = sixth.wire, sixth.digest, sixth.record, sixth.snapshot, sixth.pinned
exact_int, checks, owner_record = sixth.exact_int, sixth.checks, sixth.owner_record
WORKER_PROFILE = "complete-object-regenerated-v9-native-json-core-object-development-v1"
PROFILE = "hia.complete-object-regenerated-native-json-core-compiler-linux-x86_64.v1"
BUILD_SCHEMA = "hepta.audit.complete-object-native-json-core-build.v1"
MANIFEST_SCHEMA = "hepta.audit.complete-object-native-json-core-installation.v1"
MANIFEST_NAME = "object-json-core-manifest.json"
BUILDER = "experiments/hia_compiler_object_closure/build_json_core_installation.py"
OBSERVER = "experiments/hia_compiler_object_closure/run_json_core_worker_qualification.py"
LIMIT = 1 << 20
COMPLETE_CORE_BYTES = 1170914
COMPLETE_CORE_SHA256 = "9f64aa36469582c5dd8671c5f54d63aee9cd5ce52025a2577914eeeef7b5539e"
TARGET = "x86_64-unknown-linux-gnu"
ROLES = {
    "core_admission": ("core-admission", "examples/hia_bootstrap/core_admission.hepta",
                       "hepta.hia.core-admission-native.v1"),
    "json_decode": ("json-decode", "examples/hia_bootstrap/json_decode.hepta",
                    "hepta.hia.json-decode-native.v1"),
    "json_canonical": ("json-canonical", "examples/hia_bootstrap/json_canonical.hepta",
                       "hepta.hia.json-canonical-native.v1")}
NATIVE_STAGES = {"core": ("core_admission",), "json": ("json_decode", "json_canonical")}
CALLS = {role: "object-compile-" + spec[0] for role, spec in ROLES.items()}
FILES = frozenset(("source-map.json", "core-helpers.json", "private-json-owners.json",
    *(prefix + suffix for prefix, _source, _schema in ROLES.values()
      for suffix in (".input.bin", ".image.bin", ".manifest.json")),
    *(stage + "-" + suffix + ".json" for stage in NATIVE_STAGES
      for suffix in ("request", "native", "owner", "build"))))
ROW_FIELDS = frozenset(("name", "core_u32", "C_status", "ABI", "source_sha256", "output_sha256",
    "workspace_sha256", "output_storage", "workspace_storage", "output_identity", "workspace_identity",
    "source_unchanged", "slots_unchanged", "guards_unchanged", "actual_backings_disjoint",
    "Core_result_zero_extended_u32", "image_sha256", "native_started_ns", "native_finished_ns"))
WORKER_CHECKS = sixth.NEW_WORKER_CHECKS | {
    "word uses the three actual object-compiled owners",
    "full compiler raw import verification and emission retain all five original JSON stages"}
MCP_CHECKS = sixth.MCP_CHECKS | {
    "real_mcp_ssh_discovery_binds_internal_native_core_helper",
    "real_mcp_ssh_discovery_binds_private_three_owner_JSON_composition",
    *(label + suffix for label in ("word", "complete", "word-fresh-refusals")
      for suffix in ("_actual_hia_core_verification_emission_and_encoding",
                     "_actual_private_json_import_verification_emission_and_encoding_binding"))}
STAGES = tuple(name for name in sixth.STAGES if name != "mcp") + (
    "json_core_source_controls", "core_interrupt", "core_interrupt_selection",
    "json_interrupt", "json_interrupt_selection", "prepared_interrupt", "prepared_interrupt_selection",
    "json_core_installation", "json_core_selection", "json_core_worker", "json_core_objects", "json_core_mcp")


def scope():
    return {"default_selected": False, "release_qualified": False, "execution_authority": False,
        "object_only_runtime": True, "compiler_origin": "ordinary-worker-complete-object",
        "primitive_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"],
        "complete_compiler_functions": 126, "complete_compiler_blocks": 1520,
        "complete_compiler_operations": 8057, "object_closure_native_calls": 34,
        "object_installation_native_calls": 3, "core_native_compile_calls": 1,
        "json_native_compile_calls": 2, "native_wall_seconds_per_stage": 20,
        "native_cpu_seconds_per_stage": 10, "native_address_bytes": 256 << 20,
        "native_stack_bytes": 8 << 20, "controller_wall_seconds": 180, "cleanup_seconds": 3,
        "raw_artifact_callers": ["agent_program", "agent_candidate_import"],
        "raw_bytes_limit": 8 << 20, "raw_nodes_limit": 262144, "edit_depth_limit": 128,
        "core_depth_limit": 64, "native_core_owners": 1, "private_json_owners": 2,
        "successful_raw_intake_completed_calls": {"json_decode": 3, "json_canonical": 1, "core_admission": 1},
        "json_environment_selectors": False, "output_kinds": ["object"], "codegen_kinds": ["canonical"],
        "public_resource_exports_enabled": False, "arbitrary_object_loading": False,
        "hosted_boundaries": ["RPC and metadata JSON", "bounded public dict snapshots",
            "UTF-8 and foreign integer materialization", "composite expansion", "VerifiedProgram custody",
            "scratch allocation", "process ownership", "publication", "worker journal"],
        "whole_worker_self_hosted": False, "all_input_refinement_proved": False,
        "retained_observation_restores_physical_custody": False, "operator_pin_is_correctness_proof": False}


def require_scope(value):
    require(same(value, scope()), "closed seventh object-only scope or original limits differ")


def read_child(path):
    """Reconsume the sixth installation, interruptions, full Worker and lineage."""
    value, pin = record(path, 8 << 20)
    require(value.get("schema") == "hepta.runtime.current-object-compiler-object-selection.v1",
            "whole fresh sixth object selection required")
    current = sixth.select_objects(value["manifest_selection"]["path"], Path(value["worker_report"]["path"]).parent)
    require(same(value, current), "sixth original object selection changed")
    selected, selected_pin = sixth.read_manifest(value["manifest_selection"]["path"])
    closure, closure_pin = sixth.read_closure(selected["closure_selection"]["path"])
    return {"objects": value, "selection": pin, "installation": selected,
            "installation_selection": selected_pin, "closure": closure, "closure_selection": closure_pin}


def prepared_wire(value):
    """Match the original HIA installation writer; Core/RPC wire stays compact."""
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def owner_interval(request, captured, *, earliest=0, latest=None):
    """Use retained exit observation and completed cleanup, not invented clocks."""
    pid = captured.get("qualification_pid")
    events, cleanup = captured.get("events"), captured.get("cleanup")
    require(type(pid) is int and pid > 0 and type(events) is list and type(cleanup) is dict,
            "original owner terminal timing observations required")
    exits = [event for event in events if type(event) is dict
             and event.get("kind") == "qualification_exit_observed" and type(event.get("pid")) is int
             and event["pid"] == pid]
    require(len(exits) == 1 and type(exits[0].get("monotonic_ns")) is int
            and type(cleanup.get("started_ns")) is int and type(cleanup.get("elapsed_ns")) is int
            and cleanup["elapsed_ns"] >= 0 and type(earliest) is int
            and (latest is None or type(latest) is int),
            "complete nonboolean original owner clocks required")
    observed_exit = exits[0]["monotonic_ns"]
    settled = cleanup["started_ns"] + cleanup["elapsed_ns"]
    require(type(request.get("started_ns")) is int and type(request.get("deadline_ns")) is int
            and earliest <= request["started_ns"] <= observed_exit < request["deadline_ns"]
            and observed_exit <= cleanup["started_ns"] <= settled
            and (latest is None or settled <= latest),
            "original owners overlap or exceed their observed terminal interval")
    return {"exit_observed_ns": observed_exit, "cleanup_settled_ns": settled}



def native_call(folder, row, role, process, previous, source, *, owner_exit_ns):
    name = CALLS[role]
    require(type(row) is dict and set(row) == ROW_FIELDS, "closed original native observation required")
    fields(row, {"name": name, "image_sha256": sixth.IMAGE_SHA, "source_sha256": digest(source),
        "C_status": 0, "ABI": "classic-six-C-arguments", "source_unchanged": True,
        "slots_unchanged": True, "guards_unchanged": True, "actual_backings_disjoint": True,
        "Core_result_zero_extended_u32": True}, "native image, ABI, input or completion differs")
    require(type(row.get("core_u32")) is int and 0 < row["core_u32"] <= LIMIT,
            "emitted image extent must be a bounded nonboolean integer")
    require(type(row.get("native_started_ns")) is int and type(row.get("native_finished_ns")) is int
            and type(owner_exit_ns) is int
            and previous <= row["native_started_ns"] <= row["native_finished_ns"] <= owner_exit_ns
            and row["native_finished_ns"] < process["deadline_ns"],
            "native invocation order, observed owner exit or original deadline differs")
    original, _ = record(folder / ("invoke-" + name + ".request.json"), 65536)
    require(same(original, {"name": name, "image_sha256": sixth.IMAGE_SHA,
        "source_sha256": digest(source), "source_bytes": len(source), "output_bytes": LIMIT,
        "workspace_bytes": LIMIT, "output_initial_sha256": digest(b"\xa5" * LIMIT),
        "workspace_initial_sha256": digest(bytes(LIMIT)), "slot_abi": False}),
        "original pre-entry compiler, source or initialized backing differs")
    require(snapshot(folder / ("case-" + name + ".source.bin"))[0] == source,
            "original complete invocation source changed")
    observed, _ = record(folder / ("invoke-" + name + ".observation.json"), 65536)
    require(same(observed, row), "original retained native observation changed")
    products = {}
    for role_name in ("output", "workspace"):
        name_on_disk = "owned-cfg-" + name + "-" + role_name + ".bin"
        require(row[role_name + "_storage"] == name_on_disk, "native backing path differs")
        raw, _ = snapshot(folder / name_on_disk, LIMIT + 32)
        physical = os.stat(folder / name_on_disk, follow_symlinks=False)
        expected_identity = {key: getattr(physical, "st_" + key) for key in
                             ("dev", "ino", "mode", "uid", "gid", "nlink", "size")}
        require(same(row[role_name + "_identity"], expected_identity),
                "retained native backing lost its original physical identity")
        require(len(raw) == LIMIT + 32 and raw[:16] == b"\xa7" * 16 and raw[-16:] == b"\x7a" * 16
                and digest(raw[16:-16]) == row[role_name + "_sha256"],
                "whole original guarded backing differs")
        products[role_name] = raw[16:-16]
    product = products["output"][:row["core_u32"]]
    require(products["output"][row["core_u32"]:] == b"\xa5" * (LIMIT - len(product)),
            "emitted image lost its untouched output tail")
    return product, row["native_finished_ns"]


def installation_records(root, child, kind, observed_exit_code):
    require(kind in ("core", "json", "controller", "published"), "unknown seventh construction")
    require(exact_int(observed_exit_code, 1 if kind == "controller" else 0),
            "original seventh interruption exit contract differs")
    root = Path(root).absolute()
    closure, parent = child["closure"], child["installation"]
    hepta, head = Path(closure["hepta_root"]), closure["hepta_source_sha"]
    source, manifest = closure["lineage"]["source"], parent["manifest"]
    result, result_pin = record(root / "result.json")
    report, report_pin = record(root / "report.json")
    fields(result, {"schema": BUILD_SCHEMA, "profile": PROFILE}, "seventh result profile differs")
    interrupted = kind in ("core", "json")
    stage_names = ("core",) if kind == "core" else ("core", "json")
    total = 1 if kind == "core" else 3
    expected_report = ("COMPLETE_OBJECT_JSON_CORE_INTERRUPTED_NOT_ADMITTED" if interrupted
                       else "COMPLETE_OBJECT_JSON_CORE_INSTALLATION_PREPARED")
    report_fields = {"schema", "profile", "status", "native_calls", "installed", "production_activated",
        "public_resource_exports_enabled", "source", "object_manifest", "object_manifest_sha256",
        "owners", "original_owned_storage_reconciled_after_ECHILD",
        "interrupted_stage" if interrupted else "prepared_files"}
    require(type(report) is dict and set(report) == report_fields,
            "whole original seventh controller report required")
    fields(report, {"schema": BUILD_SCHEMA, "profile": PROFILE, "status": expected_report,
        "native_calls": total, "installed": False, "production_activated": False,
        "public_resource_exports_enabled": False, "source": source,
        "object_manifest": manifest["path"], "object_manifest_sha256": manifest["sha256"],
        "original_owned_storage_reconciled_after_ECHILD": True},
        "seventh controller source, scope or complete calls differ")
    if interrupted:
        require(report["interrupted_stage"] == kind, "native interruption stage differs")
    require(type(report["owners"]) is dict and set(report["owners"]) == set(stage_names),
            "all and only originally reached native owners required")
    tail = ["-I", "-S", "-B", str(hepta / BUILDER), "--expected-head", head,
        "--object-manifest", manifest["path"], "--object-manifest-sha256", manifest["sha256"],
        "--output", str(root), "--controller"]
    if interrupted:
        tail += ["--interrupt-stage", kind]
    elif kind == "controller":
        tail.append("--interrupt-controller-after-prepare")
    outer, _ = owner_record(root, result["owner"], receipt_name="controller-owner.json",
        stdio_prefix="controller", seconds=180, returncode=-15 if kind == "controller" else 0,
        hepta_root=hepta, command_tail=tail)
    outer_interval = owner_interval(outer, result["owner"])
    require(type(result["owner"].get("qualification_pid")) is int
            and result["owner"]["qualification_pid"] > 0, "original controller PID required")
    if kind == "controller":
        require(set(result) == {"schema", "profile", "status", "owner", "error"}
                and result["status"] == "HOLD" and type(result["error"]) is str and result["error"],
                "interrupted prepared controller was promoted to publication")
    else:
        result_fields = {"schema", "profile", "status", "owner", "native_calls", "report_sha256",
                         "installed", "installation"}
        if interrupted:
            result_fields.add("interrupted_stage")
        require(set(result) == result_fields, "closed seventh result fields required")
        fields(result, {"status": expected_report if interrupted else
            "COMPLETE_OBJECT_JSON_CORE_INSTALLATION_PUBLISHED", "native_calls": total,
            "report_sha256": report_pin["sha256"], "installed": kind == "published"},
            "seventh result lost its original controller")
    source_raw = snapshot(Path(manifest["path"]).parent / "source-map.json")[0]
    require(digest(source_raw) == parent["identity"]["source_map_sha256"],
            "sixth source map changed before owner construction")
    compiler_raw = snapshot(Path(manifest["path"]).parent / "object-compiler.image.bin")[0]
    require(digest(compiler_raw) == sixth.IMAGE_SHA, "actual complete object compiler changed")
    files = {"source-map.json": source_raw}
    stages, previous = {}, outer["started_ns"]
    for stage in stage_names:
        folder = root / (stage + "-native")
        request, request_pin = record(folder / "request.json")
        expected_names = {"object-compiler.image.bin", *(ROLES[role][0] + ".input.bin"
                                                        for role in NATIVE_STAGES[stage])}
        require(type(request.get("inputs")) is dict and set(request["inputs"]) == expected_names,
                "whole original native stage input roster required")
        require(same(request, {"schema": BUILD_SCHEMA, "profile": PROFILE, "stage": stage,
            "source": source, "source_map_sha256": digest(source_raw),
            "object_manifest": manifest["path"], "object_manifest_sha256": manifest["sha256"],
            "compiler_image_sha256": sixth.IMAGE_SHA, "inputs": request["inputs"],
            "interrupted": kind == stage}), "native stage was rebound to another installation")
        owner = report["owners"][stage]
        process, _ = owner_record(folder, owner, receipt_name="owner.json", stdio_prefix="child",
            seconds=20, returncode=-15 if kind == stage else 0, hepta_root=hepta,
            command_tail=["-I", "-S", "-B", str(hepta / BUILDER), "--output", str(folder),
                          "--child", "--stage", stage, "--request-sha256", request_pin["sha256"]])
        require(type(owner.get("parent_pid")) is int
                and owner["parent_pid"] == result["owner"]["qualification_pid"]
                and previous <= process["started_ns"] < process["deadline_ns"] <= outer["deadline_ns"],
                "native stage lost its original controller or ordered bounded interval")
        interval = owner_interval(process, owner, earliest=previous,
                                  latest=outer_interval["exit_observed_ns"])
        native_name = "interrupted-native.json" if kind == stage else "native-result.json"
        native, native_pin = record(folder / native_name)
        require(set(native) == {"schema", "profile", "stage", "request_sha256", "compiler_image_sha256",
            "native_calls", "observations", "interrupted", "product_admitted", "source_unchanged"},
            "closed original native result required")
        fields(native, {"schema": BUILD_SCHEMA, "profile": PROFILE, "stage": stage,
            "request_sha256": request_pin["sha256"], "compiler_image_sha256": sixth.IMAGE_SHA,
            "native_calls": len(NATIVE_STAGES[stage]), "interrupted": kind == stage,
            "product_admitted": False, "source_unchanged": True}, "native stage completion differs")
        require(type(native["observations"]) is list
                and len(native["observations"]) == len(NATIVE_STAGES[stage]),
                "all ordered native compiler invocations required")
        actual_image, _ = pinned(folder / "object-compiler.image.bin", request["inputs"]["object-compiler.image.bin"])
        require(actual_image == compiler_raw, "native compiler image differs from the completed sixth installation")
        previous_call = process["started_ns"]
        for role, row in zip(NATIVE_STAGES[stage], native["observations"], strict=True):
            prefix, source_path, schema = ROLES[role]
            raw = snapshot(hepta / source_path)[0]
            original, _ = pinned(folder / (prefix + ".input.bin"), request["inputs"][prefix + ".input.bin"])
            require(raw == original, "native owner source differs from this exact checkout")
            product, previous_call = native_call(folder, row, role, process, previous_call, raw,
                owner_exit_ns=interval["exit_observed_ns"])
            files[prefix + ".input.bin"], files[prefix + ".image.bin"] = raw, product
            files[prefix + ".manifest.json"] = prepared_wire({"schema": schema, "source_sha256": digest(raw),
                "image_path": prefix + ".image.bin", "image_sha256": digest(product),
                "compiler_sha256": sixth.IMAGE_SHA})
        previous = interval["cleanup_settled_ns"]
        files[stage + "-request.json"] = snapshot(folder / "request.json")[0]
        files[stage + "-native.json"] = snapshot(folder / native_name)[0]
        files[stage + "-owner.json"] = snapshot(folder / "owner.json")[0]
        files[stage + "-build.json"] = prepared_wire({"schema": BUILD_SCHEMA, "profile": PROFILE, "stage": stage,
            "source": source, "source_map_sha256": digest(source_raw), "native_directory": str(folder),
            "request_sha256": request_pin["sha256"], "native_sha256": native_pin["sha256"],
            "owner": owner, "native_calls": len(NATIVE_STAGES[stage]), "interrupted": kind == stage})
        if kind == stage:
            require(not (folder / "native-result.json").exists(),
                    "interrupted native stage gained a successful marker")
        stages[stage] = {"request": request_pin, "native": native_pin,
                         "native_calls": len(NATIVE_STAGES[stage])}
    if interrupted:
        require(result["installation"] is None and result["interrupted_stage"] == kind
                and not (root / "installation-files").exists() and not (root / "prepared-files").exists(),
                "interrupted native construction published or staged selectable products")
        if kind == "core":
            require(not (root / "json-native").exists(), "Core interruption reached a later native owner")
        prepared = {}
    else:
        files["core-helpers.json"] = prepared_wire(helper_value(digest(files["core-admission.manifest.json"])))
        files["private-json-owners.json"] = prepared_wire(descriptor_value(files))
        require(set(files) == FILES and type(report["prepared_files"]) is dict
                and set(report["prepared_files"]) == FILES, "all twenty prepared member files required")
        prepared = {}
        for name, expected in files.items():
            raw, pin = pinned(root / "prepared-files" / name, report["prepared_files"][name])
            require(raw == expected, "prepared member differs from the actual native construction: " + name)
            prepared[name] = pin
        if kind == "controller":
            require(not (root / "installation-files").exists(),
                    "interrupted controller published a selectable installation")
    return {"kind": kind, "root": str(root), "observed_exit_code": observed_exit_code,
        "result": result_pin, "report": report_pin, "stages": stages,
        "native_calls": total, "prepared_files": prepared, "installed": kind == "published"}


def descriptor_value(files):
    return {"schema": "hepta.hia.complete-object-private-json-owners.v1", "target": TARGET,
        "compiler_sha256": sixth.IMAGE_SHA, "json_environment_selectors": False,
        "owners": {role: {"manifest_path": prefix + ".manifest.json",
            "manifest_sha256": digest(files[prefix + ".manifest.json"])}
            for role, (prefix, _source, _schema) in ROLES.items()}}


def helper_value(core_manifest_sha256):
    return {"schema": "hepta.hia.native-helpers.v1", "target": "linux-x86_64-lp64",
        "abi": "hia-byte-six-argument-v1",
        "helpers": [{"selector": "HEPTA_HIA_CORE_ADMISSION_MANIFEST",
            "manifest_path": "core-admission.manifest.json", "manifest_sha256": core_manifest_sha256}]}


def select_interruption(root, child_path, kind, observed_exit_code):
    require(kind in ("core", "json", "controller"), "only original interruption controls are selectable")
    child = read_child(child_path)
    observed = installation_records(root, child, kind, observed_exit_code)
    return {"schema": "hepta.runtime.current-object-json-core-interruption.v1",
        "child_object_selection": child["selection"], "observation": observed,
        "selection_only": True, "runtime_mcp_qualified": False}


def owner_bindings(root, files):
    owners = {"compiler_sha256": sixth.IMAGE_SHA}
    for role, (prefix, _source, schema) in ROLES.items():
        value = sixth.decode(files[prefix + ".manifest.json"])
        owners[role + "_identity"] = {"schema": schema, "host": "linux-x86_64-lp64",
            "manifest_path": str(root / (prefix + ".manifest.json")),
            "manifest_sha256": digest(files[prefix + ".manifest.json"]),
            "source_sha256": value["source_sha256"], "image_path": str(root / value["image_path"]),
            "image_sha256": value["image_sha256"], "compiler_sha256": sixth.IMAGE_SHA}
    return owners


def select_manifest(root, child_path, core_path, json_path, controller_path):
    child = read_child(child_path)
    interruptions = {}
    for kind, path in (("core", core_path), ("json", json_path), ("controller", controller_path)):
        value, pin = record(path, 8 << 20)
        require(value.get("schema") == "hepta.runtime.current-object-json-core-interruption.v1"
                and same(value.get("child_object_selection"), child["selection"]),
                "same-child seventh interruption required")
        original = value["observation"]
        current = installation_records(original["root"], child, kind, original["observed_exit_code"])
        require(same(current, original), "original seventh interruption changed")
        interruptions[kind] = {"selection": pin, "observation": current}
    root = Path(root).absolute()
    folders = [root, *(Path(v["observation"]["root"]) for v in interruptions.values())]
    require(len(set(folders)) == 4 and all(
        a not in b.parents for a in folders for b in folders if a != b),
        "three interruptions and recovery require four independent fresh directories")
    construction = installation_records(root, child, "published", 0)
    result, _ = record(root / "result.json")
    value, manifest = record(root / "installation-files" / MANIFEST_NAME)
    require(set(value) == {"schema", "profile", "target", "qualification", "scope", "checkout",
        "source_map_sha256", "object_manifest", "object_manifest_sha256", "controller", "files"},
        "closed seventh installation manifest required")
    parent = child["installation"]
    fields(value, {"schema": MANIFEST_SCHEMA, "profile": PROFILE, "target": TARGET,
        "qualification": "development", "checkout": child["closure"]["lineage"]["source"],
        "source_map_sha256": parent["identity"]["source_map_sha256"],
        "object_manifest": parent["manifest"]["path"], "object_manifest_sha256": parent["manifest"]["sha256"],
        "controller": {"directory": str(root), "owner": result["owner"],
                       "report_sha256": construction["report"]["sha256"]}},
        "seventh published manifest lost its completed original controller or source")
    require_scope(value["scope"])
    require(type(value["files"]) is dict and set(value["files"]) == FILES
            and set(p.name for p in (root / "installation-files").iterdir()) == FILES | {MANIFEST_NAME},
            "published seventh member roster differs")
    files = {}
    for name, pin in value["files"].items():
        files[name], _ = pinned(root / "installation-files" / name, pin)
        require(files[name] == snapshot(root / "prepared-files" / name)[0],
                "published member differs from completed prepared bytes")
    require(sum(map(len, files.values())) <= 8 << 20, "seventh installation exceeds its finite total bound")
    require(files["private-json-owners.json"] == prepared_wire(descriptor_value(files))
            and files["core-helpers.json"] == prepared_wire(helper_value(digest(files["core-admission.manifest.json"]))),
            "private target-bound descriptor or sole-Core helper differs")
    owners = owner_bindings(root / "installation-files", files)
    identity = {"schema": MANIFEST_SCHEMA, "profile": PROFILE, "manifest_sha256": manifest["sha256"],
        "source_map_sha256": value["source_map_sha256"], "qualification": "development", "scope": scope(),
        "module_installation": parent["identity"], "native_helpers_sha256": digest(files["core-helpers.json"]),
        "private_json_owner_descriptor_sha256": digest(files["private-json-owners.json"]),
        "core_admission": owners["core_admission_identity"], "owner_binding": owners}
    require(same(result["installation"], {"manifest": manifest["path"], "manifest_sha256": manifest["sha256"],
        "bytes": manifest["bytes"], "composition": identity}), "publication result lost exact owner composition")
    return {"schema": "hepta.runtime.current-object-json-core-manifest-selection.v1",
        "root": str(root), "manifest": manifest, "child_object_selection": child["selection"],
        "interruptions": interruptions, "construction": construction, "identity": identity,
        "selection_only": True, "runtime_mcp_qualified": False}


def read_manifest(path):
    value, pin = record(path, 8 << 20)
    require(value.get("schema") == "hepta.runtime.current-object-json-core-manifest-selection.v1"
            and value.get("selection_only") is True and value.get("runtime_mcp_qualified") is False,
            "original seventh installation selection required")
    current = select_manifest(value["root"], value["child_object_selection"]["path"],
        *(value["interruptions"][kind]["selection"]["path"] for kind in ("core", "json", "controller")))
    require(same(current, value), "seventh selection or its original evidence changed")
    return value, pin


def worker_sequence(rows, calls):
    require(type(rows) is list and len(rows) >= 49 and type(calls) is list and len(calls) == len(rows) - 2,
            "complete seventh Worker transcript required; page reads may add original owners")
    require(all(type(row) is dict and type(row.get("name")) is str for row in rows)
            and [row["name"] for row in rows if row["name"] != "hia_read"] ==
                [name for name in sixth.OLD_WORKER_SEQUENCE if name != "hia_read"],
            "all original non-read Worker calls and their order are required")


def ordinary_refusals(root, worker, calls):
    """Bind every original refusal to its actual call, not a named PASS flag."""
    def one(tool, predicate):
        matches = [row for row in calls if row.get("tool") == tool and predicate(row.get("arguments", {}))]
        require(len(matches) == 1, "exact original refusal call missing or duplicated: " + tool)
        response = matches[0]["response"]
        require(type(response) is dict and response.get("status") == "rejected" and "result" not in response,
                "original refusal was promoted to a successful result")
        return response
    shared = one("hia_emit", lambda args: args.get("output_kind") == "shared")
    unissued = one("hia_emit", lambda args: args.get("backend_profile", {}).get("sha256") == "0" * 64)
    require(same(shared, worker.get("shared_refusal")) and same(unissued, worker.get("unissued_profile_refusal")),
            "original shared/unissued refusals differ from actual Worker responses")
    names = {"hia_slot_status", "hia_rollback", "hia_evaluate", "hia_adopt"}
    require(type(worker.get("execution_refusals")) is dict and set(worker["execution_refusals"]) == names,
            "all original execution refusal observations required")
    for tool in names:
        response = one(tool, lambda _args: True)
        require(response.get("error", {}).get("code") == "E_HIA_MODULE_V9_PROFILE"
                and same(response, worker["execution_refusals"][tool]),
                "actual object-only execution refusal differs")
    complete = worker["complete_compiler"]
    original, _ = snapshot(Path(root) / "inputs/complete-current-v9.json", 8 << 20)
    control_path = Path(root) / "inputs/complete-current-v9-borrowed-export.json"
    control, _ = snapshot(control_path, 8 << 20)
    require(same(sixth.decode(control), {**sixth.decode(original), "exports": ["f0"]}),
            "borrowed-export refusal changed the original complete compiler bodies")
    artifact = complete.get("borrowed_control_source_artifact")
    require(type(artifact) is dict and artifact.get("sha256") == digest(control),
            "borrowed-export refusal source bytes differ")
    capture = [row for row in calls if row.get("tool") == "hia_artifact" and same(
        row.get("arguments", {}).get("source"), {"kind": "path", "path": str(control_path),
            "expected_sha256": digest(control), "max_bytes": 8 << 20})]
    require(len(capture) == 1 and capture[0]["response"].get("status") == "completed"
            and same(capture[0]["response"].get("result", {}).get("artifact"), artifact),
            "original full borrowed-export artifact capture missing")
    refused = one("hia_candidate", lambda args: same(args.get("change"),
        {"kind": "import", "format": "core-json", "source": artifact}))
    require(same(refused, complete.get("borrowed_export_refusal"))
            and complete.get("borrowed_export_refusal_tool") == "hia_candidate",
            "original public resource export refusal differs")
    fields(refused.get("error"), {"code": "E_HIA_TYPE", "phase": "core_verification",
        "message": "E_HIA_TYPE: public exports cannot carry resource descriptors"},
        "original public resource export rejection changed its classification")


def worker_records(root, worker, *, hepta_root, manifest, identity):
    root, hepta = Path(root), Path(hepta_root)
    rows, calls = worker.get("worker_calls"), worker.get("tool_calls")
    worker_sequence(rows, calls)
    pins = worker.get("installation")
    require(type(pins) is dict and set(pins) ==
            {"worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
            and all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v) for v in pins.values())
            and pins["native_helpers_sha256"] == identity["native_helpers_sha256"],
            "seventh Worker must bind exactly its sole-Core helper and three source identities")
    fields(worker.get("local_observer_profile"), {
        "schema": "hepta.audit.local-owned-module-worker-profile.v1", "installation": pins,
        "module_manifest_sha256": manifest["sha256"], "state_root": str(root / "agent-state"),
        "profile": WORKER_PROFILE}, "original seventh Worker profile differs")
    harness = hepta / OBSERVER
    _, harness_pin = snapshot(harness)
    require(worker.get("harness_sha256") == harness_pin["sha256"], "seventh Worker harness source differs")
    logged, admin = [], []
    for index, row in enumerate(rows):
        folder = root / ("worker-%03d" % index)
        require(type(row) is dict and row.get("directory") == folder.name, "Worker owner order or directory differs")
        config, config_pin = record(folder / "config.json", 65536)
        stdin, stdin_pin = pinned(folder / "stdin.bin", row["stdin_sha256"], limit=8 << 20, empty=True)
        stdout, _ = pinned(folder / "stdout.raw", row["stdout_sha256"], limit=8 << 20)
        pinned(folder / "stderr.raw", row["stderr_sha256"], empty=True)
        require(config.get("harness_sha256") == harness_pin["sha256"]
                and config.get("working_directory") == str(hepta)
                and same(config.get("argv"), row.get("argv")), "original Worker config differs")
        tail = ["-I", "-B", str(harness), "--worker-child", str(folder / "config.json"),
                "--config-sha256", config_pin["sha256"], "--input", str(folder / "stdin.bin"),
                "--input-sha256", stdin_pin["sha256"]]
        process, _ = owner_record(folder, row["owner"], receipt_name="owner.json", stdio_prefix="",
            seconds=45, returncode=0, hepta_root=hepta, command_tail=tail,
            cwd=hepta, environment={"PATH": os.defpath})
        argv = [process["command"][0], "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--artifact-root", str(root / "inputs"), "--selfhost-module-profile", WORKER_PROFILE,
            "--selfhost-compiler-manifest", manifest["path"], "--selfhost-compiler-sha256", manifest["sha256"]]
        if index == 0:
            argv += ["--installation-manifest"]
        else:
            argv += ["--state-root", str(root / "agent-state"), "--request-json-stdin"]
            for field in ("worker", "backend", "catalog"):
                argv += ["--expected-" + field + "-sha256", pins[field + "_sha256"]]
        require(same(row.get("argv"), argv), "original seventh Worker command or administrator selection differs")
        reply = sixth.decode(stdout)
        if index == 0:
            require(row.get("name") == "installation-manifest" and stdin == b"" and same(reply, pins),
                    "original seventh installation discovery differs")
            continue
        request = sixth.decode(stdin)
        body = {k: v for k, v in request.items() if k != "request_sha256"}
        require(request.get("schema") == "hia-agent-worker-request-v1"
                and request.get("request_sha256") == digest(wire(body))
                and request.get("profile_sha256") == digest(wire(worker["local_observer_profile"]))
                and request.get("catalog_sha256") == pins["catalog_sha256"]
                and row.get("name") == request.get("tool"), "original Worker request binding differs")
        fields(reply, {"schema": "hia-agent-worker-report-v1", "complete": True,
            "tool": request["tool"], "request_sha256": request["request_sha256"],
            "profile_sha256": request["profile_sha256"],
            **{k: pins[k] for k in ("worker_sha256", "backend_sha256", "catalog_sha256")}},
            "original seventh Worker reply binding differs")
        if "native_helpers_sha256" in reply:
            require(reply["native_helpers_sha256"] == pins["native_helpers_sha256"],
                    "Worker reply changed its selected sole-Core helper")
        pair = {"tool": request["tool"], "arguments": request["arguments"], "response": reply["response"]}
        if "selfhost_module_profile" in request["arguments"]:
            require(request["tool"] == "hia_emit" and request["arguments"]["selfhost_module_profile"] == WORKER_PROFILE
                    and reply["response"].get("status") == "rejected" and "result" not in reply["response"],
                    "public administrator-field refusal differs")
            admin.append(reply["response"])
        else:
            logged.append(pair)
    require(len(admin) == 1 and same(admin[0], worker.get("public_admin_field_refusal")),
            "original administrator-field refusal missing")
    sixth.tool_transcript(logged, calls)
    return {"owners": len(rows), "tool_pairs": len(calls)}


def retained_artifact(calls, reference):
    """Reassemble actual completed read pages; a claimed artifact hash is insufficient."""
    require(type(reference) is dict and set(reference) == {"id", "sha256", "uri"}
            and all(type(v) is str and v for v in reference.values())
            and re.fullmatch("[0-9a-f]{64}", reference["sha256"]), "complete artifact reference required")
    completed, chunks, cursor, seen, active = [], [], None, set(), False
    for row in calls:
        if row.get("tool") != "hia_read" or not same(row.get("arguments", {}).get("artifact"), reference):
            continue
        arguments, response = row["arguments"], row["response"]
        require(response.get("status") == "completed", "original artifact read was not completed")
        page = response.get("result")
        require(type(page) is dict and set(page) == {"artifact", "content", "encoding", "next_cursor"}
                and same(page["artifact"], reference) and type(page["content"]) is str,
                "original artifact page shape or identity differs")
        supplied = arguments.get("cursor")
        if supplied is None:
            require(not active, "original artifact read was truncated before a new read")
            chunks, cursor, seen, active = [], None, set(), True
        require(active and supplied == cursor, "original artifact page cursor was omitted or reordered")
        maximum = arguments.get("max_bytes")
        require(type(maximum) is int and 512 <= maximum <= 65536, "original artifact read bound differs")
        if page["encoding"] == "utf8":
            chunk = page["content"].encode("utf-8")
        elif page["encoding"] == "base64":
            chunk = base64.b64decode(page["content"], validate=True)
        else:
            raise ValueError("unknown original artifact encoding")
        require(len(chunk) <= maximum and sum(map(len, chunks)) + len(chunk) <= 8 << 20,
                "original artifact read exceeded its finite bound")
        chunks.append(chunk)
        cursor = page["next_cursor"]
        if cursor is None:
            raw = b"".join(chunks)
            require(digest(raw) == reference["sha256"], "complete original artifact bytes differ")
            completed.append(raw)
            active = False
        else:
            require(type(cursor) is str and cursor and cursor not in seen and bool(chunk),
                    "original artifact page made no progress or repeated its cursor")
            seen.add(cursor)
    require(not active and completed and all(raw == completed[0] for raw in completed),
            "complete original artifact read is missing or changed")
    return completed[0]


def validate_intake(value, raw, canonical, reference, owners, caller):
    expected_fields = {"schema", "owner_profile", "observation_scope", "invocation", "caller_kind",
        "original_artifact_reference", "raw_input_sha256", "raw_input_bytes", "canonical_core_sha256",
        "canonical_bytes", "stages", "completed_owner_calls_by_role", "core_admission_observation", "owner_binding"}
    require(type(value) is dict and set(value) == expected_fields
            and type(raw) is bytes and 0 < len(raw) <= 8 << 20
            and type(canonical) is bytes and 0 < len(canonical) <= 8 << 20,
            "whole bounded original raw intake required")
    fields(value, {"schema": "hepta.hia.module-core-json-intake-observation.v1", "owner_profile": PROFILE,
        "caller_kind": caller, "original_artifact_reference": reference,
        "raw_input_sha256": digest(raw), "raw_input_bytes": len(raw),
        "canonical_core_sha256": digest(canonical), "canonical_bytes": len(canonical),
        "owner_binding": owners, "completed_owner_calls_by_role":
            {"json_decode_identity": 3, "json_canonical_identity": 1, "core_admission_identity": 1}},
        "raw intake lost its exact profile, artifact, canonical bytes or five completed owner calls")
    require(type(value["observation_scope"]) is str and re.fullmatch("[0-9a-f]{32}", value["observation_scope"])
            and type(value["invocation"]) is int and 1 <= value["invocation"] <= 0xffffffffffffffff,
            "original raw intake scope or invocation differs")
    require(type(reference) is dict and set(reference) == {"id", "sha256", "uri"}
            and all(type(v) is str and v for v in reference.values())
            and reference["sha256"] == digest(raw), "raw input reference differs")
    stages = ("edit_decode", "core_submitted_decode", "core_canonicalize",
              "core_detached_decode", "primitive_core_admission")
    roles = ("json_decode_identity", "json_decode_identity", "json_canonical_identity",
             "json_decode_identity", "core_admission_identity")
    require(type(value["stages"]) is list and len(value["stages"]) == 5, "all five original raw stages required")
    for index, (actual, stage, role) in enumerate(zip(value["stages"], stages, roles, strict=True)):
        source = raw if index < 3 else canonical
        expected = {"stage": stage, "owner_role": role, "input_sha256": digest(source),
            "input_bytes": len(source), "max_nodes": 262144 if index < 4 else None,
            "max_depth": (128 if index == 0 else 64) if index < 4 else None,
            "api_completed": True, "output_sha256": digest(canonical) if index == 2 else None,
            "output_bytes": len(canonical) if index == 2 else None}
        require(same(actual, expected), "raw stage order, bytes, limit or completion differs")
    admission = value["core_admission_observation"]
    expected = {"schema", "observation_scope", "invocation", "canonical_core_sha256",
                "canonical_bytes", "native_entry_completed", "return_status", "owner_binding"}
    require(type(admission) is dict and set(admission) == expected
            and type(admission.get("invocation")) is int and 1 <= admission["invocation"] <= 0xffffffffffffffff,
            "complete same-call Core admission required")
    fields(admission, {"schema": "hepta.hia.module-core-json-admission-observation.v1",
        "observation_scope": value["observation_scope"], "canonical_core_sha256": digest(canonical),
        "canonical_bytes": len(canonical), "native_entry_completed": True,
        "return_status": 0, "owner_binding": owners}, "raw intake lost its exact completed Core admission")
    return value["observation_scope"], value["invocation"]


def verification_evidence(calls, candidate, context=None):
    matches = [row for row in calls if row.get("tool") == "hia_verify"
        and same(row.get("arguments", {}).get("candidate"), candidate)
        and same(row["arguments"].get("context"), context)
        and same(row["arguments"].get("subject"), {"kind": "core"})
        and same(row["arguments"].get("claims"), ["core_admission"])]
    require(matches, "original candidate Core verification call missing")
    values = []
    for row in matches:
        require(row["response"].get("status") == "completed", "original Core verification did not complete")
        result = row["response"].get("result")
        require(type(result) is dict and type(result.get("checks")) is list
                and len(result["checks"]) == 1 and result["checks"][0].get("status") == "proved",
                "UNKNOWN, unsupported or absent Core verification cannot qualify")
        raw = retained_artifact(calls, result["checks"][0]["evidence_artifact"])
        values.append((result, sixth.decode(raw)))
    require(all(same(v, values[0]) for v in values), "original Core verification replay changed")
    return values[0]


def ordinary_json_observations(calls, observed, built, identity, *, imported=None, source_raw=None):
    expected = {"verification_observation", "emission_observation", "retained_replay_is_new_native_execution",
                "json_environment_selectors", "private_json_owner_descriptor_sha256", "owner_binding"}
    if imported is not None:
        expected.add("import_observation")
    require(type(observed) is dict and set(observed) == expected, "whole ordinary raw-intake observations required")
    fields(observed, {"retained_replay_is_new_native_execution": False, "json_environment_selectors": False,
        "private_json_owner_descriptor_sha256": identity["private_json_owner_descriptor_sha256"],
        "owner_binding": identity["owner_binding"]}, "ordinary raw observations lost the selected three owners")
    canonical = retained_artifact(calls, built["candidate"])
    require(digest(canonical) == built["core_sha256"], "ordinary candidate differs from emitted canonical Core")
    verification, evidence = verification_evidence(calls, built["candidate"], built["context"])
    fields(evidence, {"core_admission_owner": "HIA", "core_sha256": digest(canonical),
        "input_sha256": digest(canonical), "canonical_bytes": str(len(canonical))},
        "ordinary semantic admission belongs to another complete Core")
    require(same(evidence.get("raw_core_intake_observation"), observed["verification_observation"])
            and same(built.get("raw_core_intake_observation"), observed["emission_observation"])
            and any(same(verification.get("verification_receipt"), receipt)
                    for receipt in built.get("verification_receipts", [])),
            "ordinary raw observation is detached from its actual verification or build receipt")
    keys = []
    for key in ("verification_observation", "emission_observation"):
        keys.append(validate_intake(observed[key], canonical, canonical, built["candidate"],
                                    identity["owner_binding"], "agent_program"))
    if imported is not None:
        require(type(source_raw) is bytes and digest(source_raw) == imported["source_artifact"]["sha256"],
                "whole original imported source bytes required")
        matching = [row for row in calls if row.get("tool") == "hia_candidate"
            and same(row.get("arguments", {}).get("context"), built["context"])
            and same(row.get("arguments", {}).get("change"),
                     {"kind": "import", "format": "core-json", "source": imported["source_artifact"]})
            and row.get("response", {}).get("status") == "completed"]
        require(len(matching) == 1, "original complete compiler import call missing or replaced")
        result = matching[0]["response"]["result"]
        require(same(result.get("candidate"), built["candidate"]) and result.get("core_admitted") is True
                and result.get("adopted") is False, "original compiler import gained authority or changed candidate")
        diagnostics = sixth.decode(retained_artifact(calls, result["diagnostics"]))
        require(same(diagnostics.get("raw_core_intake_observation"), observed["import_observation"]),
                "raw import observation differs from original diagnostics")
        keys.append(validate_intake(observed["import_observation"], source_raw, canonical,
            imported["source_artifact"], identity["owner_binding"], "agent_candidate_import"))
    require(len(set(keys)) == len(keys), "distinct original calls reused one raw-intake invocation")
    completed = [observed[key]["core_admission_observation"] for key in
        ("verification_observation", "emission_observation", "import_observation") if key in observed]
    admission_keys = [(value["observation_scope"], value["invocation"]) for value in completed]
    require(len(set(admission_keys)) == len(admission_keys),
            "distinct successful raw intakes reused one original Core admission")
    return canonical


def compiler_identity(child):
    selected = child["installation"]
    value, pin = record(selected["manifest"]["path"])
    require(same(pin, selected["manifest"]), "original sixth compiler manifest changed")
    root = Path(pin["path"]).parent
    legacy_raw, legacy_pin = pinned(root / "compiler-manifest.json", value["compiler_manifest_sha256"])
    legacy = sixth.decode(legacy_raw)
    executable, _ = pinned(root / "hia-core-json", value["files"]["hia-core-json"])
    require(digest(executable) == selected["compiler_executable_sha256"]
            and legacy.get("executable_sha256") == selected["compiler_executable_sha256"]
            and legacy.get("compiler_sha256") == sixth.IMAGE_SHA
            and legacy.get("cold_report_sha256") is None,
            "original complete compiler executable or legacy manifest differs")
    return {"compiler_manifest_sha256": legacy_pin["sha256"],
            "compiler_executable_sha256": selected["compiler_executable_sha256"]}


def validate_producer(receipt, binding, canonical, artifact):
    """Bind the original sealed compiler's whole input/output observations."""
    require(type(canonical) is bytes and type(artifact) is bytes and canonical and artifact,
            "whole canonical source and object bytes required")
    document = sixth.decode(canonical)
    require(wire(document) == canonical, "ordinary compiler input must be canonical Core bytes")
    exports = document.get("exports", sixth.EXPORTS)
    require(type(exports) is list and exports and all(type(name) is str and name for name in exports)
            and len(set(exports)) == len(exports), "exact original scalar exports required")
    compiler_wire = wire({**document, "exports": exports})
    fields(receipt, {"schema": "hepta.hia.program.selfhost-native.v1",
        "profile": "hepta.hia.program.selfhost-elf-linux-x86_64.v1", "kind": "object",
        "status": "native_emitted_not_executed", "ok": True, "target": TARGET,
        "kernel_executable_seals": 15, **binding,
        "core_sha256": digest(canonical), "input_sha256": digest(canonical),
        "compiler_wire_sha256": digest(compiler_wire), "exports": exports,
        "artifact_bytes": len(artifact), "artifact_sha256": digest(artifact), "object_sha256": digest(artifact)},
        "original sealed compiler, complete Core/wire or emitted object differs")
    fields(receipt.get("compiler_provenance"), {"compiler_sha256": sixth.IMAGE_SHA},
        "producer used another complete compiler image")
    fields(receipt.get("capture"), {"execution": "sealed-memfd-exec", "leader_reaped": True,
        "returncode": 0, "runtime_executable_dependencies": [],
        "stdin_bytes": len(compiler_wire), "stdin_written_bytes": len(compiler_wire),
        "stdin_sha256": digest(compiler_wire), "stdout_bytes": len(artifact),
        "stdout_complete": True, "stdout_sha256": digest(artifact),
        "stderr_bytes": 0, "stderr_complete": True, "stderr_sha256": digest(b"")},
        "original compiler streams are incomplete, rebound or unsealed")
    fields(receipt.get("claims"), {"compiler_executed": True, "external_linker_used": False,
        "fallback_used": False, "generated_program_executed": False, "hosted_cli_and_publication": True,
        "native_representation_and_codegen": True, "operator_pin_is_correctness_proof": False,
        "production_activated": False, "python_emitter_used": False, "whole_native_delivery_qualified": False},
        "original compiler observation changed its finite authority")


def select_objects(manifest_path, worker_root):
    selected, selection_pin = read_manifest(manifest_path)
    child = read_child(selected["child_object_selection"]["path"])
    compiler_binding = compiler_identity(child)
    worker_root = Path(worker_root).absolute()
    worker, worker_pin = record(worker_root / "report.json", 64 << 20)
    fields(worker, {"schema": "hepta.audit.complete-object-native-json-core-installed-worker-local.v1",
        "status": "ACTUAL_COMPLETE_OBJECT_JSON_CORE_WORKER_TOOL_PATH_PASS",
        "manifest_sha256": selected["manifest"]["sha256"],
        "source_map_sha256": selected["identity"]["source_map_sha256"]},
        "fresh seventh ordinary Worker required")
    checks(worker.get("checks"), WORKER_CHECKS)
    fields(worker.get("scope"), {"actual_installed_worker": True, "rust_mcp_exercised": False,
        "ssh_exercised": False, "generated_object_invocations": 0, "full_cold_qualification_passed": False,
        "default_selected": False, "object_only": True, "copied_state_restores_physical_custody": False,
        "local_worker_owner_seconds": 45, "frozen_context_total_wall_ms": 600000,
        "frozen_context_native_wall_ms": 10000, "native_compiler_uses_remaining_context_deadline": True,
        "cleanup_seconds": 3}, "seventh Worker authority or original request/context budget differs")
    sixth.full_subject(worker.get("complete_compiler"))
    counts = worker_records(worker_root, worker, hepta_root=child["closure"]["hepta_root"],
        manifest=selected["manifest"], identity=selected["identity"])
    ordinary_refusals(worker_root, worker, worker["tool_calls"])
    fields(worker.get("selected_compiler_execution"), {
        "origin": "ordinary-worker-complete-object", "selected_compiler_image_sha256": sixth.IMAGE_SHA,
        "selected_compiler_executable_sha256": child["installation"]["compiler_executable_sha256"],
        "word_and_complete_subjects_emitted_by_selected_compiler": True,
        "newly_emitted_target_object_executed": False,
        "lineage": child["installation"]["identity"]["complete_object_lineage"]},
        "seventh Worker lost its exact complete object compiler lineage")
    issued = worker.get("issued_profiles", {})
    compiler_profile, backend = issued.get("compiler", {}), issued.get("backend", {})
    require(same(compiler_profile.get("producer"), backend.get("producer"))
            and backend.get("output_kinds") == ["object"]
            and backend.get("core_schemas") == ["hepta.hia.program.v8", "hepta.hia.program.v9"],
            "ordinary issued backend lost its object-only authority")
    fields(compiler_profile.get("producer"), {"module_installation": child["installation"]["identity"],
        "native_core_installation": selected["identity"], "native_json_installation": selected["identity"],
        "compiler_cold_report_sha256": None}, "ordinary issued compiler changed its exact owner composition")
    objects = {}
    for label, filename, receipt_name, encoding_name in (
            ("word", "candidate.o", "build-receipt.json", "encoding-result.json"),
            ("complete", "complete-compiler.o", "complete-compiler-build.json", "complete-compiler-encoding.json")):
        raw, object_pin = snapshot(worker_root / filename)
        build, build_pin = record(worker_root / receipt_name, 8 << 20)
        producer = build.get("native_build", {}).get("producer_receipt", {})
        fields(producer, {"artifact_sha256": object_pin["sha256"], "artifact_bytes": object_pin["bytes"],
            "module_installation": child["installation"]["identity"],
            "native_core_installation": selected["identity"], "native_json_installation": selected["identity"]},
            "ordinary object lost its complete bytes, compiler or three-owner installation")
        require(build.get("output_kind") == "object" and build.get("native_artifact", {}).get("sha256") == digest(raw)
                and retained_artifact(worker["tool_calls"], build["native_artifact"]) == raw,
                "ordinary object does not match the complete actual tool read")
        fields(producer.get("capture"), {"execution": "sealed-memfd-exec", "leader_reaped": True, "returncode": 0},
                "ordinary compiler did not complete through its original sealed owner")
        require(producer.get("compiler_provenance", {}).get("compiler_sha256") == sixth.IMAGE_SHA,
                "ordinary object came from another compiler")
        encoded, encoded_pin = record(worker_root / encoding_name, 8 << 20)
        require(type(encoded.get("checks")) is list and len(encoded["checks"]) == 1
                and encoded["checks"][0].get("status") == "proved"
                and any(row.get("tool") == "hia_verify"
                    and same(row.get("arguments", {}).get("candidate"), build["candidate"])
                    and same(row.get("arguments", {}).get("context"), build["context"])
                    and row.get("response", {}).get("status") == "completed"
                    and same(row["response"].get("result"), encoded) for row in worker["tool_calls"]),
                "UNKNOWN, unsupported or detached encoding evidence cannot qualify")
        if label == "word":
            canonical = ordinary_json_observations(worker["tool_calls"], worker.get("word_native_json_observations"),
                                       build, selected["identity"])
        else:
            source_raw = snapshot(worker_root / "inputs/complete-current-v9.json", 8 << 20)[0]
            require(len(source_raw) == COMPLETE_CORE_BYTES
                    and digest(source_raw) == COMPLETE_CORE_SHA256,
                    "complete original 126-function canonical source differs")
            canonical = ordinary_json_observations(worker["tool_calls"],
                worker["complete_compiler"].get("native_json_observations"), build, selected["identity"],
                imported=worker["complete_compiler"], source_raw=source_raw)
            require(canonical == source_raw and same(build["candidate"], worker["complete_compiler"]["candidate"]),
                    "complete compiler input changed before emission")
        validate_producer(producer, compiler_binding, canonical, raw)
        objects[label] = {**object_pin, "build_receipt": build_pin, "encoding_result": encoded_pin}
    require(objects["complete"]["sha256"] == sixth.OBJECT_SHA, "full 126-function object changed")
    return {"schema": "hepta.runtime.current-object-json-core-object-selection.v1",
        "selected_profile": WORKER_PROFILE, "manifest_selection": selection_pin,
        "manifest": selected["manifest"], "identity": selected["identity"],
        "child_object_selection": selected["child_object_selection"], "worker_report": worker_pin,
        "worker_counts": counts, "objects": objects, "object_only": True,
        "generated_object_invocations": 0, "object_pins_are_not_mcp_qualification": True}


def mcp_json_observations(subject, calls, build, identity, compiler_binding):
    observed = subject.get("native_json_observations")
    keys = {"import_observation", "verification_observation", "emission_observation",
        "private_json_owner_descriptor_sha256", "owner_binding", "json_environment_selectors",
        "encoding_producer_installation", "encoding_raw_intake_observation_retained",
        "retained_replay_is_new_native_execution"}
    require(type(observed) is dict and set(observed) == keys, "whole original MCP private JSON observations required")
    fields(observed, {"private_json_owner_descriptor_sha256": identity["private_json_owner_descriptor_sha256"],
        "owner_binding": identity["owner_binding"], "json_environment_selectors": False,
        "encoding_producer_installation": identity, "encoding_raw_intake_observation_retained": False,
        "retained_replay_is_new_native_execution": False}, "MCP raw-intake or fresh encoding owner differs")
    ordinary = {k: observed[k] for k in keys - {"encoding_producer_installation",
                                               "encoding_raw_intake_observation_retained"}}
    source = retained_artifact(calls, subject["source_artifact"])
    canonical = ordinary_json_observations(calls, ordinary, build, identity,
        imported={"source_artifact": subject["source_artifact"]}, source_raw=source)
    require(same(build["candidate"], subject.get("candidate")) and canonical == source,
            "MCP import or canonical source bytes differ")
    encoding = subject["encoding"]
    reference = encoding["result"]["checks"][0]["evidence_artifact"]
    evidence = sixth.decode(retained_artifact(calls, reference))
    require(same(evidence, encoding["evidence"]), "MCP encoding evidence differs from complete actual read")
    fields(evidence.get("native_build", {}).get("producer_receipt", {}), {
        "core_sha256": digest(canonical), "native_core_installation": identity,
        "native_json_installation": identity, "module_installation": identity["module_installation"],
        "artifact_sha256": subject["object_sha256"]}, "encoding rederivation lost its exact Core or selected owners")
    require(same(sixth.decode(retained_artifact(calls, subject["emission"]["build_receipt"])), build),
            "MCP retained build receipt differs from its original read")
    artifact = snapshot(Path(subject["_retained_object_path"]))[0]
    require(retained_artifact(calls, build["native_artifact"]) == artifact,
            "MCP object bytes differ from original complete read")
    validate_producer(build["native_build"]["producer_receipt"], compiler_binding, canonical, artifact)
    validate_producer(evidence["native_build"]["producer_receipt"], compiler_binding, canonical, artifact)

def require_source_pair(mcp, closure, runtime_sha, hepta_sha):
    require(all(type(value) is str and re.fullmatch("[0-9a-f]{40}", value)
                for value in (runtime_sha, hepta_sha)), "exact source pair required")
    source = closure.get("lineage", {}).get("source")
    require(type(source) is dict and closure.get("hepta_source_sha") == hepta_sha
            and source.get("head") == hepta_sha and source.get("root") == closure.get("hepta_root")
            and source.get("status") == "" and type(source.get("tree")) is str
            and re.fullmatch("[0-9a-f]{40}", source["tree"]),
            "object construction is not the expected clean Hepta source")
    sources = mcp.get("sources")
    require(type(sources) is dict and sources.get("runtime", {}).get("commit") == runtime_sha
            and same(sources.get("hepta"), {"commit": hepta_sha, "tree": source["tree"]})
            and same(mcp.get("sources_after"), sources),
            "ordinary construction and MCP do not bind the same exact source pair")


def mcp_binding(objects_path, mcp_path, runtime_sha, hepta_sha):
    selected, selection_pin = record(objects_path, 8 << 20)
    require(selected.get("schema") == "hepta.runtime.current-object-json-core-object-selection.v1",
            "fresh seventh object selection required")
    actual = select_objects(selected["manifest_selection"]["path"], Path(selected["worker_report"]["path"]).parent)
    require(same(actual, selected), "seventh object selection or its original byte evidence changed")
    mcp, mcp_pin = record(mcp_path, 64 << 20)
    fields(mcp, {"schema": "hepta.runtime.current-v9-module-mcp.v1", "status": "PASS",
        "environment_profile": "github-disposable-ssh-v1", "cleanup_errors": [],
        "complete_object_compiler_selection": selected["identity"]["module_installation"],
        "native_core_selection": selected["identity"], "native_json_selection": selected["identity"],
        "expected_objects_must_come_from_new_local_gate": True,
        "expected_object_pins_are_not_mcp_qualification": True},
        "seventh actual Rust MCP result, cleanup or owner identity differs")
    checks(mcp.get("checks"), MCP_CHECKS)
    fields(mcp.get("scope"), {"selected_profile": WORKER_PROFILE, "development_only": True,
        "object_only": True, "cold_report_sha256": None, "full_cold_qualification_passed": False,
        "generated_object_invocations": 0, "independent_refinement_proved": False,
        "default_profile_changed": False, "production_deployed": False,
        "copied_state_grants_execution_authority": False,
        "complete_object_compiler_selected": True, "complete_object_native_json_core_selected": True,
        "core_native_compile_calls": 1, "json_native_compile_calls": 2, "json_environment_selectors": False,
        "complete_object_construction_native_calls": 34,
        "compiler_installation_native_calls": 3, "previous_profile_qualification_inherited": False,
        "fresh_refusal_preparation_is_retained_replay": False,
        "fresh_refusal_preparation_performed_new_object_codegen": True},
        "seventh MCP authority or finite construction scope differs")
    sources = mcp.get("sources", {})
    require(sources.get("runtime", {}).get("commit") == runtime_sha
            and sources.get("hepta", {}).get("commit") == hepta_sha
            and same(mcp.get("sources_after"), sources), "MCP source pair differs or changed")
    manifest, _ = record(selected["manifest_selection"]["path"], 8 << 20)
    child = read_child(selected["child_object_selection"]["path"])
    closure = child["closure"]
    compiler_binding = compiler_identity(child)
    require_source_pair(mcp, closure, runtime_sha, hepta_sha)
    _, observer = snapshot(Path(closure["hepta_root"]) / sixth.MCP_OBSERVER)
    require(mcp.get("client_sha256") == observer["sha256"], "MCP observer source differs")
    config, _ = record(Path(mcp_path).parent / "runtime-config.json", 1 << 20)
    restarted, _ = record(Path(mcp_path).parent / "runtime-config-restart.json", 1 << 20)
    fresh, _ = record(Path(mcp_path).parent / "runtime-config-fresh-worker.json", 1 << 20)
    require(same(config, restarted) and same(config.get("hia_worker"), fresh.get("hia_worker")),
            "controller restart or fresh worker changed original worker authority")
    worker_config = config.get("hia_worker")
    fields(worker_config, {"selfhost_module_profile": WORKER_PROFILE,
        "selfhost_compiler_manifest": selected["manifest"]["path"],
        "selfhost_compiler_sha256": selected["manifest"]["sha256"],
        "working_directory": closure["hepta_root"], "timeout_seconds": 120,
        "memory_max_bytes": 1073741824,
        "selfhost_module_native_helpers_sha256": selected["identity"]["native_helpers_sha256"]},
        "original MCP worker selection, sole-Core helper or budgets differ")
    pins = mcp.get("installation")
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
            and all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v) for v in pins.values()),
            "original MCP installation identity required")
    require(pins["native_helpers_sha256"] == selected["identity"]["native_helpers_sha256"],
            "MCP installation selected another sole-Core helper")
    pins = {key: pins[key] for key in ("worker_sha256", "backend_sha256", "catalog_sha256")}
    owners = mcp.get("owner_observations")
    require(type(owners) is dict, "all original MCP observations required")
    sessions = mcp.get("transport_sessions")
    require(type(sessions) is list and len(sessions) == 3
            and all(type(s) is dict and exact_int(s.get("returncode"), 0) for s in sessions),
            "all three actual Rust controllers must settle successfully")
    expected = {k: {f: row[f] for f in ("sha256", "bytes")} for k, row in selected["objects"].items()}
    require(same(mcp.get("expected_object_observations"), expected), "MCP expected objects differ from ordinary Worker")
    subjects = mcp.get("subjects")
    require(type(subjects) is dict and set(subjects) == {"word", "complete", "word-fresh-refusals"},
            "MCP omitted an original complete subject or fresh refusal subject")
    for label, subject in subjects.items():
        object_pin = expected["word" if label.startswith("word") else "complete"]
        fields(subject, {"object_sha256": object_pin["sha256"], "object_bytes": object_pin["bytes"],
            "generated_object_invocations": 0}, "actual MCP subject object differs")
        raw, current = snapshot(Path(mcp_path).parent / (label + ".o"))
        require(same({k: current[k] for k in ("sha256", "bytes")}, object_pin),
                "MCP retained original object bytes differ")
        build, _ = record(Path(mcp_path).parent / (label + "-build-receipt.json"), 8 << 20)
        fields(build.get("native_build", {}).get("producer_receipt", {}), {
            "artifact_sha256": digest(raw), "artifact_bytes": len(raw),
            "module_installation": selected["identity"]["module_installation"],
            "native_core_installation": selected["identity"], "native_json_installation": selected["identity"]},
            "MCP build receipt lost exact compiler lineage or raw owners")
        fields(subject.get("context_budget"), {"max_total_wall_ms": 600000, "max_native_wall_ms": 10000},
               "original subject context budget changed")
        admitted = subject.get("admission", {}).get("checks")
        encoded = subject.get("encoding", {}).get("result", {}).get("checks")
        require(type(admitted) is list and len(admitted) == 1 and admitted[0].get("status") == "proved"
                and type(encoded) is list and len(encoded) == 1 and encoded[0].get("status") == "proved",
                "UNKNOWN, unsupported or absent Core/encoding result cannot qualify")
        fields(subject.get("encoding", {}).get("evidence"), {
            "method": "complete_native_rederivation", "bytes_equal": True, "object_identity_equal": True},
            "original complete object re-emission evidence missing")
        mcp_json_observations({**subject, "_retained_object_path": str(Path(mcp_path).parent / (label + ".o"))},
                              mcp["calls"], build, selected["identity"], compiler_binding)
        retained = {}
        for phase in ("source-capture", "import", "core-admission", "emission-original", "encoding"):
            key = label + "-" + phase
            retained[phase] = sixth.mcp_owner(Path(mcp_path).parent, key, owners.get(key),
                                       pins, worker_config, mcp.get("calls"))
        require(owners[label + "-emission-original"]["owner"]["id"] == subject.get("original_worker_id")
                and same(retained["emission-original"]["response"].get("result"), subject.get("emission"))
                and same(retained["core-admission"]["response"].get("result"), subject.get("admission"))
                and same(retained["encoding"]["response"].get("result"), subject["encoding"]["result"]),
                "MCP subject replaced its original receipt or owner")
        if label in ("word", "complete"):
            original = subject.get("original_worker_id")
            require(type(original) is str and original, "MCP original worker identity missing")
            for phase in ("controller_restart", "fresh_worker"):
                replay = subject.get(phase)
                fields(replay, {"original_owner_id": original, "exact_worker_receipt_equal": True,
                    "exact_response_equal": True, "new_codegen_claimed": False}, "original restart replay differs")
                require(type(replay.get("owner_id")) is str and bool(replay["owner_id"])
                        and (replay["owner_id"] == original) is (phase == "controller_restart"),
                        "MCP restarted or fresh owner identity differs")
            require(subject["fresh_worker"].get("retained_build_receipt_bytes_equal") is True,
                    "fresh worker changed retained build receipt")
            for phase in ("controller-restart", "fresh-worker"):
                key = label + "-emission-" + phase
                replay_worker = sixth.mcp_owner(Path(mcp_path).parent, key, owners.get(key),
                                          pins, worker_config, mcp.get("calls"))
                require(same(replay_worker, retained["emission-original"])
                        and owners[key]["owner"]["id"] == subject[phase.replace("-", "_")]["owner_id"],
                        "MCP replay booleans cannot replace original complete worker bytes or owner")
    return selection_pin, mcp_pin



def stage_outcomes(steps, mcp_path, objects_path, runtime_sha, hepta_sha):
    outcomes = {name: (steps[name].get("outcome", "missing")
        if type(steps) is dict and name in steps and type(steps[name]) is dict
        else "missing" if type(steps) is dict and name not in steps else "invalid") for name in STAGES}
    conclusions = {name: (steps[name].get("conclusion", "missing")
        if type(steps) is dict and name in steps and type(steps[name]) is dict else "missing") for name in STAGES}
    passed, selection_pin, mcp_pin, error = False, None, None, None
    try:
        require(all(type(pin) is str and re.fullmatch("[0-9a-f]{40}", pin)
                    for pin in (runtime_sha, hepta_sha)), "exact source pair required")
        selection_pin, mcp_pin = mcp_binding(objects_path, mcp_path, runtime_sha, hepta_sha)
        passed = all(value == "success" for value in outcomes.values()) and all(
            value == "success" for value in conclusions.values())
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    return {"schema": "hepta.runtime.current-object-json-core-ci-stages.v1",
        "status": "PASS" if passed else "HOLD", "required_stage_outcomes": outcomes,
        "required_stage_conclusions": conclusions, "runtime_source": runtime_sha, "hepta_source": hepta_sha,
        "selected_profile": WORKER_PROFILE, "object_selection": selection_pin,
        "mcp_report": mcp_pin, "binding_error": error, "runtime_mcp_qualified": passed,
        "object_only": True, "generated_object_invocations": 0, "production_deployed": False,
        "whole_language_soundness_proved": False, "historical_qualification_inherited": False,
        "job_timeout_minutes": 60, "cold_wall_seconds": 180, "cold_cleanup_seconds": 3,
        "construction_native_calls": {"original_closure": 34, "original_fresh_installation": 3,
            "core_interruption": 1, "json_interruption": 3, "controller_interruption": 3,
            "fresh_core_owner": 1, "fresh_json_owners": 2},
        "native_stage_wall_seconds": 20, "native_stage_cpu_seconds": 10,
        "controller_wall_seconds": 180, "cleanup_seconds": 3,
        "ordinary_worker_seconds": 45, "context_total_wall_ms": 600000,
        "context_native_wall_ms": 10000}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    interrupted = sub.add_parser("interruption")
    interrupted.add_argument("--kind", choices=("core", "json", "controller"), required=True)
    interrupted.add_argument("--observed-exit-code", type=int, required=True)
    for name in ("root", "child-object-selection", "output"):
        interrupted.add_argument("--" + name, type=Path, required=True)
    installed = sub.add_parser("manifest")
    for name in ("root", "child-object-selection", "core-interruption-selection",
                 "json-interruption-selection", "controller-interruption-selection", "output"):
        installed.add_argument("--" + name, type=Path, required=True)
    objects = sub.add_parser("objects")
    for name in ("manifest-selection", "worker-root", "output"):
        objects.add_argument("--" + name, type=Path, required=True)
    outcomes = sub.add_parser("outcomes")
    for name in ("steps-json", "mcp-report", "object-selection", "output"):
        outcomes.add_argument("--" + name, type=Path, required=True)
    outcomes.add_argument("--runtime-sha", required=True)
    outcomes.add_argument("--hepta-sha", required=True)
    args = parser.parse_args(argv)
    outputs = {}
    if args.command == "interruption":
        value = select_interruption(args.root, args.child_object_selection, args.kind, args.observed_exit_code)
    elif args.command == "manifest":
        value = select_manifest(args.root, args.child_object_selection, args.core_interruption_selection,
                                args.json_interruption_selection, args.controller_interruption_selection)
        outputs = {"manifest_sha256": value["manifest"]["sha256"]}
    elif args.command == "objects":
        value = select_objects(args.manifest_selection, args.worker_root)
        outputs = {label + "_object_" + field: row[field]
                   for label, row in value["objects"].items() for field in ("sha256", "bytes")}
    else:
        steps, _ = record(args.steps_json)
        value = stage_outcomes(steps, args.mcp_report, args.object_selection, args.runtime_sha, args.hepta_sha)
    base.write_result(args.output, value, outputs)
    print(json.dumps(value, sort_keys=True))
    return 0 if args.command != "outcomes" or value["runtime_mcp_qualified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

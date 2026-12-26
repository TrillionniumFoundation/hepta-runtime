#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Consume original M3 JSON/Core records without granting native or MCP authority.

The four existing profile consumers remain unchanged. This adapter reconsumes
the original Core lineage and the two additional bounded JSON construction calls.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

BASE_PATH = Path(__file__).resolve().with_name("hia_current_module_core_ci.py")
_spec = importlib.util.spec_from_file_location("hia_current_json_base", BASE_PATH)
base = importlib.util.module_from_spec(_spec)
exec(compile(BASE_PATH.read_bytes(), str(BASE_PATH), "exec"), base.__dict__)
require, record, snapshot = base.require, base.record, base.snapshot
original_pin, same = base.original_pin, base.same_bound_value

KIND = "generation_core_json"
PROFILE = "hia.current-v9-generational-module-native-json-core-compiler-linux-x86_64.v1"
TARGET = "x86_64-unknown-linux-gnu"
WORKER_PROFILE = "module-built-classic-v9-generational-native-json-core-object-development-v1"
PREFIX = "hepta.audit.current-v9-generation-native-json-core-"
MANIFEST_NAME = "module-generation-json-core-manifest.json"
BUILDER = "experiments/hia_compiler_modules_v9_generations/build_json_core_profile.py"
LIMIT = 1 << 20
ROLES = {
    "json_decode": ("json-decode", "examples/hia_bootstrap/json_decode.hepta", "hepta.hia.json-decode-native.v1"),
    "json_canonical": ("json-canonical", "examples/hia_bootstrap/json_canonical.hepta", "hepta.hia.json-canonical-native.v1"),
}
STORAGE = tuple("owned-cfg-m3-compile-" + prefix + "-" + role + ".bin"
                for prefix, _, _ in ROLES.values() for role in ("output", "workspace"))
PRODUCTS = tuple(prefix + suffix for prefix, _, _ in ROLES.values()
                 for suffix in (".input.bin", ".image.bin"))
FILES = frozenset(("json-source-map.json", "private-json-owners.json", "json-build.json",
                  "json-request.json", "json-native.json", "json-owner.json", "json-process-request.json",
                  *PRODUCTS, *STORAGE, *(prefix + ".manifest.json" for prefix, _, _ in ROLES.values())))
# The private fifth profile builds Runtime concurrently with its ordinary
# Worker. Neither a successful early build nor another lane can stand in for it.
RUNTIME_BUILD_STAGE = "generation_core_json_worker"
SHARED_STAGES = tuple(stage for stage in base.COMMON_STAGES if stage != "build")
STAGES = tuple(dict.fromkeys((*SHARED_STAGES, *base.PROFILE_STAGES["generation"][:-1],
                            *base.PROFILE_STAGES["generation_core"][:-1],
                            "generation_core_json_source_controls", "generation_core_json_interrupt",
                            "generation_core_json_build", "generation_core_json_manifest",
                            "generation_core_json_controls", RUNTIME_BUILD_STAGE,
                            "generation_core_json_objects", "generation_core_json_mcp")))
COUNTS = {"original_generation_native_calls_reconciled": 175,
          "original_installation_native_calls_reconciled": 16,
          "original_core_native_calls_reconciled": 1, "json_native_calls_reconciled": 2}


def digest(raw):
    return sha256(raw).hexdigest()


def require_scope(scope):
    require(type(scope) is dict and all(scope.get(key) is False for key in (
        "default_selected", "release_qualified", "execution_authority", "json_environment_selectors",
        "original_generation_records_rewritten", "retained_observation_restores_physical_custody",
        "whole_worker_self_hosted", "general_refinement_proved", "full_cold_qualification_inherited"))
        and scope.get("output_kinds") == ["object"] and scope.get("codegen_kinds") == ["canonical"]
        and scope.get("primitive_schemas") == ["hepta.hia.program.v8", "hepta.hia.program.v9"]
        and scope.get("raw_artifact_callers") == ["agent_program", "agent_candidate_import"]
        and same(scope.get("successful_raw_intake_completed_calls"),
                 {"json_decode": 3, "json_canonical": 1, "core_admission": 1})
        and all(type(scope.get(key)) is int and scope[key] == value for key, value in {
            "raw_bytes_limit": 8 << 20, "raw_nodes_limit": 262144, "edit_depth_limit": 128,
            "core_depth_limit": 64, "native_json_owners": 2, "native_core_owners": 1,
            "baseline_m0_native_build_calls": 38, "generation_native_calls": 175,
            "generation_installation_native_calls": 16, "core_native_compile_calls": 1,
            "json_native_compile_calls": 2, "json_native_compile_wall_seconds": 20,
            "json_native_compile_cpu_seconds": 10, "json_native_compile_address_bytes": 256 << 20,
            "json_native_compile_stack_bytes": 8 << 20, "cleanup_seconds": 3,
            "worker_complete_compiler_object_executions": 0}.items()),
        "private JSON selection must retain its exact bounded object-only scope")


def core_selection_from_file(path):
    selected, observation = record(path)
    require(selected.get("schema") == "hepta.runtime.current-module-core-manifest-selection.v1"
            and selected.get("kind") == "generation_core", "original M3 Core selection required")
    current = base.select_generation_core_manifest(selected["manifest"]["path"], selected["build_report"]["path"],
        selected["generation_manifest_selection"]["path"], selected["interruption_selection"]["path"])
    require(same(current, selected), "original Core selection no longer matches its files")
    core, core_observation = record(selected["manifest"]["path"])
    require(core_observation == selected["manifest"], "original Core manifest bytes changed")
    core_root = Path(selected["manifest"]["path"]).parent
    source_map, _ = record(core_root / "core-source-map.json")
    core_request, _ = record(core_root / "core-request.json")
    core_native, _ = record(core_root / "core-native.json")
    core_admission, _ = record(core_root / "core-admission.manifest.json")
    return {"selected": selected, "selection_observation": observation, "manifest": core,
            "source_files": source_map["files"], "request": core_request,
            "native": core_native, "core_admission": core_admission}


def _aliases(interrupted):
    return {"json-request.json": "request.json",
            "json-native.json": "interrupted-json.json" if interrupted else "native-result.json",
            "json-owner.json": "owner.json", "json-process-request.json": "owner.json.request.json",
            **{name: name for name in (*PRODUCTS, *STORAGE)}}


def _owner(owner, captured, observation, process, process_observation, root, request, request_observation):
    interrupted = request["controlled_interrupt"]
    base.require_owner(owner, -15 if interrupted else 0, 20)
    require(type(captured) is dict and set(captured) == set(owner) | {"receipt_sha256", "supervisor_returncode"}
            and captured.get("receipt_sha256") == observation["sha256"]
            and type(captured.get("supervisor_returncode")) is int
            and captured["supervisor_returncode"] == (1 if interrupted else 0)
            and same({k: v for k, v in captured.items() if k not in ("receipt_sha256", "supervisor_returncode")}, owner)
            and owner.get("status") == ("QUALIFICATION_FAILED" if interrupted else "OWNED_PROCESS_COMPLETED")
            and owner.get("event_overflow") is False and owner.get("interrupted_signals") == []
            and owner.get("subreaper_enabled") is True and owner["cleanup"].get("leader_reaped") is True,
            "original JSON owner receipt and supervisor status required")
    implementation = original_pin(Path(request["root"]) / "tools/hia_selfhost_process_owner.py")
    command = process.get("command")
    require(process.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and owner.get("request_sha256") == process_observation["sha256"]
            and owner.get("implementation_sha256") == process.get("implementation_sha256") == implementation["sha256"]
            and process.get("parent_pid") == owner.get("parent_pid")
            and type(process.get("qualification_seconds")) is int and process["qualification_seconds"] == 20
            and type(process.get("cleanup_seconds")) is int and process["cleanup_seconds"] == 3
            and type(process.get("started_ns")) is int and type(process.get("deadline_ns")) is int
            and process["deadline_ns"] - process["started_ns"] == 20_000_000_000
            and type(command) is list and command and Path(command[0]).is_absolute()
            and command[1:] == ["-I", "-S", "-B", str(Path(request["root"]) / BUILDER),
                "--output", str(root / "native"), "--child", "--request-sha256", request_observation["sha256"]]
            and process.get("cwd") == str(root / "native")
            and process.get("stdout_path") == str(root / "native/child.stdout.raw")
            and process.get("stderr_path") == str(root / "native/child.stderr.raw")
            and process.get("receipt_path") == str(root / "native/owner.json")
            and type(process.get("env")) is dict
            and not any(k.startswith(("HEPTA_", "HIA_")) for k in process["env"]),
            "original JSON process request, source implementation and fixed clock required")


def _native_calls(native, request, request_observation, process, source_map, files, pins):
    require(native.get("schema") == PREFIX + "native.v1"
            and native.get("stage") == "m3-json-owners-compile" and native.get("source_unchanged") is True
            and native.get("request_sha256") == request_observation["sha256"]
            and type(native.get("completed_native_calls")) is int and native["completed_native_calls"] == 2
            and type(native.get("observations")) is list and len(native["observations"]) == 2
            and all(same(native.get(key), request[key]) for key in (
                "core_manifest_pin", "generation", "m3_candidate_pins", "json_source_pins"))
            and native.get("compiler_image_sha256") == request["m3_candidate_pins"]["compiled.elf"]["sha256"]
            and native.get("compiler_payload_sha256") == request["m3_candidate_pins"]["compiled.linked"]["sha256"],
            "two complete JSON calls from the original M3 image required")
    previous = process["started_ns"]
    for (role, (prefix, source_path, _schema)), row in zip(ROLES.items(), native["observations"]):
        source, image = files[prefix + ".input.bin"], files[prefix + ".image.bin"]
        call = "m3-compile-" + prefix
        require(same(request["json_source_pins"][role],
                     original_pin(Path(request["root"]) / source_path))
                and digest(source) == request["json_source_pins"][role]["sha256"] == source_map[source_path]["sha256"]
                and type(row.get("core_u32")) is int and row["core_u32"] == len(image) and 0 < len(image) <= LIMIT
                and row.get("name") == call and row.get("image_sha256") == native["compiler_image_sha256"]
                and row.get("source_sha256") == digest(source)
                and type(row.get("C_status")) is int and row["C_status"] == 0
                and row.get("ABI") == "three-logical-16-byte-slots-and-result"
                and all(row.get(key) is True for key in ("source_unchanged", "slots_unchanged",
                    "guards_unchanged", "actual_backings_disjoint", "Core_result_zero_extended_u32"))
                and type(row.get("native_started_ns")) is int and type(row.get("native_finished_ns")) is int
                and previous <= row["native_started_ns"] <= row["native_finished_ns"] < process["deadline_ns"],
                "actual JSON call source, result, ABI or original interval changed")
        previous = row["native_finished_ns"]
        for buffer_role in ("output", "workspace"):
            name = "owned-cfg-" + call + "-" + buffer_role + ".bin"
            raw = files[name]
            identity = row.get(buffer_role + "_identity")
            pin = pins[name]["identity"]
            expected = dict(zip(("dev", "ino", "mode", "uid", "gid", "nlink", "size"), pin[:7]))
            require(row.get(buffer_role + "_storage") == name and same(identity, expected)
                    and len(raw) == LIMIT + 32 and raw[:16] == b"\xa7" * 16 and raw[-16:] == b"\x7a" * 16
                    and digest(raw[16:-16]) == row.get(buffer_role + "_sha256"),
                    "complete original JSON guarded storage and physical identity required")
            if buffer_role == "output":
                require(raw[16:-16] == image + b"\xa5" * (LIMIT - len(image)),
                        "JSON product must be the actual output prefix with unchanged tail")


def json_records(root, core_selection, interrupted):
    prior = core_selection_from_file(core_selection)
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root, "canonical JSON construction root required")
    result, result_observation = record(root / "installation-result.json")
    proof, proof_observation = record(root / "json-build.json")
    request, request_observation = record(root / "native/request.json")
    native, native_observation = record(root / "native" / ("interrupted-json.json" if interrupted else "native-result.json"))
    owner, owner_observation = record(root / "native/owner.json")
    process, process_observation = record(root / "native/owner.json.request.json")
    source_map, before = record(root / "source-before.json", LIMIT)
    _, after = snapshot(root / "source-after.json", LIMIT)
    core_pin = original_pin(prior["selected"]["manifest"]["path"])
    require(result.get("schema") == PREFIX + "build.v1"
            and result.get("head") == prior["manifest"]["checkout"]["head"]
            and result.get("controlled_interrupt_requested") is interrupted
            and result.get("actual_m3_json_compiler_executed") is True
            and result.get("original_guarded_storage_reconciled_after_ECHILD") is True
            and result.get("full_cold_qualification_inherited") is False
            and type(result.get("worker_complete_compiler_object_executions")) is int
            and result["worker_complete_compiler_object_executions"] == 0
            and all(type(result.get(k)) is int and result[k] == value for k, value in COUNTS.items()),
            "JSON construction must reconcile its actual 175/16/1/2 lineage")
    require(set(request) == {"schema", "root", "checkout", "source_map_sha256", "core_manifest",
        "core_manifest_pin", "generation", "m3_candidate_pins", "json_source_pins", "controlled_interrupt"}
        and request["schema"] == PREFIX + "request.v1"
        and same(request["checkout"], prior["manifest"]["checkout"])
        and request["root"] == prior["manifest"]["checkout"]["root"]
        and request["core_manifest"] == prior["selected"]["manifest"]["path"]
        and same(request["core_manifest_pin"], core_pin)
        and same(request["generation"], prior["request"]["generation"])
        and same(request["m3_candidate_pins"], prior["request"]["m3_candidate_pins"])
        and request["controlled_interrupt"] is interrupted
        and type(request["json_source_pins"]) is dict and set(request["json_source_pins"]) == set(ROLES)
        and request["source_map_sha256"] == before["sha256"] == after["sha256"]
        and before["bytes"] == after["bytes"]
        and source_map.get("schema") == PREFIX + "source-map.v1"
        and same(source_map.get("files"), prior["source_files"]),
        "JSON request must retain the same original Core source closure and physical input")
    _owner(owner, result.get("owner"), owner_observation, process, process_observation, root, request, request_observation)
    require_scope(proof.get("scope"))
    require(proof.get("schema") == result["schema"]
            and proof.get("status") == ("CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED" if interrupted else "CURRENT_M3_NATIVE_JSON_BUILD_PASS")
            and same(proof.get("checkout"), request["checkout"]) and same(proof.get("owner"), result["owner"])
            and same(proof.get("core_manifest_pin"), core_pin)
            and same(proof.get("generation"), request["generation"])
            and proof.get("request_sha256") == request_observation["sha256"]
            and proof.get("native_sha256") == native_observation["sha256"]
            and proof.get("source_map_sha256") == before["sha256"]
            and proof.get("builder_sha256") == source_map["files"][BUILDER]["sha256"]
            and proof.get("source_unchanged") is True
            and proof.get("original_guarded_storage_reconciled_after_ECHILD") is True
            and proof.get("physical_custody_restored_by_publication") is False
            and all(type(proof.get(k)) is int and proof[k] == value for k, value in COUNTS.items()),
            "original JSON proof must bind its exact inputs, process originals and completed calls")
    aliases = _aliases(interrupted)
    pins = proof.get("native_artifact_pins")
    require(type(pins) is dict and set(pins) == set(aliases), "closed original JSON artifact set required")
    files = {}
    for name, original in aliases.items():
        path = root / "native" / original
        limit = LIMIT + 32 if name in STORAGE else LIMIT
        require(same(pins[name], original_pin(path, limit)), "original JSON artifact custody changed")
        files[name], _ = snapshot(path, limit)
    _native_calls(native, request, request_observation, process, source_map["files"], files, pins)
    return result, proof, native, prior, {"root": str(root), "core_manifest_selection": prior["selection_observation"],
        "result": result_observation, "json_build": proof_observation, "request": request_observation,
        "native": native_observation, "source_before": before, "source_after": after}


def select_interruption(root, core_selection, observed_exit_code):
    require(type(observed_exit_code) is int and observed_exit_code == 1, "actual builder refusal exit code required")
    result, _, _, _, observations = json_records(root, core_selection, True)
    require(result.get("status") == "HOLD" and result.get("reason") == "CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED"
            and result.get("manifest_published") is False
            and all(not os.path.lexists(Path(root) / name) for name in (
                "installation-files", ".installation-files-staging", "native/native-result.json")),
            "controlled JSON interruption must expose no selectable publication")
    return {"schema": "hepta.runtime.current-generation-json-core-interruption-selection.v1",
            "kind": KIND, "status": "PASS_EXPECTED_REFUSAL", "observed_exit_code": 1,
            **observations, "selection_only": True, "mcp_qualification_inherited": False}


def owner_bindings(path, native, prior, members):
    parent = Path(path).parent
    compiler = native["compiler_image_sha256"]
    original_core_path = Path(prior["selected"]["manifest"]["path"]).parent
    core = prior["core_admission"]
    binding = {"compiler_sha256": compiler, "core_admission_identity": {
        "schema": "hepta.hia.core-admission-native.v1", "host": "linux-x86_64-lp64",
        "manifest_path": str(original_core_path / "core-admission.manifest.json"),
        "manifest_sha256": prior["manifest"]["files"]["core-admission.manifest.json"]["sha256"],
        "source_sha256": core["source_sha256"], "image_path": str(original_core_path / core["image_path"]),
        "image_sha256": core["image_sha256"], "compiler_sha256": core["compiler_sha256"]}}
    require(core["compiler_sha256"] == compiler, "all three owners require the same actual M3 compiler")
    for role, (prefix, source, schema) in ROLES.items():
        value, _ = record(parent / (prefix + ".manifest.json"))
        expected = {"schema": schema, "source_sha256": prior["source_files"][source]["sha256"],
            "image_path": prefix + ".image.bin", "image_sha256": members[prefix + ".image.bin"]["sha256"],
            "compiler_sha256": compiler}
        require(same(value, expected), "private JSON manifest differs from its original compiled subject")
        binding[role + "_identity"] = {"schema": schema, "host": "linux-x86_64-lp64",
            "manifest_path": str(parent / (prefix + ".manifest.json")),
            "manifest_sha256": members[prefix + ".manifest.json"]["sha256"],
            "source_sha256": value["source_sha256"], "image_path": str(parent / value["image_path"]),
            "image_sha256": value["image_sha256"], "compiler_sha256": compiler}
    descriptor, observation = record(parent / "private-json-owners.json")
    require(same(descriptor, {"schema": "hepta.hia.m3-private-json-owners.v1", "target": TARGET,
        "json_environment_selectors": False, "core_manifest": str(original_core_path / "core-admission.manifest.json"),
        "core_manifest_sha256": binding["core_admission_identity"]["manifest_sha256"],
        "private_json_owners": {role: {"manifest_path": prefix + ".manifest.json",
            "manifest_sha256": members[prefix + ".manifest.json"]["sha256"]} for role, (prefix, _, _) in ROLES.items()},
        "compiler_sha256": compiler}), "private descriptor must bind exactly these three same-M3 owners")
    return observation["sha256"], binding


def select_manifest(path, build_report, core_selection, interruption_selection):
    interrupted, interrupted_observation = record(interruption_selection)
    require(same(interrupted, select_interruption(interrupted["root"], core_selection, 1)),
            "JSON interruption selection no longer matches its originals")
    root = Path(build_report).parent
    require(Path(build_report).name == "installation-result.json"
            and root != Path(interrupted["root"]) and root not in Path(interrupted["root"]).parents
            and Path(interrupted["root"]) not in root.parents, "JSON recovery requires a fresh independent directory")
    result, proof, native, prior, observations = json_records(root, core_selection, False)
    manifest, observation = record(path, LIMIT)
    require(Path(path) == root / "installation-files" / MANIFEST_NAME
            and result.get("status") == "CURRENT_M3_NATIVE_JSON_CORE_COMPOSITION_PUBLISHED"
            and result.get("manifest_published") is True and result.get("manifest") == str(path)
            and result.get("manifest_sha256") == observation["sha256"]
            and set(manifest) == {"schema", "profile", "target", "qualification", "scope", "checkout",
                "source_map_sha256", "core_manifest", "core_manifest_pin", "files"}
            and manifest["schema"] == PREFIX + "installation.v1" and manifest["profile"] == PROFILE
            and manifest["target"] == TARGET and manifest["qualification"] == "development"
            and same(manifest["scope"], proof["scope"]) and same(manifest["checkout"], proof["checkout"])
            and manifest["source_map_sha256"] == proof["source_map_sha256"]
            and manifest["core_manifest"] == prior["selected"]["manifest"]["path"]
            and same(manifest["core_manifest_pin"], proof["core_manifest_pin"]),
            "private JSON manifest must be this exact completed recovery")
    members = manifest["files"]
    require(type(members) is dict and set(members) == FILES, "closed seventeen-file JSON publication required")
    for name, pin in members.items():
        _, actual = snapshot(Path(path).parent / name, LIMIT + 32 if name in STORAGE else LIMIT)
        require(same(pin, {key: actual[key] for key in ("bytes", "sha256")}), "published JSON artifact bytes changed")
        if name in proof["native_artifact_pins"]:
            require(same(pin, {key: proof["native_artifact_pins"][name][key] for key in ("bytes", "sha256")}),
                    "published JSON bytes differ from original owned files")
    require(sum(value["bytes"] for value in members.values()) <= 8 << 20
            and members["json-build.json"] == {key: observations["json_build"][key] for key in ("bytes", "sha256")}
            and members["json-source-map.json"] == {key: observations["source_after"][key] for key in ("bytes", "sha256")},
            "JSON publication must retain its original proof and source map")
    descriptor, owners = owner_bindings(path, native, prior, members)
    return {"schema": "hepta.runtime.current-generation-json-core-manifest-selection.v1", "kind": KIND,
        "manifest": observation, "build_report": observations["result"],
        "core_manifest_selection": observations["core_manifest_selection"],
        "interruption_selection": interrupted_observation, "native_helpers": prior["selected"]["native_helpers"],
        "private_json_owner_descriptor_sha256": descriptor, "owner_binding": owners,
        "selection_only": True, "mcp_qualification_inherited": False}


def selection_from_file(path):
    selected, observation = record(path)
    require(selected.get("schema") == "hepta.runtime.current-generation-json-core-manifest-selection.v1"
            and selected.get("kind") == KIND, "the fifth-profile manifest selection is required")
    current = select_manifest(selected["manifest"]["path"], selected["build_report"]["path"],
                              selected["core_manifest_selection"]["path"], selected["interruption_selection"]["path"])
    require(same(current, selected), "private JSON selection no longer matches all original files")
    return current, observation


def select_objects(selection_path, worker_root):
    selected, _ = selection_from_file(selection_path)
    root = Path(worker_root)
    worker, observation = record(root / "report.json", 64 << 20)
    scope, complete = worker.get("scope", {}), worker.get("complete_compiler", {})
    require(worker.get("schema") == PREFIX + "installed-worker-local.v1"
            and worker.get("status") == "ACTUAL_INSTALLED_CURRENT_V9_GENERATION_NATIVE_JSON_CORE_WORKER_TOOL_PATH_PASS"
            and worker.get("manifest_sha256") == selected["manifest"]["sha256"]
            and worker.get("checks") and all(value is True for value in worker["checks"].values())
            and scope.get("object_only") is True and type(scope.get("generated_object_invocations")) is int
            and scope["generated_object_invocations"] == 0 and scope.get("rust_mcp_exercised") is False
            and type(complete.get("native_target_executions")) is int and complete["native_target_executions"] == 0
            and complete.get("complete_compiler_object_emitted") is True
            and complete.get("fresh_worker_request_replay_equal") is True,
            "fifth object selection requires its complete ordinary-worker observations")
    composition = worker.get("native_json_installation", {})
    require(composition.get("profile") == PROFILE and composition.get("manifest_sha256") == selected["manifest"]["sha256"]
            and composition.get("private_json_owner_descriptor_sha256") == selected["private_json_owner_descriptor_sha256"]
            and same(composition.get("owner_binding"), selected["owner_binding"])
            and worker.get("installation", {}).get("native_helpers_sha256") == selected["native_helpers"]["sha256"],
            "worker must bind the three private owners and the original sole-Core helper separately")
    objects = {}
    for name, filename, receipt in (("word", "candidate.o", "build-receipt.json"),
                                    ("complete", "complete-compiler.o", "complete-compiler-build.json")):
        _, obj = snapshot(root / filename, LIMIT)
        build, build_observation = record(root / receipt)
        produced = build.get("native_build", {}).get("producer_receipt", {})
        require(build.get("output_kind") == "object" and build.get("native_artifact", {}).get("sha256") == obj["sha256"]
                and produced.get("artifact_sha256") == obj["sha256"]
                and type(produced.get("artifact_bytes")) is int and produced["artifact_bytes"] == obj["bytes"]
                and same(produced.get("native_json_installation"), composition),
                "actual fifth-profile object differs from its retained three-owner receipt")
        objects[name] = {**obj, "build_receipt": build_observation}
    return {"schema": "hepta.runtime.current-module-core-object-selection.v2", "kind": KIND,
        "selected_profile": WORKER_PROFILE, "manifest": selected["manifest"], "worker_report": observation,
        "objects": objects, "private_json_owner_descriptor_sha256": selected["private_json_owner_descriptor_sha256"],
        "owner_binding": selected["owner_binding"], "object_only": True, "generated_object_invocations": 0,
        "object_pins_are_not_mcp_qualification": True}


def mcp_owner_binding(objects_path, mcp):
    selected, observation = record(objects_path)
    require(selected.get("schema") == "hepta.runtime.current-module-core-object-selection.v2"
            and selected.get("kind") == KIND and selected.get("selected_profile") == WORKER_PROFILE
            and selected.get("object_only") is True
            and type(selected.get("generated_object_invocations")) is int
            and selected["generated_object_invocations"] == 0
            and selected.get("object_pins_are_not_mcp_qualification") is True,
            "the original fifth-profile object selection is required")
    _, manifest_observation = snapshot(selected["manifest"]["path"])
    require(same(manifest_observation, selected["manifest"]), "selected outer manifest changed before MCP outcome")
    worker, worker_observation = record(selected["worker_report"]["path"], 64 << 20)
    require(same(worker_observation, selected["worker_report"]), "selected ordinary worker record changed")
    identity = worker.get("native_json_installation", {})
    require(type(identity) is dict and set(identity) == {
        "schema", "profile", "manifest_sha256", "source_map_sha256", "qualification", "scope",
        "native_core_installation", "private_json_owner_descriptor_sha256", "owner_binding"}
        and identity.get("schema") == PREFIX + "installation.v1" and identity.get("profile") == PROFILE
        and identity.get("qualification") == "development"
        and identity.get("manifest_sha256") == selected["manifest"]["sha256"]
        and identity.get("private_json_owner_descriptor_sha256") == selected["private_json_owner_descriptor_sha256"]
        and same(identity.get("owner_binding"), selected["owner_binding"])
        and identity.get("native_core_installation", {}).get("native_helpers_sha256")
            == worker.get("installation", {}).get("native_helpers_sha256")
        and same(mcp.get("native_json_selection"), identity),
        "actual MCP must bind the exact outer identity, descriptor and three original owners")
    require_scope(identity["scope"])
    require(set(selected.get("objects", {})) == {"word", "complete"}, "both selected objects are required")
    for row in selected["objects"].values():
        _, current_object = snapshot(row["path"], LIMIT)
        require(same(current_object, {key: value for key, value in row.items() if key != "build_receipt"}),
                "selected object changed before MCP outcome")
        build, current_receipt = record(row["build_receipt"]["path"])
        produced = build.get("native_build", {}).get("producer_receipt", {})
        require(same(current_receipt, row["build_receipt"])
                and same(produced.get("native_json_installation"), identity)
                and produced.get("artifact_sha256") == row["sha256"]
                and type(produced.get("artifact_bytes")) is int and produced["artifact_bytes"] == row["bytes"],
                "original object receipt and owner binding must remain unchanged")
    return observation


def stage_outcomes(steps, mcp_path, objects_path, runtime_sha, hepta_sha):
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in STAGES}
    passed, observation, object_observation, error = False, None, None, None
    early_build = steps.get("build", {}).get("outcome", "missing")
    runtime_digest = None
    try:
        mcp, observation = record(mcp_path, 64 << 20)
        runtime_digest = steps.get(RUNTIME_BUILD_STAGE, {}).get("outputs", {}).get("runtime_binary_sha256")
        require(early_build == "skipped" and type(runtime_digest) is str
                and re.fullmatch(r"[0-9a-f]{64}", runtime_digest)
                and runtime_digest == mcp.get("runtime_binary_sha256"),
                "fifth MCP must use the exact binary built alongside this Worker")
        object_observation = mcp_owner_binding(objects_path, mcp)
        scope = mcp.get("scope", {})
        passed = (mcp.get("schema") == "hepta.runtime.current-v9-module-mcp.v1"
            and mcp.get("status") == "PASS" and mcp.get("checks")
            and all(value is True for value in mcp["checks"].values()) and mcp.get("cleanup_errors") == []
            and scope.get("selected_profile") == WORKER_PROFILE and scope.get("object_only") is True
            and type(scope.get("generated_object_invocations")) is int and scope["generated_object_invocations"] == 0
            and scope.get("production_deployed") is False
            and mcp.get("sources", {}).get("runtime", {}).get("commit") == runtime_sha
            and mcp.get("sources", {}).get("hepta", {}).get("commit") == hepta_sha)
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    passed = bool(passed and all(value == "success" for value in outcomes.values())
                  and all(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin) for pin in (runtime_sha, hepta_sha)))
    return {"schema": "hepta.runtime.current-generation-json-core-ci-stages.v1",
        "status": "PASS" if passed else "HOLD", "required_stage_outcomes": outcomes,
        "runtime_source": runtime_sha, "hepta_source": hepta_sha, "selected_profile": WORKER_PROFILE,
        "early_build_outcome": early_build, "runtime_build_stage": RUNTIME_BUILD_STAGE,
        "runtime_binary_sha256": runtime_digest,
        "mcp_report": observation, "object_selection": object_observation,
        "mcp_report_read_error": error, "runtime_mcp_qualified": passed,
        "object_only": True, "generated_object_invocations": 0, "production_deployed": False,
        "historical_qualification_inherited": False, "job_timeout_minutes": 60,
        "required_native_calls": {"generation": 175, "interruption": 16, "recovery": 16,
                                 "core_interruption": 1, "core_recovery": 1,
                                 "json_interruption": 2, "json_recovery": 2}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    interruption = sub.add_parser("interruption")
    interruption.add_argument("--root", type=Path, required=True)
    interruption.add_argument("--core-manifest-selection", type=Path, required=True)
    interruption.add_argument("--observed-exit-code", type=int, required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--path", type=Path, required=True)
    manifest.add_argument("--build-report", type=Path, required=True)
    manifest.add_argument("--core-manifest-selection", type=Path, required=True)
    manifest.add_argument("--interruption-selection", type=Path, required=True)
    objects = sub.add_parser("objects")
    objects.add_argument("--manifest-selection", type=Path, required=True)
    objects.add_argument("--worker-root", type=Path, required=True)
    outcomes = sub.add_parser("outcomes")
    outcomes.add_argument("--steps-json", type=Path, required=True)
    outcomes.add_argument("--mcp-report", type=Path, required=True)
    outcomes.add_argument("--object-selection", type=Path, required=True)
    outcomes.add_argument("--runtime-sha", required=True)
    outcomes.add_argument("--hepta-sha", required=True)
    for command in (interruption, manifest, objects, outcomes):
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "interruption":
        value = select_interruption(args.root, args.core_manifest_selection, args.observed_exit_code)
        outputs = {"interruption_selection": str(args.output)}
    elif args.command == "manifest":
        value = select_manifest(args.path, args.build_report, args.core_manifest_selection, args.interruption_selection)
        outputs = {"manifest": value["manifest"]["path"], "manifest_sha256": value["manifest"]["sha256"],
                   "native_helpers_manifest": value["native_helpers"]["path"],
                   "native_helpers_sha256": value["native_helpers"]["sha256"],
                   "manifest_selection": str(args.output)}
    elif args.command == "objects":
        value = select_objects(args.manifest_selection, args.worker_root)
        outputs = {name + "_object_" + field: row[field] for name, row in value["objects"].items()
                   for field in ("bytes", "sha256")}
        outputs["object_selection"] = str(args.output)
    else:
        steps, _ = record(args.steps_json)
        value = stage_outcomes(steps, args.mcp_report, args.object_selection, args.runtime_sha, args.hepta_sha)
        outputs = {"qualified": str(value["runtime_mcp_qualified"]).lower()}
    base.write_result(args.output, value, outputs)
    print(json.dumps({"command": args.command, "output": str(args.output), **outputs}, sort_keys=True))
    return 0 if args.command != "outcomes" or value["runtime_mcp_qualified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())


#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Select actual CI inputs and retain outcomes; never compile or qualify by itself.

The workflow runs each original owner with its unchanged limits. These small
adapters only read its completed files, derive current artifact pins, and refuse
to summarize missing or failed stages as qualification.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

PROFILES = {
    "module": "module-built-classic-v9-object-development-v1",
    "core": "module-built-classic-v9-native-core-object-development-v1",
    "generation": "module-built-classic-v9-generational-object-development-v1",
    "generation_core": "module-built-classic-v9-generational-native-core-object-development-v1",
}
COMMON_STAGES = ("runtime_checkout", "pair", "hepta_checkout", "python", "identities", "dependencies",
                 "catalog", "contracts", "ci_controls", "source_controls", "rust", "build", "cold",
                 "module_build", "module_pin", "bridge", "admission", "module_worker")
PROFILE_STAGES = {
    "module": ("module_objects", "module_mcp"),
    "core": ("core_build", "core_pin", "core_controls", "core_worker", "core_objects", "core_mcp"),
    "generation": ("generation_controls", "generation_run", "generation_pin",
                   "generation_interrupt", "generation_build", "generation_manifest",
                   "generation_worker", "generation_objects", "generation_mcp"),
    "generation_core": ("generation_core_source_controls", "generation_core_interrupt",
                        "generation_core_build", "generation_core_manifest", "generation_core_controls",
                        "generation_core_worker", "generation_core_objects", "generation_core_mcp"),
}
# The original two-profile v2 outcome remains byte-compatible in shape. M3 has
# a separate outcome so a completed M0/Core chain cannot stand in for M3.
STAGES = COMMON_STAGES + PROFILE_STAGES["core"] + PROFILE_STAGES["module"]
BUILD_STATUSES = {
    "module": ("CURRENT_V9_MODULE_WORKER_INSTALLATION_PASS",
               "hia.current-v9-module-compiler-linux-x86_64.v1"),
    "core": ("CURRENT_V9_NATIVE_CORE_COMPOSITION_PUBLISHED",
             "hia.current-v9-module-native-core-compiler-linux-x86_64.v1"),
    "generation": ("CURRENT_V9_GENERATION_INSTALLATION_PUBLISHED",
                   "hia.current-v9-generational-module-compiler-linux-x86_64.v1"),
    "generation_core": ("CURRENT_M3_NATIVE_CORE_COMPOSITION_PUBLISHED",
                        "hia.current-v9-generational-module-native-core-compiler-linux-x86_64.v1"),
}
WORKER_REPORTS = {
    "module": ("hepta.audit.current-v9-module-installed-worker-local.v1",
               "ACTUAL_INSTALLED_CURRENT_V9_MODULE_WORKER_TOOL_PATH_PASS"),
    "core": ("hepta.audit.current-v9-module-native-core-installed-worker-local.v1",
             "ACTUAL_INSTALLED_CURRENT_V9_MODULE_NATIVE_CORE_WORKER_TOOL_PATH_PASS"),
    "generation": ("hepta.audit.current-v9-generation-installed-worker-local.v1",
                   "ACTUAL_INSTALLED_CURRENT_V9_GENERATION_WORKER_TOOL_PATH_PASS"),
    "generation_core": ("hepta.audit.current-v9-generation-native-core-installed-worker-local.v1",
                        "ACTUAL_INSTALLED_CURRENT_V9_GENERATION_NATIVE_CORE_WORKER_TOOL_PATH_PASS"),
}
GENERATION_PLAN = (("m0-interruption", 1), ("m0-slot", 14), ("m0-flat-1", 10),
                   ("m0-flat-2", 6)) + tuple(
    (f"m{generation}-{kind}", count) for generation in (1, 2, 3)
    for kind, count in (("owners", 8), ("modules", 10), ("slot", 14), ("flat-1", 10), ("flat-2", 6)))
OWNED_OVERLAP_PAIRS = {
    "module_core": ("owned_module_core", ("module_mcp", "core_worker")),
    "core_generation": ("owned_core_generation", ("core_mcp", "generation_worker")),
    "generation_generation_core": ("owned_generation_generation_core",
                                    ("generation_mcp", "generation_core_worker")),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot(path, limit=8 << 20):
    path = Path(path)
    require(not path.is_symlink(), "artifact must be an ordinary file")
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
            "artifact must be a nonempty bounded ordinary file")
    raw = path.read_bytes()
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and len(raw) == before.st_size, "artifact changed while selecting its bytes")
    return raw, {"path": str(path.absolute()), "sha256": sha256(raw).hexdigest(), "bytes": len(raw)}


def record(path, limit=8 << 20):
    raw, observation = snapshot(path, limit)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    def invalid_constant(value):
        raise ValueError("non-JSON numeric constant: " + value)
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    require(type(value) is dict, "JSON record must be an object")
    return value, observation


def select_source(path):
    pair, observation = record(path)
    pin = pair.get("hepta_source_sha")
    require(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin) is not None,
            "source pair requires one complete exact Hepta commit")
    return {"schema": "hepta.runtime.current-module-core-source-selection.v1",
            "pair": observation, "hepta_source_sha": pin, "qualification_inherited": False}


def select_manifest(kind, path, build_report, *, generation_selection=None, interruption_selection=None,
                    generation_manifest_selection=None):
    if kind == "generation":
        return select_generation_manifest(path, build_report, generation_selection, interruption_selection)
    if kind == "generation_core":
        return select_generation_core_manifest(path, build_report, generation_manifest_selection,
                                               interruption_selection)
    manifest, observation = record(path)
    build, report_observation = record(build_report, 64 << 20)
    status, profile = BUILD_STATUSES[kind]
    require(build.get("status") == status and build.get("source_unchanged") is True
            and manifest.get("profile") == profile and manifest.get("qualification") == "development",
            "manifest must come from the completed matching current build")
    if kind == "core":
        require(build.get("result", {}).get("manifest_sha256") == observation["sha256"],
                "composition build does not bind these exact manifest bytes")
    else:
        # The module builder publishes the complete original report as a pinned
        # installation member; unlike the composition report it has no result.
        bound_report = manifest.get("files", {}).get("build-observations.json", {})
        require(bound_report.get("sha256") == report_observation["sha256"]
                and bound_report.get("bytes") == report_observation["bytes"],
                "module manifest does not bind the original completed build report")
    return {"schema": "hepta.runtime.current-module-core-manifest-selection.v1", "kind": kind,
            "manifest": observation, "build_report": report_observation,
            "selection_only": True, "mcp_qualification_inherited": False}


def require_owner(owner, returncode, wall_seconds):
    cleanup = owner.get("cleanup", {})
    require(owner.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and type(owner.get("returncode")) is int and owner["returncode"] == returncode
            and owner.get("qualification_started") is True
            and owner.get("timed_out") is False and owner.get("exit_observed_before_deadline") is True
            and owner.get("qualification_seconds") == wall_seconds and owner.get("cleanup_seconds") == 3
            and cleanup.get("observed_echild") is True and cleanup.get("complete") is True
            and cleanup.get("errors") == [] and cleanup.get("remaining_direct_children") == [],
            "original owner deadline, return status and complete ECHILD cleanup required")


def select_generations(root, module_manifest, hepta_root, expected_head, expected_tree):
    root, module_manifest, hepta_root = map(Path, (root, module_manifest, hepta_root))
    require(all(path.is_absolute() and path.resolve(strict=True) == path
                for path in (root, module_manifest, hepta_root))
            and all(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin)
                    for pin in (expected_head, expected_tree)), "canonical exact generation inputs required")
    # Reuse the existing fresh-M0 consumer, then bind its actual publication.
    m0 = select_manifest("module", module_manifest, module_manifest.parent.parent / "report.json")
    publication, publication_observation = record(module_manifest.parent.parent / "installation-result.json")
    require(publication.get("status") == "CURRENT_V9_MODULE_WORKER_INSTALLATION_PUBLISHED"
            and type(publication.get("native_calls")) is int and publication["native_calls"] == 38
            and publication.get("manifest_sha256") == m0["manifest"]["sha256"],
            "fresh M0 must have published these manifest bytes after all 38 calls")
    inputs, input_observation = record(root / "inputs.json")
    result, result_observation = record(root / "result.json")
    report, report_observation = record(root / "report.json", 64 << 20)
    baseline = {"root": str(hepta_root), "head": expected_head, "tree": expected_tree, "status": ""}
    require(all(value.get("schema") == "hepta.audit.installed-v9-generations.v2"
                and value.get("profile") == "hia.experimental-installed-v9-generations.v2"
                for value in (inputs, result, report))
            and inputs.get("baseline") == baseline and report.get("baseline") == baseline
            and inputs.get("implementation", {}).get("checkout") == baseline
            and inputs.get("module_manifest") == str(module_manifest)
            and inputs.get("module_manifest_sha256") == m0["manifest"]["sha256"]
            and inputs.get("m0_selection", {}).get("manifest_sha256") == m0["manifest"]["sha256"],
            "generations must select this fresh M0 and the exact current source")
    require(result.get("status") == "EXPERIMENT_COMPLETED" and report.get("status") == "PASS"
            and all(type(value.get("completed_native_calls")) is int
                    and value["completed_native_calls"] == 175
                    and type(value.get("completed_transitions")) is int
                    and value["completed_transitions"] == 3 for value in (result, report))
            and report.get("inputs_sha256") == input_observation["sha256"]
            and result.get("report_sha256") == report_observation["sha256"]
            and report.get("all_published_products_reconciled_after_ECHILD") is True,
            "complete 19-stage/175-call generation records and their exact byte bindings required")
    stages = report.get("stages", [])
    require(type(stages) is list and len(stages) == len(GENERATION_PLAN), "all 19 original stages required")
    for row, (name, count) in zip(stages, GENERATION_PLAN):
        status = "INTERRUPTION_OBSERVED_NOT_ADMITTED" if name == "m0-interruption" else "ADMITTED"
        require(row.get("stage") == name and row.get("status") == status
                and type(row.get("native_calls")) is int and row["native_calls"] == count
                and row.get("native_calls_reconciled") is True,
                "each original generation admission and call count must match")
    budgets = report.get("budgets", {})
    require(all(budgets.get(key) == value for key, value in {
        "controller_wall_seconds": 180, "stage_wall_seconds": 20, "stage_cpu_seconds": 10,
        "address_space_bytes": 256 << 20, "stack_bytes": 8 << 20, "cleanup_seconds": 3}.items()),
        "original generation budgets required")
    require_owner(result.get("owner", {}), 0, 180)
    require(type(stages[15].get("admission_sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", stages[15]["admission_sha256"]),
            "the original M3 module admission requires its exact pin")
    return {"schema": "hepta.runtime.current-generation-input-selection.v1", "kind": "generation",
        "generation_root": str(root), "baseline": baseline, "module_manifest": m0["manifest"],
        "m0_publication": publication_observation, "inputs": input_observation,
        "result": result_observation, "report": report_observation,
        "m3_admission_sha256": stages[15]["admission_sha256"],
        "completed_transitions": 3, "completed_stages": 19, "completed_native_calls": 175,
        "selection_only": True, "mcp_qualification_inherited": False}


def generation_selection_from_file(path):
    selected, observation = record(path)
    require(selected.get("schema") == "hepta.runtime.current-generation-input-selection.v1",
            "an original generation selection is required")
    baseline = selected["baseline"]
    current = select_generations(selected["generation_root"], selected["module_manifest"]["path"],
                                 baseline["root"], baseline["head"], baseline["tree"])
    require(current == selected, "generation selection no longer describes its original files")
    return current, observation


def generation_installation_records(root, selected, interrupted):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root, "canonical installation root required")
    result, result_observation = record(root / "installation-result.json")
    request, request_observation = record(root / "native/request.json")
    native, native_observation = record(root / "native" / (
        "interrupted-installation.json" if interrupted else "native-result.json"))
    _, before = snapshot(root / "source-before.json")
    _, after = snapshot(root / "source-after.json")
    require(result.get("schema") == "hepta.audit.current-v9-generation-installation-build.v1"
            and result.get("head") == selected["baseline"]["head"]
            and result.get("controlled_interrupt_requested") is interrupted
            and type(result.get("installation_native_calls_reconciled")) is int
            and result["installation_native_calls_reconciled"] == 16
            and type(result.get("original_generation_native_calls_reconciled")) is int
            and result["original_generation_native_calls_reconciled"] == 175
            and result.get("original_guarded_storage_reconciled_after_ECHILD") is True
            and type(result.get("worker_complete_compiler_object_executions")) is int
            and result["worker_complete_compiler_object_executions"] == 0,
            "all 175 original calls and all 16 installation calls must have been reconciled")
    expected = {"schema": "hepta.audit.current-v9-generation-installation-request.v1",
        "root": selected["baseline"]["root"], "head": selected["baseline"]["head"],
        "generation_root": selected["generation_root"], "generation_inputs_sha256": selected["inputs"]["sha256"],
        "generation_result_sha256": selected["result"]["sha256"],
        "module_manifest": selected["module_manifest"]["path"],
        "module_manifest_sha256": selected["module_manifest"]["sha256"],
        "m3_admission_sha256": selected["m3_admission_sha256"],
        "source_map_sha256": before["sha256"], "controlled_interrupt": interrupted}
    require(request == expected and type(request.get("controlled_interrupt")) is bool
            and before["sha256"] == after["sha256"] and before["bytes"] == after["bytes"],
            "installation request must bind this exact generation, M0 and unchanged source")
    require(native.get("schema") == "hepta.audit.current-v9-generation-installation-native.v1"
            and native.get("stage") == "generation-installation" and native.get("source_unchanged") is True
            and native.get("request_sha256") == request_observation["sha256"]
            and type(native.get("completed_native_calls")) is int and native["completed_native_calls"] == 16
            and type(native.get("observations")) is list and len(native["observations"]) == 16,
            "actual 16-call installation record must bind its original request")
    require_owner(result.get("owner", {}), -15 if interrupted else 0, 20)
    return result, {"root": str(root), "result": result_observation, "request": request_observation,
                    "native": native_observation, "source_before": before, "source_after": after}


def select_generation_interruption(root, selection_path, observed_exit_code):
    require(type(observed_exit_code) is int and observed_exit_code == 1,
            "the original installer must return its expected refusal exit code")
    selected, selected_observation = generation_selection_from_file(selection_path)
    result, observations = generation_installation_records(root, selected, True)
    require(result.get("status") == "HOLD" and result.get("reason") == "CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED"
            and result.get("manifest_published") is False
            and not os.path.lexists(Path(root) / "installation-files")
            and not os.path.lexists(Path(root) / "native/native-result.json"),
            "controlled interruption must refuse publication after 16 calls and ECHILD")
    return {"schema": "hepta.runtime.current-generation-interruption-selection.v1",
        "status": "PASS_EXPECTED_REFUSAL", "kind": "generation", "generation_selection": selected_observation,
        "observed_exit_code": observed_exit_code, **observations,
        "selection_only": True, "mcp_qualification_inherited": False}


def select_generation_manifest(path, build_report, selection_path, interruption_path):
    require(selection_path is not None and interruption_path is not None,
            "M3 publication requires both original generation and interruption selections")
    selected, selected_observation = generation_selection_from_file(selection_path)
    interrupted, interruption_observation = record(interruption_path)
    require(interrupted == select_generation_interruption(interrupted["root"], selection_path, 1),
            "controlled interruption selection no longer matches its original files")
    root = Path(build_report).parent
    require(Path(build_report).name == "installation-result.json"
            and root != Path(interrupted["root"]) and root not in Path(interrupted["root"]).parents
            and Path(interrupted["root"]) not in root.parents,
            "recovery must publish from a separate fresh installation directory")
    result, observations = generation_installation_records(root, selected, False)
    manifest, manifest_observation = record(path)
    require(Path(path) == root / "installation-files/module-generation-manifest.json"
            and result.get("status") == BUILD_STATUSES["generation"][0]
            and result.get("manifest_published") is True and result.get("manifest") == str(path)
            and result.get("manifest_sha256") == manifest_observation["sha256"]
            and manifest.get("schema") == "hepta.audit.current-v9-generation-worker-installation.v1"
            and manifest.get("profile") == BUILD_STATUSES["generation"][1]
            and manifest.get("qualification") == "development"
            and manifest.get("generation_root") == selected["generation_root"]
            and manifest.get("baseline_module_manifest") == selected["module_manifest"]["path"]
            and manifest.get("baseline_module_manifest_sha256") == selected["module_manifest"]["sha256"]
            and manifest.get("generation_inputs_sha256") == selected["inputs"]["sha256"]
            and manifest.get("generation_result_sha256") == selected["result"]["sha256"],
            "M3 manifest must come from this completed recovery and exact generation lineage")
    scope = manifest.get("scope", {})
    require(all(scope.get(key) is False for key in (
        "default_selected", "execution_authority", "release_qualified", "original_generation_records_rewritten"))
        and scope.get("object_only_runtime") is True
        and all(type(scope.get(key)) is int and scope[key] == value for key, value in {
            "generation": 3, "fixed_transitions": 3, "generation_native_calls": 175,
            "installation_native_calls": 16, "worker_complete_compiler_object_executions": 0}.items()),
        "M3 installation must retain its original development and object-only scope")
    for name, observation in (("generation.inputs.json", selected["inputs"]),
                              ("generation.result.json", selected["result"]),
                              ("generation.report.json", selected["report"]),
                              ("installation-request.json", observations["request"]),
                              ("installation-native.json", observations["native"]),
                              ("source-map.json", observations["source_after"])):
        require(manifest.get("files", {}).get(name) == {key: observation[key] for key in ("sha256", "bytes")},
                "published M3 manifest must pin the original generation and recovery records")
    return {"schema": "hepta.runtime.current-module-core-manifest-selection.v1", "kind": "generation",
        "manifest": manifest_observation, "build_report": observations["result"],
        "generation_selection": selected_observation, "interruption_selection": interruption_observation,
        "selection_only": True, "mcp_qualification_inherited": False}


def original_pin(path, limit=1 << 20):
    """Retain the original owner's nine fields, including gid, without restoring custody."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical original file required")
    def identity(info):
        return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022
                and 0 < before.st_size <= limit, "bounded original file custody required")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        require(len(raw) == before.st_size and identity(os.fstat(fd)) == identity(before)
                and identity(path.lstat()) == identity(before), "original file changed while selecting")
        return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(), "identity": identity(before)}
    finally:
        os.close(fd)


def same_bound_value(left, right):
    # In JSON provenance, false and 0 (or true and 1) are different identities.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def generation_manifest_selection_from_file(path):
    selected, observation = record(path)
    require(selected.get("schema") == "hepta.runtime.current-module-core-manifest-selection.v1"
            and selected.get("kind") == "generation", "the actual completed M3 selection is required")
    current = select_generation_manifest(selected["manifest"]["path"], selected["build_report"]["path"],
        selected["generation_selection"]["path"], selected["interruption_selection"]["path"])
    require(current == selected, "M3 selection no longer describes its original publication")
    lineage, _ = generation_selection_from_file(selected["generation_selection"]["path"])
    manifest, manifest_observation = record(selected["manifest"]["path"])
    require(manifest_observation == selected["manifest"], "original M3 manifest bytes changed")
    generation = {"head": lineage["baseline"]["head"], "tree": lineage["baseline"]["tree"],
        "generation": 3, "native_calls": 175, "inputs_sha256": lineage["inputs"]["sha256"],
        "result_sha256": lineage["result"]["sha256"], "report_sha256": lineage["report"]["sha256"],
        "m3_admission_sha256": lineage["m3_admission_sha256"]}
    return selected, observation, manifest, lineage, generation


def require_generation_core_scope(scope):
    require(type(scope) is dict and all(scope.get(key) is False for key in (
        "default_selected", "release_qualified", "execution_authority", "original_generation_records_rewritten",
        "retained_observation_restores_physical_custody", "full_cold_qualification_inherited"))
        and scope.get("output_kinds") == ["object"] and scope.get("codegen_kinds") == ["canonical"]
        and all(type(scope.get(key)) is int and scope[key] == value for key, value in {
            "native_core_helpers": 1, "baseline_m0_native_build_calls": 38, "generation_native_calls": 175,
            "generation_installation_native_calls": 16, "core_native_compile_calls": 1,
            "core_native_compile_wall_seconds": 20, "core_native_compile_cpu_seconds": 10,
            "core_native_compile_address_bytes": 256 << 20, "core_native_compile_stack_bytes": 8 << 20,
            "cleanup_seconds": 3, "worker_complete_compiler_object_executions": 0}.items()),
        "M3 Core must retain its original lineage, native budgets and object-only scope")


def require_generation_core_process(owner, folder, source_root, command_tail, *, cwd, child_prefix):
    """Join one original owner to its original request and fixed source entry."""
    folder, source_root, cwd = map(Path, (folder, source_root, cwd))
    require(all(path.is_absolute() and path.resolve(strict=True) == path
                for path in (folder, source_root, cwd)), "canonical original process paths required")
    request_path = folder / "owner.json.request.json"
    physical = original_pin(request_path)
    request, observation = record(request_path)
    require(physical["sha256"] == observation["sha256"] and physical["bytes"] == observation["bytes"],
            "original process request changed during capture")
    implementation = original_pin(source_root / "tools/hia_selfhost_process_owner.py")
    command = request.get("command")
    require(request.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and owner.get("request_sha256") == observation["sha256"]
            and owner.get("subreaper_enabled") is True and owner.get("qualification_started") is True
            and request.get("implementation_sha256") == owner.get("implementation_sha256") == implementation["sha256"]
            and type(request.get("parent_pid")) is int and request["parent_pid"] > 0
            and type(owner.get("parent_pid")) is int and request["parent_pid"] == owner["parent_pid"]
            and all(type(value.get(key)) is int and value[key] == count
                    for value in (owner, request) for key, count in (
                        ("qualification_seconds", 20), ("cleanup_seconds", 3)))
            and type(request.get("started_ns")) is int and type(request.get("deadline_ns")) is int
            and request["deadline_ns"] - request["started_ns"] == 20_000_000_000
            and type(command) is list and command and type(command[0]) is str
            and Path(command[0]).is_absolute() and command[1:] == command_tail
            and request.get("cwd") == str(cwd)
            and request.get("stdout_path") == str(folder / (child_prefix + "stdout.raw"))
            and request.get("stderr_path") == str(folder / (child_prefix + "stderr.raw"))
            and request.get("receipt_path") == str(folder / "owner.json")
            and same_bound_value(request.get("env"), {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}),
            "original Core process request, command, implementation or fixed deadline differs")
    require(same_bound_value(original_pin(request_path), physical), "original process request custody changed")
    return request, {**observation, "identity": physical["identity"]}


def generation_core_records(root, selection_path, interrupted):
    selected, selected_observation, m3, lineage, generation = generation_manifest_selection_from_file(selection_path)
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root, "canonical Core installation root required")
    result, result_observation = record(root / "installation-result.json")
    request, request_observation = record(root / "native/request.json")
    native, native_observation = record(root / "native" / (
        "interrupted-core.json" if interrupted else "native-result.json"))
    proof, proof_observation = record(root / "core-build.json")
    owner, owner_observation = record(root / "native/owner.json")
    _, before = snapshot(root / "source-before.json")
    _, after = snapshot(root / "source-after.json")
    module_pin = original_pin(selected["manifest"]["path"])
    require(result.get("schema") == "hepta.audit.current-v9-generation-native-core-build.v1"
            and result.get("head") == lineage["baseline"]["head"]
            and result.get("controlled_interrupt_requested") is interrupted
            and result.get("actual_m3_core_compiler_executed") is True
            and result.get("original_guarded_storage_reconciled_after_ECHILD") is True
            and result.get("full_cold_qualification_inherited") is False
            and all(type(result.get(key)) is int and result[key] == count for key, count in {
                "original_generation_native_calls_reconciled": 175,
                "original_installation_native_calls_reconciled": 16, "core_native_calls_reconciled": 1,
                "worker_complete_compiler_object_executions": 0}.items()),
            "Core composition requires actual 175/16/1 reconciliation without cold or execution inheritance")
    require(set(request) == {"schema", "root", "checkout", "source_map_sha256", "module_manifest",
            "module_manifest_pin", "generation", "m3_candidate_pins", "core_source_pin", "controlled_interrupt"}
            and request["schema"] == "hepta.audit.current-v9-generation-native-core-request.v1"
            and request["root"] == lineage["baseline"]["root"] and request["checkout"] == lineage["baseline"]
            and request["module_manifest"] == selected["manifest"]["path"]
            and same_bound_value(request["module_manifest_pin"], module_pin) and request["generation"] == generation
            and request["controlled_interrupt"] is interrupted and request["source_map_sha256"] == before["sha256"]
            and before["sha256"] == after["sha256"] and before["bytes"] == after["bytes"],
            "Core request must bind this same original M3, nine-field custody, source and lineage")
    candidates = request["m3_candidate_pins"]
    require(type(candidates) is dict and {"compiled.elf", "compiled.linked"} <= set(candidates)
            and len(candidates) <= 16, "actual M3 candidate inventory required")
    for name, pin in candidates.items():
        require(type(name) is str and Path(name).name == name and name not in (".", ".."),
                "ordinary M3 candidate artifact name required")
        require(same_bound_value(pin, original_pin(Path(lineage["generation_root"]) / "m3-modules" / name))
                and m3.get("files", {}).get("generation.m3-modules." + name)
                    == {key: pin[key] for key in ("bytes", "sha256")},
                "Core compilation must consume the original admitted M3 candidate bytes and custody")
    require(native.get("schema") == "hepta.audit.current-v9-generation-native-core-native.v1"
            and native.get("stage") == "m3-core-admission-compile" and native.get("source_unchanged") is True
            and native.get("request_sha256") == request_observation["sha256"]
            and type(native.get("completed_native_calls")) is int and native["completed_native_calls"] == 1
            and type(native.get("observations")) is list and len(native["observations"]) == 1
            and all(native.get(key) == request[key] for key in (
                "module_manifest_pin", "generation", "m3_candidate_pins", "core_source_pin"))
            and native.get("compiler_image_sha256") == candidates["compiled.elf"]["sha256"]
            and native.get("compiler_payload_sha256") == candidates["compiled.linked"]["sha256"],
            "the one actual Core call must use this M3 image, not the cold compiler")
    require_owner(owner, -15 if interrupted else 0, 20)
    captured_owner = result.get("owner")
    require(type(captured_owner) is dict
            and set(captured_owner) == set(owner) | {"receipt_sha256", "supervisor_returncode"}
            and captured_owner.get("receipt_sha256") == owner_observation["sha256"]
            and type(captured_owner.get("supervisor_returncode")) is int
            and captured_owner["supervisor_returncode"] == (1 if interrupted else 0)
            and same_bound_value({key: value for key, value in captured_owner.items()
                                  if key not in ("receipt_sha256", "supervisor_returncode")}, owner)
            and owner.get("status") == ("QUALIFICATION_FAILED" if interrupted else "OWNED_PROCESS_COMPLETED")
            and owner.get("event_overflow") is False and owner.get("interrupted_signals") == []
            and owner.get("cleanup", {}).get("leader_reaped") is True,
            "original Core owner result must bind its exact receipt bytes and supervisor status")
    _process, process_observation = require_generation_core_process(owner, root / "native",
        Path(lineage["baseline"]["root"]), ["-I", "-S", "-B",
            str(Path(lineage["baseline"]["root"]) / "experiments/hia_compiler_modules_v9_generations/build_core_profile.py"),
            "--output", str(root / "native"), "--child", "--request-sha256", request_observation["sha256"]],
        cwd=root / "native", child_prefix="child.")
    require_generation_core_scope(proof.get("scope"))
    require(same_bound_value(proof.get("owner"), captured_owner)
            and proof.get("schema") == result["schema"]
            and proof.get("status") == ("CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED" if interrupted
                                         else "CURRENT_M3_NATIVE_CORE_BUILD_PASS")
            and proof.get("checkout") == lineage["baseline"] and same_bound_value(proof.get("module_manifest_pin"), module_pin)
            and proof.get("generation") == generation and proof.get("request_sha256") == request_observation["sha256"]
            and proof.get("native_sha256") == native_observation["sha256"]
            and proof.get("source_map_sha256") == before["sha256"] and proof.get("source_unchanged") is True
            and proof.get("original_guarded_storage_reconciled_after_ECHILD") is True
            and proof.get("physical_custody_restored_by_publication") is False
            and all(type(proof.get(key)) is int and proof[key] == result[key] for key in (
                "original_generation_native_calls_reconciled", "original_installation_native_calls_reconciled",
                "core_native_calls_reconciled")), "original Core proof and owner must bind the completed request")
    aliases = {"core-request.json": "request.json",
        "core-native.json": "interrupted-core.json" if interrupted else "native-result.json",
        "core-owner.json": "owner.json", "core-process-request.json": "owner.json.request.json",
        "core-admission.input.bin": "core-admission.input.bin", "core-admission.image.bin": "core-admission.image.bin",
        **{f"owned-cfg-m3-compile-core-admission-{role}.bin": f"owned-cfg-m3-compile-core-admission-{role}.bin"
           for role in ("output", "workspace")}}
    pins = proof.get("native_artifact_pins")
    require(type(pins) is dict and set(pins) == set(aliases), "closed original Core artifact custody required")
    for name, original in aliases.items():
        require(same_bound_value(pins[name], original_pin(root / "native" / original, (1 << 20) + 32)),
                "original Core artifact custody changed")
    return result, proof, native, {"root": str(root), "generation_manifest_selection": selected_observation,
        "result": result_observation, "request": request_observation, "native": native_observation,
        "core_build": proof_observation, "source_before": before, "source_after": after,
        "owner": owner_observation, "process_request": process_observation}


def select_generation_core_interruption(root, selection_path, observed_exit_code):
    require(type(observed_exit_code) is int and observed_exit_code == 1,
            "the original M3 Core builder must return its expected refusal exit code")
    result, _proof, _native, observations = generation_core_records(root, selection_path, True)
    require(result.get("status") == "HOLD" and result.get("reason") == "CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED"
            and result.get("manifest_published") is False
            and all(not os.path.lexists(Path(root) / name) for name in (
                "installation-files", ".installation-files-staging", "native/native-result.json")),
            "actual Core interruption must refuse every publication after its one call and ECHILD")
    return {"schema": "hepta.runtime.current-generation-core-interruption-selection.v1",
        "status": "PASS_EXPECTED_REFUSAL", "kind": "generation_core", "observed_exit_code": observed_exit_code,
        **observations, "selection_only": True, "mcp_qualification_inherited": False}


def select_generation_core_manifest(path, build_report, selection_path, interruption_path):
    require(selection_path is not None and interruption_path is not None,
            "M3 Core publication requires actual M3 and Core interruption selections")
    interrupted, interruption_observation = record(interruption_path)
    require(interrupted == select_generation_core_interruption(interrupted["root"], selection_path, 1),
            "Core interruption selection no longer matches its original files")
    root = Path(build_report).parent
    require(Path(build_report).name == "installation-result.json"
            and root != Path(interrupted["root"]) and root not in Path(interrupted["root"]).parents
            and Path(interrupted["root"]) not in root.parents, "Core recovery requires a separate fresh directory")
    result, proof, native, observations = generation_core_records(root, selection_path, False)
    manifest, manifest_observation = record(path)
    require(Path(path) == root / "installation-files/module-generation-core-manifest.json"
            and result.get("status") == BUILD_STATUSES["generation_core"][0]
            and result.get("manifest_published") is True and result.get("manifest") == str(path)
            and result.get("manifest_sha256") == manifest_observation["sha256"]
            and manifest.get("schema") == "hepta.audit.current-v9-generation-native-core-installation.v1"
            and manifest.get("profile") == BUILD_STATUSES["generation_core"][1]
            and manifest.get("qualification") == "development" and manifest.get("scope") == proof["scope"]
            and manifest.get("checkout") == proof["checkout"] and manifest.get("source_map_sha256") == proof["source_map_sha256"]
            and same_bound_value(manifest.get("module_manifest_pin"), proof["module_manifest_pin"]),
            "Core manifest must be this fresh exact M3 composition publication")
    request, _ = record(root / "native/request.json")
    require(manifest.get("module_manifest") == request["module_manifest"], "Core manifest must retain the original M3 path")
    members = manifest.get("files")
    expected_members = set(proof["native_artifact_pins"]) | {"core-source-map.json", "core-build.json",
        "core-admission.manifest.json", "core-helpers.json"}
    require(type(members) is dict and set(members) == expected_members, "closed Core publication inventory required")
    for name, pin in members.items():
        _, actual = snapshot(Path(path).parent / name, (1 << 20) + 32)
        require(pin == {key: actual[key] for key in ("bytes", "sha256")}, "published Core artifact bytes changed")
        if name in proof["native_artifact_pins"]:
            require(pin == {key: proof["native_artifact_pins"][name][key] for key in ("bytes", "sha256")},
                    "Core publication differs from its original native artifact")
    require(members["core-build.json"] == {key: observations["core_build"][key] for key in ("bytes", "sha256")}
            and members["core-source-map.json"] == {key: observations["source_after"][key] for key in ("bytes", "sha256")},
            "Core publication must pin the original proof and source map")
    core, _ = record(Path(path).parent / "core-admission.manifest.json")
    helper, helper_observation = record(Path(path).parent / "core-helpers.json")
    require(core.get("schema") == "hepta.hia.core-admission-native.v1"
            and core.get("compiler_sha256") == native["compiler_image_sha256"]
            and core.get("source_sha256") == native["core_source_pin"]["sha256"]
            and core.get("image_path") == "core-admission.image.bin"
            and core.get("image_sha256") == members["core-admission.image.bin"]["sha256"],
            "Core admission must bind its actual M3 compiler and produced image")
    require(helper == {"schema": "hepta.hia.native-helpers.v1", "target": "linux-x86_64-lp64",
        "abi": "hia-byte-six-argument-v1", "helpers": [{"selector": "HEPTA_HIA_CORE_ADMISSION_MANIFEST",
            "manifest_path": "core-admission.manifest.json",
            "manifest_sha256": members["core-admission.manifest.json"]["sha256"]}]},
            "Core composition requires exactly its own internal helper bundle")
    return {"schema": "hepta.runtime.current-module-core-manifest-selection.v1", "kind": "generation_core",
        "manifest": manifest_observation, "build_report": observations["result"],
        "generation_manifest_selection": observations["generation_manifest_selection"],
        "interruption_selection": interruption_observation, "native_helpers": helper_observation,
        "selection_only": True, "mcp_qualification_inherited": False}


def generation_core_manifest_selection_from_file(path):
    selected, observation = record(path)
    require(selected.get("schema") == "hepta.runtime.current-module-core-manifest-selection.v1"
            and selected.get("kind") == "generation_core", "actual fourth-profile selection required")
    current = select_generation_core_manifest(selected["manifest"]["path"], selected["build_report"]["path"],
        selected["generation_manifest_selection"]["path"], selected["interruption_selection"]["path"])
    require(same_bound_value(current, selected), "original Core selection changed")
    return current, observation


def select_generation_core_controls(root, selection_path):
    selected, selection_observation = generation_core_manifest_selection_from_file(selection_path)
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root, "canonical original Core controls required")
    proof, _ = record(Path(selected["build_report"]["path"]).parent / "core-build.json")
    report, report_observation = record(root / "report.json", 64 << 20)
    before, before_observation = snapshot(root / "source-before.json")
    after, _ = snapshot(root / "source-after.json")
    refusals = ("release-claim", "old-M0-Core-profile", "extra-file", "foreign-checkout",
        "missing-nine-field-custody", "whole-worker-claim", "current-source", "wrong-helper",
        "cold-substitution", "unknown-owner", "native-window", "full-output-tail")
    require(report.get("schema") == "hepta.audit.current-v9-generation-native-core-controls.v1"
            and report.get("status") == "ACTUAL_CURRENT_M3_NATIVE_CORE_CONTROLS_PASS"
            and report.get("manifest_sha256") == selected["manifest"]["sha256"]
            and report.get("source_unchanged") is True and report.get("head") == proof["checkout"]["head"]
            and same_bound_value(report.get("source_checkout"), proof["checkout"])
            and same_bound_value(report.get("source_checkout_after"), proof["checkout"])
            and before == after and before_observation["sha256"] == proof["source_map_sha256"]
            and [item.get("name") for item in report.get("package_positives", [])] == [
                "original-M3-Core-builder-package", "same-bytes-original-custody-retained"]
            and [item.get("name") for item in report.get("package_rejections", [])] == list(refusals),
            "all original Core package controls and unchanged source required")
    scope = report.get("scope", {})
    require(scope.get("host_declaration_and_body_functions_forbidden_in_native_cases") is True
            and all(scope.get(name) is False for name in (
                "rust_mcp_exercised", "ordinary_worker_exercised", "copied_package_restores_physical_custody",
                "all_input_refinement_proved"))
            and all(type(scope.get(name)) is int and scope[name] == count for name, count in {
                "native_case_wall_seconds": 20, "cleanup_seconds": 3, "generated_object_invocations": 0,
                "input_bytes_limit": 8388608, "nodes_limit": 262144, "depth_limit": 64,
                "functions_limit": 1024, "blocks_per_function_limit": 4096}.items()),
            "original Core controls limits and finite scope required")
    cases = report.get("native_cases", [])
    require([item.get("case") for item in cases] == ["words", "complete", "borrowed-export"],
            "all three original Core cases required")
    source = Path(proof["checkout"]["root"])
    originals = []
    for item in cases:
        folder = root / ("native-" + item["case"])
        require(item.get("directory") == folder.name, "original Core case directory differs")
        owner, owner_observation = record(folder / "owner.json")
        require_owner(owner, 0, 20)
        captured = item.get("owner", {})
        require(type(captured) is dict and set(captured) == set(owner) | {"receipt_sha256", "supervisor_returncode"}
                and captured.get("receipt_sha256") == owner_observation["sha256"]
                and type(captured.get("supervisor_returncode")) is int and captured["supervisor_returncode"] == 0
                and same_bound_value({key: value for key, value in captured.items()
                    if key not in ("receipt_sha256", "supervisor_returncode")}, owner),
                "original Core control owner receipt differs")
        _process, process_observation = require_generation_core_process(owner, folder, source,
            ["-I", "-S", "-B", str(source / "experiments/hia_compiler_modules_v9_generations/run_core_controls.py"),
             "--manifest", selected["manifest"]["path"], "--manifest-sha256", selected["manifest"]["sha256"],
             "--expected-head", proof["checkout"]["head"], "--output", str(folder), "--native-case", item["case"]],
            cwd=source, child_prefix="")
        result, result_observation = record(folder / "result.json")
        require(same_bound_value(item.get("result"), result)
                and item.get("result_sha256") == result_observation["sha256"]
                and result.get("status") == "ACTUAL_M3_NATIVE_CORE_CASE_PASS"
                and result.get("head") == proof["checkout"]["head"] and result.get("case") == item["case"]
                and result.get("source_map_sha256") == proof["source_map_sha256"]
                and result.get("manifest_sha256") == selected["manifest"]["sha256"]
                and result.get("source_unchanged") is True,
                "original Core control case result differs")
        originals.append({"case": item["case"], "owner": owner_observation,
                          "process_request": process_observation, "result": result_observation})
    return {"schema": "hepta.runtime.current-generation-core-controls-selection.v1", "status": "PASS",
        "manifest_selection": selection_observation, "report": report_observation,
        "package_positives": 2, "package_refusals": 12, "native_cases": 3, "native_originals": originals,
        "mcp_qualification_inherited": False}


def select_objects(kind, manifest_path, worker_root):
    manifest_value, manifest = record(manifest_path, 1 << 20)
    require(manifest_value.get("profile") == BUILD_STATUSES[kind][1]
            and manifest_value.get("qualification") == "development",
            "object selection requires the matching development installation")
    root = Path(worker_root)
    # Complete reports contain many independently bounded tool observations.
    # This read limit does not change any original input or process budget.
    worker, worker_observation = record(root / "report.json", 64 << 20)
    schema, status = WORKER_REPORTS[kind]
    require(worker.get("schema") == schema and worker.get("status") == status
            and worker.get("manifest_sha256") == manifest["sha256"]
            and worker.get("checks") and all(value is True for value in worker["checks"].values())
            and worker.get("scope", {}).get("object_only") is True
            and worker["scope"].get("generated_object_invocations") == 0
            and worker["scope"].get("rust_mcp_exercised") is False,
            "object selection needs the completed matching local worker gate")
    if kind in ("generation", "generation_core"):
        complete = worker.get("complete_compiler", {})
        require(type(complete.get("native_target_executions")) is int and complete["native_target_executions"] == 0
                and complete.get("compiler_entry_f0_exported") is False,
                "the M3 ordinary worker must retain complete compiler object-only authority")
    objects = {}
    for name, filename, receipt in (("word", "candidate.o", "build-receipt.json"),
                                   ("complete", "complete-compiler.o", "complete-compiler-build.json")):
        _, observation = snapshot(root / filename, 1 << 20)
        build, build_observation = record(root / receipt)
        produced = build["native_build"]["producer_receipt"]
        installation = "native_core_installation" if kind in ("core", "generation_core") else "module_installation"
        require(build.get("output_kind") == "object"
                and build.get("native_artifact", {}).get("sha256") == observation["sha256"]
                and produced.get("artifact_sha256") == observation["sha256"]
                and produced.get("artifact_bytes") == observation["bytes"]
                and produced.get(installation, {}).get("manifest_sha256") == manifest["sha256"],
                "actual object bytes differ from their original producer receipt")
        if kind in ("generation", "generation_core"):
            require(produced[installation].get("profile") == BUILD_STATUSES[kind][1],
                    "M3 objects require the explicit generational producer identity")
        objects[name] = {**observation, "build_receipt": build_observation}
    return {"schema": "hepta.runtime.current-module-core-object-selection.v2", "kind": kind,
            "selected_profile": PROFILES[kind],
            "manifest": manifest, "worker_report": worker_observation, "objects": objects,
            "object_only": True, "generated_object_invocations": 0,
            "object_pins_are_not_mcp_qualification": True}


def private_stage_order(stages):
    """The explicit performance profile inserts one prerequisite, never a replacement."""
    stages = list(stages)
    require("dependencies" in stages and "python_prefix" not in stages,
            "original unmodified stage sequence required")
    stages.insert(stages.index("dependencies") + 1, "python_prefix")
    return tuple(stages)


def private_python_capture(kind, path, report, observation, runtime_sha, hepta_sha):
    # Fixed sibling CI source, never an artifact-supplied module or selector.
    from importlib.util import module_from_spec, spec_from_file_location
    source = Path(__file__).with_name("hia_module_mcp_capture.py")
    spec = spec_from_file_location("current_module_private_capture", source)
    module = module_from_spec(spec)
    exec(compile(source.read_bytes(), str(source), "exec"), module.__dict__)
    return module.verify_private_python_capture(
        kind, path, report, observation["sha256"], runtime_sha, hepta_sha)


def require_owned_overlap_projection(value, steps, runtime_sha, hepta_sha):
    """This versioned view cannot waive either raw ownership or original GHA gates."""
    require(type(value) is dict
            and value.get("schema") == "hepta.runtime.module-owned-overlap-join.v1"
            and value.get("status") == "PASS" and value.get("passed") is True,
            "complete original owned overlap admission required")
    require(all(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin)
                for pin in (runtime_sha, hepta_sha))
            and value.get("runtime_source") == runtime_sha and value.get("hepta_source") == hepta_sha,
            "owned overlap must bind the current exact source pair")
    require(type(value.get("pairs")) is dict and set(value["pairs"]) == set(OWNED_OVERLAP_PAIRS),
            "all three original owned pairs are required")
    require(type(steps) is dict, "original GitHub step outcomes required")
    for launcher, roles in OWNED_OVERLAP_PAIRS.values():
        for name in (launcher, *roles):
            require(type(steps.get(name)) is dict and steps[name].get("outcome") == "success",
                    "actual owned launcher and child admission outcomes must succeed: " + name)


def owned_overlap_admission(root, steps, runtime_sha, hepta_sha):
    """Read the fixed sibling's original pair evidence; never launch a child."""
    from importlib.util import module_from_spec, spec_from_file_location
    require(isinstance(root, (str, os.PathLike)) and bool(os.fspath(root))
            and Path(root).is_absolute(), "explicit absolute owned overlap root required")
    require(type(steps) is dict, "original GitHub step outcomes required")
    source = Path(__file__).with_name("hia_module_mcp_capture.py")
    spec = spec_from_file_location("current_module_owned_overlap", source)
    module = module_from_spec(spec)
    exec(compile(source.read_bytes(), str(source), "exec"), module.__dict__)
    value = module.verify_owned_overlap(root, runtime_sha, hepta_sha, steps)
    require_owned_overlap_projection(value, steps, runtime_sha, hepta_sha)
    return value


def with_owned_overlap(value, root, steps, runtime_sha, hepta_sha, *, require_private_python):
    """The new execution selection adds a required gate to the old product checks."""
    if root is None:
        return value
    observation, error, admitted = None, None, False
    try:
        require(require_private_python is True,
                "owned overlap retains the explicit private Python capture requirement")
        observation = owned_overlap_admission(root, steps, runtime_sha, hepta_sha)
        admitted = True
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    value["owned_overlap_required"] = True
    value["owned_overlap_admission"] = observation
    value["owned_overlap_read_error"] = error
    value["owned_overlap_scope"] = {
        "all_three_pairs_required": True,
        "all_six_roles_must_actually_succeed": True,
        "original_independent_report_results_preserved": True,
        "owner_integrity_alone_grants_product_qualification": False,
        "old_default_outcome_contract_changed": False,
    }
    profiles = (value["profile_outcomes"].values() if "profile_outcomes" in value
                else (value["profile_outcome"],))
    for profile in profiles:
        profile["owned_overlap_required"] = True
        profile["owned_overlap_admitted"] = admitted
        profile["runtime_mcp_qualified"] = bool(profile["runtime_mcp_qualified"] and admitted)
        profile["status"] = "PASS" if profile["runtime_mcp_qualified"] else "HOLD"
    value["runtime_mcp_qualified"] = bool(value["runtime_mcp_qualified"] and admitted)
    value["status"] = "PASS" if value["runtime_mcp_qualified"] else "HOLD"
    return value


def required_stages(kind, *, require_private_python=False):
    inherited = PROFILE_STAGES["generation"][:-1] if kind == "generation_core" else ()
    stages = COMMON_STAGES + inherited + PROFILE_STAGES[kind]
    return private_stage_order(stages) if require_private_python else stages


def mcp_outcome(kind, path, outcomes, runtime_sha, hepta_sha, *, require_private_python=False):
    require(type(require_private_python) is bool, "private Python outcome selection must be boolean")
    required = {name: outcomes[name] for name in required_stages(
        kind, require_private_python=require_private_python)}
    observation, error, mcp_passed = None, None, False
    private_observation = None
    try:
        mcp, observation = record(path, 64 << 20)
        scope = mcp.get("scope", {})
        mcp_passed = (mcp.get("schema") == "hepta.runtime.current-v9-module-mcp.v1"
            and mcp.get("status") == "PASS" and bool(mcp.get("checks"))
            and all(value is True for value in mcp["checks"].values())
            and mcp.get("cleanup_errors") == [] and scope.get("selected_profile") == PROFILES[kind]
            and scope.get("object_only") is True and scope.get("generated_object_invocations") == 0
            and scope.get("production_deployed") is False
            and mcp.get("sources", {}).get("runtime", {}).get("commit") == runtime_sha
            and mcp.get("sources", {}).get("hepta", {}).get("commit") == hepta_sha)
        if kind == "generation_core":
            mcp_passed = (mcp_passed
                and scope.get("generational_native_core_composition_selected") is True
                and scope.get("previous_generation_qualification_inherited") is False
                and type(scope.get("generated_object_invocations")) is int
                and scope["generated_object_invocations"] == 0)
        if require_private_python:
            private_observation = private_python_capture(kind, path, mcp, observation, runtime_sha, hepta_sha)
    except Exception as exc:
        if require_private_python:
            mcp_passed = False
        error = {"type": type(exc).__name__, "message": str(exc)}
    passed = (all(value == "success" for value in required.values()) and mcp_passed
        and all(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin)
                for pin in (runtime_sha, hepta_sha)))
    result = {"status": "PASS" if passed else "HOLD", "required_stage_outcomes": required,
            "selected_profile": PROFILES[kind], "mcp_report": observation,
            "mcp_report_read_error": error, "mcp_report_passed": mcp_passed,
            "runtime_mcp_qualified": bool(passed)}
    if require_private_python:
        result["private_python_capture"] = private_observation
        result["private_python_capture_required"] = True
    return result


def stage_outcomes(steps, module_mcp_path, core_mcp_path, runtime_sha, hepta_sha, *, require_private_python=False,
                   owned_overlap_root=None):
    stages = private_stage_order(STAGES) if require_private_python else STAGES
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in stages}
    profiles = {kind: mcp_outcome(kind, path, outcomes, runtime_sha, hepta_sha,
                               require_private_python=require_private_python)
                for kind, path in (("module", module_mcp_path), ("core", core_mcp_path))}
    passed = all(row["runtime_mcp_qualified"] for row in profiles.values())
    value = {"schema": "hepta.runtime.current-module-core-ci-stages.v2",
        "status": "PASS" if passed else "HOLD", "required_stage_outcomes": outcomes,
        "runtime_source": runtime_sha, "hepta_source": hepta_sha, "profile_outcomes": profiles,
        "object_only": True, "generated_object_invocations": 0,
        "runtime_mcp_qualified": bool(passed), "production_deployed": False,
        "whole_language_soundness_proved": False, "historical_qualification_inherited": False,
        "job_timeout_minutes": 60, "cold_wall_seconds": 180, "cold_cleanup_seconds": 3}
    return with_owned_overlap(value, owned_overlap_root, steps, runtime_sha, hepta_sha,
                              require_private_python=require_private_python)


def generation_stage_outcomes(steps, path, runtime_sha, hepta_sha, *, require_private_python=False,
                              owned_overlap_root=None):
    stages = COMMON_STAGES + PROFILE_STAGES["generation"]
    if require_private_python:
        stages = private_stage_order(stages)
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in stages}
    profile = mcp_outcome("generation", path, outcomes, runtime_sha, hepta_sha,
                          require_private_python=require_private_python)
    value = {"schema": "hepta.runtime.current-generation-ci-stages.v1", "status": profile["status"],
        "required_stage_outcomes": outcomes, "runtime_source": runtime_sha, "hepta_source": hepta_sha,
        "profile_outcome": profile, "runtime_mcp_qualified": profile["runtime_mcp_qualified"],
        "object_only": True, "generated_object_invocations": 0, "production_deployed": False,
        "historical_qualification_inherited": False, "job_timeout_minutes": 60,
        "required_generation_stages": 19,
        "required_native_calls": {"generation": 175, "interruption": 16, "recovery": 16}}
    return with_owned_overlap(value, owned_overlap_root, steps, runtime_sha, hepta_sha,
                              require_private_python=require_private_python)


def generation_core_stage_outcomes(steps, path, runtime_sha, hepta_sha, *, require_private_python=False,
                                   owned_overlap_root=None):
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in required_stages(
        "generation_core", require_private_python=require_private_python)}
    profile = mcp_outcome("generation_core", path, outcomes, runtime_sha, hepta_sha,
                          require_private_python=require_private_python)
    value = {"schema": "hepta.runtime.current-generation-core-ci-stages.v1", "status": profile["status"],
        "required_stage_outcomes": outcomes, "runtime_source": runtime_sha, "hepta_source": hepta_sha,
        "profile_outcome": profile, "runtime_mcp_qualified": profile["runtime_mcp_qualified"],
        "object_only": True, "generated_object_invocations": 0, "production_deployed": False,
        "historical_qualification_inherited": False, "job_timeout_minutes": 60,
        "required_generation_stages": 19, "required_native_calls": {"generation": 175,
            "interruption": 16, "recovery": 16, "core_interruption": 1, "core_recovery": 1}}
    return with_owned_overlap(value, owned_overlap_root, steps, runtime_sha, hepta_sha,
                              require_private_python=require_private_python)


def write_result(path, value, outputs):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            for key, value in outputs.items():
                stream.write(f"{key}={value}\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    source = sub.add_parser("source")
    source.add_argument("--pair", type=Path, required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--kind", choices=tuple(BUILD_STATUSES), required=True)
    manifest.add_argument("--path", type=Path, required=True)
    manifest.add_argument("--build-report", type=Path, required=True)
    manifest.add_argument("--generation-selection", type=Path)
    manifest.add_argument("--interruption-selection", type=Path)
    manifest.add_argument("--generation-manifest-selection", type=Path)
    generations = sub.add_parser("generation-inputs")
    generations.add_argument("--root", type=Path, required=True)
    generations.add_argument("--module-manifest", type=Path, required=True)
    generations.add_argument("--hepta-root", type=Path, required=True)
    generations.add_argument("--expected-head", required=True)
    generations.add_argument("--expected-tree", required=True)
    interruption = sub.add_parser("generation-interruption")
    interruption.add_argument("--root", type=Path, required=True)
    interruption.add_argument("--generation-selection", type=Path, required=True)
    interruption.add_argument("--observed-exit-code", type=int, required=True)
    core_interruption = sub.add_parser("generation-core-interruption")
    core_interruption.add_argument("--root", type=Path, required=True)
    core_interruption.add_argument("--generation-manifest-selection", type=Path, required=True)
    core_interruption.add_argument("--observed-exit-code", type=int, required=True)
    core_controls = sub.add_parser("generation-core-controls")
    core_controls.add_argument("--root", type=Path, required=True)
    core_controls.add_argument("--manifest-selection", type=Path, required=True)
    objects = sub.add_parser("objects")
    objects.add_argument("--kind", choices=tuple(PROFILES), required=True)
    objects.add_argument("--manifest", type=Path, required=True)
    objects.add_argument("--worker-root", type=Path, required=True)
    outcomes = sub.add_parser("outcomes")
    outcomes.add_argument("--module-mcp-report", type=Path, required=True)
    outcomes.add_argument("--core-mcp-report", type=Path, required=True)
    outcomes.add_argument("--runtime-sha", required=True)
    outcomes.add_argument("--hepta-sha", required=True)
    generation_outcomes = sub.add_parser("generation-outcomes")
    generation_outcomes.add_argument("--generation-mcp-report", type=Path, required=True)
    generation_outcomes.add_argument("--runtime-sha", required=True)
    generation_outcomes.add_argument("--hepta-sha", required=True)
    core_outcomes = sub.add_parser("generation-core-outcomes")
    core_outcomes.add_argument("--generation-core-mcp-report", type=Path, required=True)
    core_outcomes.add_argument("--runtime-sha", required=True)
    core_outcomes.add_argument("--hepta-sha", required=True)
    for selected_outcome in (outcomes, generation_outcomes, core_outcomes):
        selected_outcome.add_argument("--require-private-python", action="store_true")
        selected_outcome.add_argument("--owned-overlap-root", type=Path)
    for command in (source, manifest, objects, outcomes, generations, interruption, generation_outcomes,
                    core_interruption, core_outcomes, core_controls):
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "source":
        value = select_source(args.pair)
        outputs = {"hepta_source_sha": value["hepta_source_sha"]}
    elif args.command == "manifest":
        value = select_manifest(args.kind, args.path, args.build_report,
                                generation_selection=args.generation_selection,
                                interruption_selection=args.interruption_selection,
                                generation_manifest_selection=args.generation_manifest_selection)
        outputs = {"manifest_sha256": value["manifest"]["sha256"]}
    elif args.command == "generation-inputs":
        value = select_generations(args.root, args.module_manifest, args.hepta_root,
                                   args.expected_head, args.expected_tree)
        outputs = {"generation_inputs_sha256": value["inputs"]["sha256"],
                   "generation_result_sha256": value["result"]["sha256"]}
    elif args.command == "generation-interruption":
        value = select_generation_interruption(args.root, args.generation_selection, args.observed_exit_code)
        outputs = {}
    elif args.command == "generation-core-interruption":
        value = select_generation_core_interruption(args.root, args.generation_manifest_selection,
                                                    args.observed_exit_code)
        outputs = {}
    elif args.command == "generation-core-controls":
        value = select_generation_core_controls(args.root, args.manifest_selection)
        outputs = {}
    elif args.command == "objects":
        value = select_objects(args.kind, args.manifest, args.worker_root)
        outputs = {f"{name}_object_{field}": row[field]
                   for name, row in value["objects"].items() for field in ("sha256", "bytes")}
    else:
        steps_error = None
        try:
            steps = json.loads(os.environ["HIA_CI_STEPS_JSON"])
            require(type(steps) is dict, "stage outcomes must be an object")
        except (KeyError, ValueError) as exc:
            steps, steps_error = {}, {"type": type(exc).__name__, "message": str(exc)}
        if args.command == "generation-outcomes":
            value = generation_stage_outcomes(steps, args.generation_mcp_report,
                                              args.runtime_sha, args.hepta_sha,
                                              require_private_python=args.require_private_python,
                                              owned_overlap_root=args.owned_overlap_root)
        elif args.command == "generation-core-outcomes":
            value = generation_core_stage_outcomes(steps, args.generation_core_mcp_report,
                                                   args.runtime_sha, args.hepta_sha,
                                                   require_private_python=args.require_private_python,
                                                   owned_overlap_root=args.owned_overlap_root)
        else:
            value = stage_outcomes(steps, args.module_mcp_report, args.core_mcp_report,
                                   args.runtime_sha, args.hepta_sha,
                                   require_private_python=args.require_private_python,
                                   owned_overlap_root=args.owned_overlap_root)
        value["stage_input_error"] = steps_error
        outputs = {}
    write_result(args.output, value, outputs)
    print(json.dumps(value, sort_keys=True))
    return 1 if value.get("status") == "HOLD" else 0


if __name__ == "__main__":
    raise SystemExit(main())

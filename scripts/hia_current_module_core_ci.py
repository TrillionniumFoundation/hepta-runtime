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

# The explicit v3 wire contract mirrors the paired Core declaration. The
# current workflow checks it against that checkout before running any build.
CORE_SOURCE_COUNT_V3 = {
    "selection": "module-and-cold-source-domains-v3",
    "schema": "hepta.audit.native-core-source-count.v3",
    "module_maximum_files": 2048, "maximum_source_file_bytes": 4 << 20,
    "maximum_source_map_bytes": 1 << 20, "maximum_manifest_bytes": 65536,
    "generated_contract_path": "docs/HIA_SELFHOST_CORE_SUPPORT.json",
    "generated_contract_files": 1, "complete_cold_capture_required": True,
    "source_declaration_is_qualification": False,
    "module_membership": "current_module_source_paths",
    "cold_membership": "same_validated_selfhost_source_identity",
    "cold_bound": "complete_capture_files_and_single_source_map_bytes",
    "module_and_cold_overlap": "exact_current_module_members_in_complete_capture",
    "generated_contract_outside_cold_member_set": True,
    "complete_capture_maximum_files": 4096,
    "generated_contract_included_in_complete_capture_count": True,
}
CORE_V3_PROFILE = "hia.current-v9-module-native-core-compiler-linux-x86_64.v3"
CORE_V3_SCHEMA = "hepta.audit.current-v9-module-native-core-installation.v3"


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
    value = json.loads(raw, object_pairs_hook=pairs)
    require(type(value) is dict, "JSON record must be an object")
    return value, observation


def select_source(path, *, hepta_source_sha=None):
    pair, observation = record(path)
    manifest_pin = pair.get("hepta_source_sha")
    require(type(manifest_pin) is str and re.fullmatch(r"[0-9a-f]{40}", manifest_pin) is not None,
            "source pair requires one complete exact Hepta commit")
    explicit = hepta_source_sha is not None and hepta_source_sha != ""
    if explicit:
        require(type(hepta_source_sha) is str and re.fullmatch(r"[0-9a-f]{40}", hepta_source_sha) is not None,
                "explicit candidate requires one complete exact Hepta commit")
    pin = hepta_source_sha if explicit else manifest_pin
    return {"schema": "hepta.runtime.current-module-core-source-selection.v1",
            "pair": observation, "hepta_source_sha": pin,
            "manifest_hepta_source_sha": manifest_pin,
            "selection_source": "explicit_argument" if explicit else "runtime_manifest",
            "default_source_pair_selected": not explicit, "qualification_inherited": False}


def select_manifest(kind, path, build_report, *, generation_selection=None, interruption_selection=None,
                    generation_manifest_selection=None, source_count_contract=None):
    require(source_count_contract is None or kind == "core",
            "source-count selection is only valid for native Core composition")
    if kind == "generation":
        return select_generation_manifest(path, build_report, generation_selection, interruption_selection)
    if kind == "generation_core":
        return select_generation_core_manifest(path, build_report, generation_manifest_selection,
                                               interruption_selection)
    manifest, observation = record(path)
    build, report_observation = record(build_report, 64 << 20)
    status = BUILD_STATUSES[kind][0]
    profile = selected_build_profile(kind, path, manifest, observation, source_count_contract)
    require(build.get("status") == status and build.get("source_unchanged") is True
            and manifest.get("profile") == profile and manifest.get("qualification") == "development",
            "manifest must come from the completed matching current build")
    if kind == "core":
        require(build.get("result", {}).get("manifest_sha256") == observation["sha256"],
                "composition build does not bind these exact manifest bytes")
        if source_count_contract is not None:
            require(build.get("schema") == "hepta.audit.current-v9-module-native-core-build.v3"
                    and same_bound_value(build.get("scope", {}).get("source_count_contract"), CORE_SOURCE_COUNT_V3),
                    "current v3 composition build declaration differs")
            require_current_core_identity(build["result"].get("composition"), manifest, observation)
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



def selected_build_profile(kind, path, manifest, observation, source_count_contract):
    if source_count_contract is None:
        return BUILD_STATUSES[kind][1]
    declaration = CORE_SOURCE_COUNT_V3
    require(kind == "core" and source_count_contract == declaration["selection"],
            "only an explicit current native Core source-count contract is supported")
    require(set(manifest) == {"schema", "profile", "target", "qualification",
                              "source_map_sha256", "files", "source_count_contract"}
            and manifest["schema"] == CORE_V3_SCHEMA and manifest["profile"] == CORE_V3_PROFILE
            and manifest["target"] == "x86_64-unknown-linux-gnu"
            and manifest["qualification"] == "development"
            and observation["bytes"] <= declaration["maximum_manifest_bytes"]
            and same_bound_value(manifest["source_count_contract"], declaration)
            and type(manifest["files"]) is dict,
            "closed current v3 native Core installation required")
    maps = {}
    for filename in ("core-source-map.json", "source-map.json"):
        value, pin = record(Path(path).parent / filename, declaration["maximum_source_map_bytes"])
        require(same_bound_value(manifest["files"].get(filename),
                                 {field: pin[field] for field in ("bytes", "sha256")}),
                "current Core source-map bytes differ from their installation binding")
        maps[filename] = value, pin
    source_map, source_pin = maps["core-source-map.json"]
    require(manifest["source_map_sha256"] == source_pin["sha256"]
            and set(source_map) == {"schema", "source_count_contract", "source_domains", "files"}
            and source_map["schema"] == "hepta.audit.current-v9-module-native-core-source-map.v3"
            and same_bound_value(source_map["source_count_contract"], declaration),
            "current Core complete source-map schema or declaration differs")
    files, domains = source_map["files"], source_map["source_domains"]
    require(type(files) is dict and 0 < len(files) <= declaration["complete_capture_maximum_files"]
            and type(domains) is dict
            and set(domains) == {"module", "cold", "generated_contract", "complete_capture"},
            "current Core source domains must be complete and bounded")
    for name, row in files.items():
        require(type(name) is str and name and not Path(name).is_absolute()
                and ".." not in Path(name).parts and Path(name).as_posix() == name
                and type(row) is dict and set(row) == {"bytes", "sha256"}
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= declaration["maximum_source_file_bytes"]
                and type(row["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is not None,
                "current Core source members require exact bounded byte pins")
    members = {}
    for name in ("module", "cold"):
        domain = domains[name]
        require(type(domain) is dict and set(domain) == {"members", "files", "bytes"}
                and type(domain["members"]) is list and domain["members"]
                and all(type(member) is str for member in domain["members"]),
                "current Core source domain membership required")
        names = domain["members"]
        require(names == sorted(set(names)) and set(names) <= set(files)
                and same_bound_value(domain, {"members": names, "files": len(names),
                    "bytes": sum(files[member]["bytes"] for member in names)}),
                "current Core source domain totals or membership differ")
        members[name] = names
    contract = declaration["generated_contract_path"]
    require(contract in files and contract not in members["cold"]
            and set(files) == set(members["cold"]) | {contract}
            and contract in members["module"]
            and len(members["module"]) <= declaration["module_maximum_files"]
            and "examples/hia_bootstrap/core_admission.hepta" in members["cold"]
            and same_bound_value(domains["generated_contract"], {"path": contract, **files[contract]})
            and same_bound_value(domains["complete_capture"],
                                 {"files": len(files), "bytes": sum(row["bytes"] for row in files.values())}),
            "current Core must retain its complete cold capture and one generated contract")
    module_map, _ = maps["source-map.json"]
    require(set(module_map) == {"schema", "files"}
            and module_map["schema"] == "hepta.audit.current-v9-module-source-map.v1"
            and same_bound_value(module_map["files"], {name: files[name] for name in members["module"]}),
            "current Core module domain differs from the original module source map")
    return CORE_V3_PROFILE


def require_current_core_identity(identity, manifest, observation):
    require(type(identity) is dict and identity.get("schema") == CORE_V3_SCHEMA
            and identity.get("profile") == CORE_V3_PROFILE
            and identity.get("qualification") == "development"
            and identity.get("manifest_sha256") == observation["sha256"]
            and identity.get("source_map_sha256") == manifest["source_map_sha256"]
            and same_bound_value(identity.get("source_count_contract"), CORE_SOURCE_COUNT_V3)
            and same_bound_value(identity.get("scope", {}).get("source_count_contract"), CORE_SOURCE_COUNT_V3),
            "current v3 producer identity must bind this complete installation and source map")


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
        "core_build": proof_observation, "source_before": before, "source_after": after}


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


def select_objects(kind, manifest_path, worker_root, *, source_count_contract=None):
    manifest_value, manifest = record(manifest_path, 1 << 20)
    profile = selected_build_profile(kind, manifest_path, manifest_value, manifest, source_count_contract)
    require(manifest_value.get("profile") == profile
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
        if source_count_contract is not None:
            require_current_core_identity(produced[installation], manifest_value, manifest)
        if kind in ("generation", "generation_core"):
            require(produced[installation].get("profile") == BUILD_STATUSES[kind][1],
                    "M3 objects require the explicit generational producer identity")
        objects[name] = {**observation, "build_receipt": build_observation}
    return {"schema": "hepta.runtime.current-module-core-object-selection.v2", "kind": kind,
            "selected_profile": PROFILES[kind],
            "manifest": manifest, "worker_report": worker_observation, "objects": objects,
            "object_only": True, "generated_object_invocations": 0,
            "object_pins_are_not_mcp_qualification": True}


def required_stages(kind):
    inherited = PROFILE_STAGES["generation"][:-1] if kind == "generation_core" else ()
    return COMMON_STAGES + inherited + PROFILE_STAGES[kind]


def mcp_outcome(kind, path, outcomes, runtime_sha, hepta_sha):
    required = {name: outcomes[name] for name in required_stages(kind)}
    observation, error, mcp_passed = None, None, False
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
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    passed = (all(value == "success" for value in required.values()) and mcp_passed
        and all(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin)
                for pin in (runtime_sha, hepta_sha)))
    return {"status": "PASS" if passed else "HOLD", "required_stage_outcomes": required,
            "selected_profile": PROFILES[kind], "mcp_report": observation,
            "mcp_report_read_error": error, "mcp_report_passed": mcp_passed,
            "runtime_mcp_qualified": bool(passed)}


def stage_outcomes(steps, module_mcp_path, core_mcp_path, runtime_sha, hepta_sha):
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in STAGES}
    profiles = {kind: mcp_outcome(kind, path, outcomes, runtime_sha, hepta_sha)
                for kind, path in (("module", module_mcp_path), ("core", core_mcp_path))}
    passed = all(row["runtime_mcp_qualified"] for row in profiles.values())
    return {"schema": "hepta.runtime.current-module-core-ci-stages.v2",
        "status": "PASS" if passed else "HOLD", "required_stage_outcomes": outcomes,
        "runtime_source": runtime_sha, "hepta_source": hepta_sha, "profile_outcomes": profiles,
        "object_only": True, "generated_object_invocations": 0,
        "runtime_mcp_qualified": bool(passed), "production_deployed": False,
        "whole_language_soundness_proved": False, "historical_qualification_inherited": False,
        "job_timeout_minutes": 60, "cold_wall_seconds": 180, "cold_cleanup_seconds": 3}


def generation_stage_outcomes(steps, path, runtime_sha, hepta_sha):
    stages = COMMON_STAGES + PROFILE_STAGES["generation"]
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in stages}
    profile = mcp_outcome("generation", path, outcomes, runtime_sha, hepta_sha)
    return {"schema": "hepta.runtime.current-generation-ci-stages.v1", "status": profile["status"],
        "required_stage_outcomes": outcomes, "runtime_source": runtime_sha, "hepta_source": hepta_sha,
        "profile_outcome": profile, "runtime_mcp_qualified": profile["runtime_mcp_qualified"],
        "object_only": True, "generated_object_invocations": 0, "production_deployed": False,
        "historical_qualification_inherited": False, "job_timeout_minutes": 60,
        "required_generation_stages": 19,
        "required_native_calls": {"generation": 175, "interruption": 16, "recovery": 16}}


def generation_core_stage_outcomes(steps, path, runtime_sha, hepta_sha):
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in required_stages("generation_core")}
    profile = mcp_outcome("generation_core", path, outcomes, runtime_sha, hepta_sha)
    return {"schema": "hepta.runtime.current-generation-core-ci-stages.v1", "status": profile["status"],
        "required_stage_outcomes": outcomes, "runtime_source": runtime_sha, "hepta_source": hepta_sha,
        "profile_outcome": profile, "runtime_mcp_qualified": profile["runtime_mcp_qualified"],
        "object_only": True, "generated_object_invocations": 0, "production_deployed": False,
        "historical_qualification_inherited": False, "job_timeout_minutes": 60,
        "required_generation_stages": 19, "required_native_calls": {"generation": 175,
            "interruption": 16, "recovery": 16, "core_interruption": 1, "core_recovery": 1}}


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
    source.add_argument("--hepta-source-sha", help="optional exact candidate; distinct from the default source pair")
    source.add_argument("--github-env", action="store_true",
                        help="export the selected exact commit to the current GitHub step environment")
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--kind", choices=tuple(BUILD_STATUSES), required=True)
    manifest.add_argument("--path", type=Path, required=True)
    manifest.add_argument("--build-report", type=Path, required=True)
    manifest.add_argument("--generation-selection", type=Path)
    manifest.add_argument("--interruption-selection", type=Path)
    manifest.add_argument("--generation-manifest-selection", type=Path)
    manifest.add_argument("--source-count-contract", choices=(CORE_SOURCE_COUNT_V3["selection"],))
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
    objects = sub.add_parser("objects")
    objects.add_argument("--kind", choices=tuple(PROFILES), required=True)
    objects.add_argument("--manifest", type=Path, required=True)
    objects.add_argument("--worker-root", type=Path, required=True)
    objects.add_argument("--source-count-contract", choices=(CORE_SOURCE_COUNT_V3["selection"],))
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
    for command in (source, manifest, objects, outcomes, generations, interruption, generation_outcomes,
                    core_interruption, core_outcomes):
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "source":
        value = select_source(args.pair, hepta_source_sha=args.hepta_source_sha)
        if args.github_env:
            require(bool(os.environ.get("GITHUB_ENV")), "GitHub environment output is required")
        outputs = {"hepta_source_sha": value["hepta_source_sha"]}
    elif args.command == "manifest":
        value = select_manifest(args.kind, args.path, args.build_report,
                                generation_selection=args.generation_selection,
                                interruption_selection=args.interruption_selection,
                                generation_manifest_selection=args.generation_manifest_selection,
                                source_count_contract=args.source_count_contract)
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
    elif args.command == "objects":
        value = select_objects(args.kind, args.manifest, args.worker_root,
                               source_count_contract=args.source_count_contract)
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
                                              args.runtime_sha, args.hepta_sha)
        elif args.command == "generation-core-outcomes":
            value = generation_core_stage_outcomes(steps, args.generation_core_mcp_report,
                                                   args.runtime_sha, args.hepta_sha)
        else:
            value = stage_outcomes(steps, args.module_mcp_report, args.core_mcp_report,
                                   args.runtime_sha, args.hepta_sha)
        value["stage_input_error"] = steps_error
        outputs = {}
    write_result(args.output, value, outputs)
    if args.command == "source" and args.github_env:
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as stream:
            stream.write(f"HEPTA_SOURCE_SHA={value['hepta_source_sha']}\n")
    print(json.dumps(value, sort_keys=True))
    return 1 if value.get("status") == "HOLD" else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Consume the sixth profile's original observations; never execute a compiler.

The workflow owns the unchanged cold, M0, 34-call closure, two interrupted
installations, fresh installation, ordinary Worker and Rust MCP commands.
These readers bind their original bytes, subjects and terminal results. A
selection file is not native execution authority or a machine-refinement proof.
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
_spec = importlib.util.spec_from_file_location("hia_current_object_ci_base", BASE_PATH)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require, same = base.require, base.same_bound_value

WORKER_PROFILE = "complete-object-regenerated-v9-object-development-v1"
PROFILE = "hia.complete-object-regenerated-compiler-linux-x86_64.v1"
BUILD_SCHEMA = "hepta.audit.complete-object-compiler-worker-build.v1"
MANIFEST_SCHEMA = "hepta.audit.complete-object-compiler-worker-installation.v1"
CLOSURE_SCHEMA = "hepta.audit.complete-compiler-object-closure.v1"
CLOSURE_PROFILE = "hia.experimental-complete-compiler-object-owned.v1"
MANIFEST_NAME = "object-compiler-manifest.json"
BUILDER = "experiments/hia_compiler_object_closure/build_worker_installation.py"
CLOSURE = "experiments/hia_compiler_object_closure/run.py"
OBSERVER = "experiments/hia_compiler_object_closure/run_object_worker_qualification.py"
MCP_OBSERVER = "experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py"
LIMIT = 1 << 20
EXPORTS = ["f32", "f66", "f67", "f92", "f96", "f97", "f98", "f99"]
OBJECT_SHA = "f84ed62f275337a0aad8d69a4216116efb6791147b468d9f04f69d2f11f344f6"
IMAGE_SHA = "a304ac0d082760ebacf3a018bf608ceed765acf73658ad754576015cf3085f62"
OLD_HARNESS_SHA = "4b8a3cb59270baf7079746ece2a021b65a802cfd25e63c2ae139272204197cc8"
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
             "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}
PLAN = (("packer", 1, ("packer.image.bin",)), ("pack-initial", 5, ("object.image.bin",)),
        ("interruption", 1, ()), ("object-1", 12, ("compiler.o", "compiler.image.bin")),
        ("pack-successor", 1, ("object.image.bin",)),
        ("object-2", 8, ("compiler.o", "compiler.image.bin")),
        ("flat-successor", 6, ("compiler.image.bin",)))
FILES = ("source-map.json", "complete-compiler.o", "object-compiler.image.bin",
         "frontend.image.bin", "cli-packer.image.bin", "hia-core-json",
         "build-request.json", "build-native.json", "build-owner.json", "build-observations.json")
CALLS = ("compile-frontend", "compile-cli-packer", "native-cli-pack")
WORKER_CHECKS = frozenset((
    "actual worker admits whole Core", "actual worker encoding re-emission is proved",
    "all current source pins unchanged",
    "complete original compiler passes ordinary object import and native re-emission",
    "fresh worker returns original request receipt",
    "hia_adopt remains unavailable to object-only module profile",
    "hia_evaluate remains unavailable to object-only module profile",
    "hia_rollback remains unavailable to object-only module profile",
    "hia_slot_status remains unavailable to object-only module profile",
    "issued profiles bind new module installation", "native compiler receipt binds sealed module executable",
    "new worker exposes current catalog", "shared output still denied",
    "tool cannot select administrator profile", "unissued backend profile denied"))
NEW_WORKER_CHECKS = WORKER_CHECKS | {
    "selected complete object compiler actually executes both ordinary subjects"}
OLD_WORKER_SEQUENCE = (
    "installation-manifest", "hia_describe", "hia_read", "hia_read", "hia_read",
    "hia_artifact", "hia_artifact", "hia_artifact", "hia_context", "hia_artifact",
    "hia_candidate", "hia_verify", "hia_emit", "hia_verify", "hia_emit", "hia_read",
    "hia_read", "hia_emit", "hia_emit", "hia_emit", "hia_slot_status", "hia_rollback",
    "hia_evaluate", "hia_adopt", "hia_describe", "hia_read", "hia_artifact", "hia_artifact",
    "hia_artifact", "hia_context", "hia_artifact", "hia_candidate", "hia_verify", "hia_emit",
    "hia_verify", "hia_emit", "hia_read", "hia_read", "hia_read", "hia_read", "hia_read",
    "hia_read", "hia_read", "hia_read", "hia_read", "hia_read", "hia_read", "hia_artifact",
    "hia_candidate")
STAGES = base.COMMON_STAGES + (
    "closure", "closure_selection", "native_interrupt", "native_interrupt_selection",
    "controller_interrupt", "controller_interrupt_selection", "installation",
    "installation_selection", "object_worker", "objects", "mcp")
MCP_CHECKS = frozenset((
    "real_mcp_ssh_discovery_binds_development_module",
    "real_mcp_ssh_discovery_binds_complete_object_compiler_lineage",
    "shared_unissued_profile_and_object_execution_refused",
    "adoption_rollback_and_slot_access_refused_before_effects",
    "complete_f0_resource_export_refused_by_original_core",
    "both_complete_original_subjects_use_path_capture",
    "fresh_worker_complete_original_refusal_group_observed",
    "fresh_worker_refusals_preserve_old_contexts_and_original_limits",
    "public_tool_cannot_select_admin_profile_or_launch_worker",
    "exact_sources_and_installation_unchanged",
    "word_complete_core_and_object_native_reemission",
    "complete_complete_core_and_object_native_reemission",
    "word-fresh-refusals_complete_core_and_object_native_reemission",
    "word_controller_restart_original_receipt", "complete_controller_restart_original_receipt",
    "word_fresh_worker_original_receipt", "complete_fresh_worker_original_receipt"))


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def exact_int(value, expected):
    return type(value) is int and value == expected


def fields(value, expected, label):
    require(type(value) is dict and all(same(value.get(k), v) for k, v in expected.items()), label)


def decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=pairs,
                       parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    require(type(value) is dict, "JSON record must be an object")
    return value


def snapshot(path, limit=LIMIT, *, empty=False):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "selected file traverses a symlink")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and (0 if empty else 1) <= before.st_size <= limit, "bounded single-link file required")
        chunks, size = [], 0
        while size <= before.st_size:
            chunk = os.read(fd, min(65536, before.st_size + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
        def identity(value):
            return tuple(getattr(value, name) for name in (
                "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size",
                "st_mtime_ns", "st_ctime_ns"))
        require(identity(before) == identity(os.fstat(fd)) ==
                identity(os.stat(path, follow_symlinks=False)) and len(raw) == before.st_size,
                "original file changed during capture")
        return raw, {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}
    finally:
        os.close(fd)


def record(path, limit=LIMIT):
    raw, observation = snapshot(path, limit)
    return decode(raw), observation


def pinned(path, pin, *, limit=LIMIT, empty=False):
    raw, observation = snapshot(path, limit, empty=empty)
    require(observation["sha256"] == (pin if type(pin) is str else pin["sha256"]),
            "original file digest differs")
    if type(pin) is dict:
        require(exact_int(pin.get("bytes"), len(raw)), "original file length differs")
    return raw, observation


def checks(value, names):
    require(type(value) is dict and set(value) == set(names)
            and all(v is True for v in value.values()), "complete original named checks required")


def require_scope(scope):
    fields(scope, {
        "default_selected": False, "release_qualified": False, "execution_authority": False,
        "object_only_runtime": True, "primitive_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"],
        "complete_compiler_functions": 126, "complete_compiler_blocks": 1520,
        "complete_compiler_operations": 8057, "construction_native_calls": 34,
        "installation_native_calls": 3, "compiler_origin": "ordinary-worker-complete-object",
        "public_resource_exports_enabled": False, "arbitrary_object_loading": False,
        "host_services_self_hosted": False, "all_input_refinement_proved": False,
        "physical_custody_restored_by_copy": False, "operator_pin_is_correctness_proof": False,
    }, "complete compiler scope or original counts differ")
    require(len(scope) == 17, "unknown complete compiler authority field")


def owner_record(folder, captured, *, receipt_name, stdio_prefix, seconds, returncode,
                 hepta_root, command_tail, cwd=None, environment=CLEAN_ENV):
    """Consume the original raw receipt and its exact supervisor request."""
    require(type(captured) is dict, "original owner missing")
    base.require_owner(captured, returncode, seconds)
    fields(captured, {
        "qualification_seconds": seconds, "cleanup_seconds": 3,
        "status": "QUALIFICATION_FAILED" if returncode else "OWNED_PROCESS_COMPLETED",
        "event_overflow": False, "interrupted_signals": [], "subreaper_enabled": True,
        "supervisor_returncode": 1 if returncode else 0,
    }, "owner status or original budget differs")
    require(captured["cleanup"].get("leader_reaped") is True, "original leader not reaped")
    folder = Path(folder).absolute()
    stdio = stdio_prefix + "." if stdio_prefix else ""
    raw, observation = pinned(folder / receipt_name, captured["receipt_sha256"])
    original = decode(raw)
    require(same(original, {k: v for k, v in captured.items()
                            if k not in ("receipt_sha256", "supervisor_returncode")}),
            "owner summary differs from its original receipt")
    request_raw, request_observation = pinned(
        folder / (receipt_name + ".request.json"), captured["request_sha256"], limit=65536)
    request = decode(request_raw)
    fields(request, {
        "schema": "hepta.hia.selfhost-process-owner.v1",
        "cwd": str(Path(cwd).absolute() if cwd else folder),
        "env": environment, "stdout_path": str(folder / (stdio + "stdout.raw")),
        "stderr_path": str(folder / (stdio + "stderr.raw")),
        "receipt_path": str(folder / receipt_name), "qualification_seconds": seconds, "cleanup_seconds": 3,
    }, "owner original command environment, paths or limits differ")
    command = request.get("command")
    require(type(command) is list and command and type(command[0]) is str
            and Path(command[0]).is_absolute() and command[1:] == command_tail,
            "owner belongs to another original command")
    require(type(request.get("parent_pid")) is int and request["parent_pid"] > 0
            and type(captured.get("parent_pid")) is int and captured["parent_pid"] == request["parent_pid"]
            and type(request.get("started_ns")) is int and request["started_ns"] > 0
            and type(request.get("deadline_ns")) is int
            and request["deadline_ns"] - request["started_ns"] == seconds * 1_000_000_000,
            "owner caller or deadline differs")
    _, implementation = snapshot(Path(hepta_root) / "tools/hia_selfhost_process_owner.py")
    require(request.get("implementation_sha256") == captured.get("implementation_sha256")
            == implementation["sha256"], "owner implementation differs from exact Hepta source")
    require(snapshot(folder / (stdio + "stderr.raw"), empty=True)[0] == b"",
            "original owner stderr is not empty")
    return request, {"receipt": observation, "request": request_observation}


def full_subject(complete):
    fields(complete, {"functions": 126, "blocks": 1520, "operations": 8057,
        "all_original_function_bodies_retained": True, "explicit_exports_added_to_positive_input": False,
        "implicit_scalar_exports": EXPORTS, "complete_compiler_object_emitted": True,
        "fresh_worker_request_replay_equal": True, "native_target_executions": 0,
        "full_compiler_execution_claimed": False, "compiler_entry_f0_exported": False},
        "full original 126-function subject or object-only scope differs")


def tool_transcript(expected, recorded):
    """Bind all original pairs; elapsed_ns is observer timing, never authority."""
    require(type(recorded) is list and len(recorded) == len(expected),
            "original complete tool transcript was omitted, replaced or reordered")
    for pair, row in zip(expected, recorded):
        require(type(row) is dict and set(row) == {"tool", "arguments", "response", "elapsed_ns"}
                and type(row["elapsed_ns"]) is str
                and re.fullmatch("[0-9]+", row["elapsed_ns"]) is not None
                and same(pair, {key: row[key] for key in ("tool", "arguments", "response")}),
                "original complete tool transcript was omitted, replaced or reordered")


def worker_records(root, worker, *, hepta_root, manifest, profile, original=False):
    """Check every retained request/response; pagination may add real read owners."""
    root, hepta_root = Path(root), Path(hepta_root)
    rows, calls = worker.get("worker_calls"), worker.get("tool_calls")
    require(type(rows) is list and rows and type(calls) is list, "whole Worker transcript required")
    if original:
        require([r.get("name") for r in rows] == list(OLD_WORKER_SEQUENCE)
                and len(calls) == 47, "original M0 needs all 49 owners and 47 tool pairs")
    else:
        require(len(rows) >= 49 and len(calls) == len(rows) - 2, "complete sixth Worker owners required")
    pins = worker.get("installation")
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v) for v in pins.values()),
            "complete Worker installation identity required")
    local_profile = worker["local_observer_profile"]
    fields(local_profile, {"schema": "hepta.audit.local-owned-module-worker-profile.v1",
        "installation": pins, "module_manifest_sha256": manifest["sha256"],
        "state_root": str(root / "agent-state"), "profile": profile}, "Worker local profile differs")
    harness = hepta_root / ("experiments/hia_compiler_modules_v9_worker/run_worker_qualification.py"
                           if original else OBSERVER)
    _, harness_pin = snapshot(harness)
    require(worker.get("harness_sha256") == harness_pin["sha256"], "Worker harness source differs")
    if original:
        require(harness_pin["sha256"] == OLD_HARNESS_SHA, "original M0 harness was changed")
    logged, admin = [], []
    for index, row in enumerate(rows):
        folder = root / ("worker-%03d" % index)
        require(row.get("directory") == folder.name, "Worker owner order or directory differs")
        config, config_pin = record(folder / "config.json", 65536)
        stdin, stdin_pin = pinned(folder / "stdin.bin", row["stdin_sha256"], limit=8 << 20, empty=True)
        stdout, _ = pinned(folder / "stdout.raw", row["stdout_sha256"], limit=8 << 20)
        pinned(folder / "stderr.raw", row["stderr_sha256"], empty=True)
        require(config.get("harness_sha256") == harness_pin["sha256"]
                and config.get("working_directory") == str(hepta_root)
                and same(config.get("argv"), row.get("argv")), "original Worker config differs")
        tail = ["-I", "-B", str(harness), "--worker-child", str(folder / "config.json"),
                "--config-sha256", config_pin["sha256"], "--input", str(folder / "stdin.bin"),
                "--input-sha256", stdin_pin["sha256"]]
        owner_record(folder, row["owner"], receipt_name="owner.json", stdio_prefix="",
            seconds=45, returncode=0, hepta_root=hepta_root, command_tail=tail,
            cwd=hepta_root, environment={"PATH": os.defpath})
        reply = decode(stdout)
        if index == 0:
            require(row.get("name") == "installation-manifest" and stdin == b"" and same(reply, pins),
                    "original installation discovery differs")
            continue
        request = decode(stdin)
        body = {k: v for k, v in request.items() if k != "request_sha256"}
        require(request.get("schema") == "hia-agent-worker-request-v1"
                and request.get("request_sha256") == digest(wire(body))
                and request.get("profile_sha256") == digest(wire(local_profile))
                and request.get("catalog_sha256") == pins["catalog_sha256"]
                and row.get("name") == request.get("tool"), "original Worker request binding differs")
        fields(reply, {"schema": "hia-agent-worker-report-v1", "complete": True,
            "tool": request["tool"], "request_sha256": request["request_sha256"],
            "profile_sha256": request["profile_sha256"], **pins}, "original Worker reply binding differs")
        pair = {"tool": request["tool"], "arguments": request["arguments"], "response": reply["response"]}
        if "selfhost_module_profile" in request["arguments"]:
            require(request["tool"] == "hia_emit" and request["arguments"]["selfhost_module_profile"] == profile
                    and reply["response"].get("status") == "rejected"
                    and "result" not in reply["response"], "public administrator-field refusal differs")
            admin.append(reply["response"])
        else:
            logged.append(pair)
    require(len(admin) == 1 and same(admin[0], worker.get("public_admin_field_refusal")),
            "original public administrator-field refusal differs")
    tool_transcript(logged, calls)
    return {"owners": len(rows), "tool_pairs": len(calls)}


def closure_selection(root, module_selection_path, worker_root, hepta_root, hepta_sha):
    root, hepta_root, worker_root = map(lambda p: Path(p).absolute(), (root, hepta_root, worker_root))
    selected, module_selection_pin = record(module_selection_path)
    require(selected.get("kind") == "module", "fresh M0 manifest selection required")
    module_manifest = selected["manifest"]
    _, current_manifest = snapshot(module_manifest["path"])
    require(same(current_manifest, module_manifest), "fresh M0 manifest changed")
    worker, worker_pin = record(worker_root / "report.json", 64 << 20)
    fields(worker, {"schema": "hepta.audit.current-v9-module-installed-worker-local.v1",
        "status": "ACTUAL_INSTALLED_CURRENT_V9_MODULE_WORKER_TOOL_PATH_PASS",
        "manifest_sha256": module_manifest["sha256"]}, "original M0 Worker did not pass")
    checks(worker.get("checks"), WORKER_CHECKS)
    full_subject(worker.get("complete_compiler"))
    worker_counts = worker_records(worker_root, worker, hepta_root=hepta_root,
        manifest=module_manifest, profile=base.PROFILES["module"], original=True)
    result, result_pin = record(root / "result.json")
    fields(result, {"schema": CLOSURE_SCHEMA, "profile": CLOSURE_PROFILE,
        "status": "COMPLETE_COMPILER_OBJECT_CLOSURE_PASS", "completed_native_calls": 34,
        "object_derived_compiler_calls": 11, "public_resource_exports_enabled": False,
        "production_activated": False}, "whole original object closure required")
    raw, report_pin = pinned(root / "report.json", result["report_sha256"])
    report = decode(raw)
    fields(report, {"schema": CLOSURE_SCHEMA, "profile": CLOSURE_PROFILE, "status": "PASS",
        "completed_native_calls": 34, "object_derived_compiler_calls": 11,
        "actual_candidate_flat_compiler_calls": 3, "reference_compiler_calls": 14,
        "native_hia_packer_calls": 6, "original_worker_generated_object_invocations": 0,
        "admitted_object_regenerations": 2, "admitted_flat_regenerations": 3,
        "interrupted_object_regenerations_not_admitted": 1, "all_products_reconciled_after_ECHILD": True,
        "reference_products_used_as_candidates": False}, "original closure counts or reconciliation differ")
    fields(report.get("scope"), {"public_worker_changed": False, "public_resource_exports_enabled": False,
        "scalar_exports": EXPORTS, "host_services_self_hosted": False, "all_input_refinement_proved": False,
        "production_activated": False, "operator_pin_is_correctness_proof": False,
        "new_public_execution_authority": False, "wall_seconds_per_stage": 20,
        "cpu_seconds_per_stage": 10, "address_space_bytes": 256 << 20,
        "stack_bytes": 8 << 20, "cleanup_seconds": 3}, "closure authority or original budget changed")
    source = report["source"]
    require(type(hepta_sha) is str and re.fullmatch("[0-9a-f]{40}", hepta_sha)
            and source.get("root") == str(hepta_root) and source.get("head") == hepta_sha
            and type(source.get("tree")) is str and re.fullmatch("[0-9a-f]{40}", source["tree"])
            and source.get("status") == "", "closure does not name the exact clean Hepta source")
    prefix = ["-I", "-S", "-B", str(hepta_root / CLOSURE),
        "--expected-head", hepta_sha, "--module-manifest", module_manifest["path"],
        "--module-manifest-sha256", module_manifest["sha256"],
        "--worker-report", worker_pin["path"], "--worker-report-sha256", worker_pin["sha256"],
        "--output", str(root), "--controller"]
    owner_record(root, result["owner"], receipt_name="controller-owner.json", stdio_prefix="controller",
        seconds=180, returncode=0, hepta_root=hepta_root, command_tail=prefix)
    inputs_raw, inputs_pin = pinned(root / "inputs.json", report["inputs_sha256"])
    inputs = decode(inputs_raw)
    fields(report["worker"], {"report_sha256": worker_pin["sha256"], "report_bytes": worker_pin["bytes"],
        "worker_processes": 49, "tool_calls": 47, "original_checks": 15,
        "source_map_sha256": worker["source_map_sha256"], "object_sha256": OBJECT_SHA,
        "original_generated_object_invocations": 0, "original_public_resource_export_refusal_preserved": True},
        "closure borrowed another original M0 Worker report")
    fields(inputs, {"schema": CLOSURE_SCHEMA, "profile": CLOSURE_PROFILE, "source": source,
        "module_manifest": module_manifest["path"], "module_manifest_sha256": module_manifest["sha256"],
        "worker": report["worker"], "object_binding": report["object_binding"]},
        "original closure input binding differs")
    before, _ = pinned(root / "source-before.json", report["source_map_sha256"])
    require(snapshot(root / "source-after.json")[0] == before
            and inputs.get("source_map_sha256") == digest(before), "closure source bytes changed")
    rows = report.get("stages")
    require(type(rows) is list and [r.get("stage") for r in rows] == [p[0] for p in PLAN],
            "all seven original ordered stages required")
    stages, prior = {}, {}
    for row, (name, count, filenames) in zip(rows, PLAN, strict=True):
        folder = root / name
        interrupted = name == "interruption"
        expected_status = "INTERRUPTED_NOT_ADMITTED" if interrupted else "ADMITTED"
        fields(row, {"status": expected_status, "native_calls": count, "native_calls_reconciled": True},
               "original stage count or admission differs")
        admission_raw, admission_pin = pinned(folder / "admission.json", row["admission_sha256"])
        admission = decode(admission_raw)
        fields(admission, {"schema": CLOSURE_SCHEMA, "profile": CLOSURE_PROFILE, "stage": name,
            "status": expected_status, "inputs_sha256": inputs_pin["sha256"], "owner": row["owner"],
            "native_calls": count, "artifacts": row["artifacts"]}, "original stage admission differs")
        request_raw, request_pin = pinned(folder / "request.json", admission["request_sha256"])
        fields(decode(request_raw), {"schema": CLOSURE_SCHEMA, "profile": CLOSURE_PROFILE,
            "stage": name, "inputs_sha256": inputs_pin["sha256"], "prior": prior},
            "original stage predecessor or request differs")
        owner_record(folder, row["owner"], receipt_name="owner.json", stdio_prefix="child",
            seconds=20, returncode=-15 if interrupted else 0, hepta_root=hepta_root,
            command_tail=["-I", "-S", "-B", str(hepta_root / CLOSURE), "--output", str(folder),
                          "--child", "--request-sha256", request_pin["sha256"]])
        native_raw, native_pin = pinned(folder / ("interrupted-call.json" if interrupted else "native-result.json"),
                                       admission["native_sha256"])
        native = decode(native_raw)
        require(native.get("request_sha256") == request_pin["sha256"], "native stage request differs")
        require(type(admission.get("artifacts")) is dict and set(admission["artifacts"]) == set(filenames),
                "original stage product inventory differs")
        for filename, pin in admission["artifacts"].items():
            pinned(folder / filename, pin)
        prior[name] = admission_pin["sha256"]
        stages[name] = {"admission": admission_pin, "native": native_pin}
    object_raw, object_pin = pinned(root / "object-1/compiler.o", OBJECT_SHA)
    require(snapshot(root / "object-2/compiler.o")[0] == object_raw
            and snapshot(worker_root / "complete-compiler.o")[0] == object_raw,
            "complete object lineage substituted reference or partial output")
    image_raw, image_pin = pinned(root / "pack-successor/object.image.bin", IMAGE_SHA)
    require(snapshot(root / "pack-initial/object.image.bin")[0] == image_raw,
            "actual object-derived compiler images differ")
    lineage = {"closure_result_sha256": result_pin["sha256"], "closure_report_sha256": report_pin["sha256"],
        "closure_inputs_sha256": inputs_pin["sha256"], "source": source, "closure_directory": str(root),
        "worker_report": worker_pin["path"], "worker_report_sha256": worker_pin["sha256"],
        "worker": report["worker"], "object_binding": report["object_binding"],
        "selected_object_stage": "object-1", "selected_image_stage": "pack-successor",
        "selected_image_sha256": image_pin["sha256"], "construction_native_calls": 34}
    return {"schema": "hepta.runtime.current-object-closure-selection.v1", "root": str(root),
        "hepta_root": str(hepta_root), "hepta_source_sha": hepta_sha, "module_selection": module_selection_pin,
        "module_manifest": module_manifest, "worker_report": worker_pin, "worker_counts": worker_counts,
        "result": result_pin, "report": report_pin, "source_map_sha256": digest(before),
        "stages": stages, "object": object_pin, "image": image_pin, "lineage": lineage,
        "selection_only": True, "runtime_mcp_qualified": False}


def read_closure(path):
    value, pin = record(path)
    require(value.get("schema") == "hepta.runtime.current-object-closure-selection.v1"
            and value.get("selection_only") is True and value.get("runtime_mcp_qualified") is False,
            "original closure selection required")
    actual = closure_selection(value["root"], value["module_selection"]["path"],
        Path(value["worker_report"]["path"]).parent, value["hepta_root"], value["hepta_source_sha"])
    require(same(actual, value), "closure selection or its original bytes changed")
    return value, pin


def installation_records(root, closure, kind, observed_exit_code):
    """Native interruption succeeds as a control; outer interruption returns HOLD."""
    require(kind in ("native", "controller", "published"), "unknown installation stage")
    require(exact_int(observed_exit_code, 1 if kind == "controller" else 0),
            "original installation exit status differs")
    root, hepta = Path(root).absolute(), Path(closure["hepta_root"])
    result, result_pin = record(root / "result.json")
    report, report_pin = record(root / "report.json")
    fields(result, {"schema": BUILD_SCHEMA, "profile": PROFILE}, "installation result profile differs")
    fields(report, {"schema": BUILD_SCHEMA, "profile": PROFILE, "native_calls": 3,
        "production_activated": False, "public_resource_exports_enabled": False,
        "original_owned_storage_reconciled_after_ECHILD": True, "installed": False,
        "lineage": closure["lineage"]}, "original full unpublished native construction required")
    expected_report = ("COMPLETE_OBJECT_INSTALLATION_INTERRUPTED_NOT_ADMITTED" if kind == "native"
                       else "COMPLETE_OBJECT_COMPILER_WORKER_INSTALLATION_PREPARED")
    require(report.get("status") == expected_report, "interrupted or prepared controller status differs")
    tail = ["-I", "-S", "-B", str(hepta / BUILDER), "--expected-head", closure["hepta_source_sha"],
        "--module-manifest", closure["module_manifest"]["path"],
        "--module-manifest-sha256", closure["module_manifest"]["sha256"],
        "--closure-root", closure["root"], "--closure-result-sha256", closure["result"]["sha256"],
        "--worker-report", closure["worker_report"]["path"],
        "--worker-report-sha256", closure["worker_report"]["sha256"],
        "--output", str(root), "--controller"]
    if kind != "published":
        tail.append("--interrupt-after-native" if kind == "native" else "--interrupt-controller-after-prepare")
    owner_record(root, result["owner"], receipt_name="controller-owner.json", stdio_prefix="controller",
        seconds=180, returncode=-15 if kind == "controller" else 0, hepta_root=hepta, command_tail=tail)
    if kind == "controller":
        require(result.get("status") == "HOLD" and type(result.get("error")) is str
                and "installation" not in result, "outer interruption was promoted to publication")
    else:
        fields(result, {"status": expected_report if kind == "native" else
            "COMPLETE_OBJECT_COMPILER_WORKER_INSTALLATION_PUBLISHED",
            "report_sha256": report_pin["sha256"], "native_calls": 3, "installed": kind == "published"},
            "installation result lost its completed controller")
    native_root = root / "native"
    request, request_pin = record(native_root / "request.json")
    fields(request, {"schema": BUILD_SCHEMA, "profile": PROFILE,
        "source": closure["lineage"]["source"], "source_map_sha256": closure["source_map_sha256"],
        "baseline_manifest": closure["module_manifest"]["path"],
        "baseline_manifest_sha256": closure["module_manifest"]["sha256"],
        "lineage": closure["lineage"], "interrupted": kind == "native"},
        "native installation request belongs to another construction")
    native_process, _ = owner_record(native_root, report["owner"], receipt_name="owner.json", stdio_prefix="child",
        seconds=20, returncode=-15 if kind == "native" else 0, hepta_root=hepta,
        command_tail=["-I", "-S", "-B", str(hepta / BUILDER), "--output", str(native_root),
                      "--child", "--request-sha256", request_pin["sha256"]])
    require(type(result["owner"].get("qualification_pid")) is int
            and result["owner"]["qualification_pid"] > 0
            and type(report["owner"].get("parent_pid")) is int
            and report["owner"]["parent_pid"] == result["owner"]["qualification_pid"],
            "native owner was not called by this original controller")
    native, native_pin = record(native_root / ("interrupted-native.json" if kind == "native" else "native-result.json"))
    fields(native, {"schema": BUILD_SCHEMA, "profile": PROFILE, "request_sha256": request_pin["sha256"],
        "native_calls": 3, "product_admitted": False, "interrupted": kind == "native"},
        "native result or interruption differs")
    require(type(native.get("observations")) is list and [row.get("name") for row in native["observations"]] == list(CALLS),
            "all three original ordered native calls required")
    products, previous = {}, native_process["started_ns"]
    for row, name in zip(native["observations"], ("frontend.image.bin", "cli-packer.image.bin", "hia-core-json"), strict=True):
        require(type(row.get("native_started_ns")) is int and type(row.get("native_finished_ns")) is int
                and previous <= row["native_started_ns"] <= row["native_finished_ns"] < native_process["deadline_ns"],
                "native call interval differs from its original owner deadline")
        previous = row["native_finished_ns"]
        require(type(row.get("core_u32")) is int and 0 < row["core_u32"] <= LIMIT,
                "native product extent must be a nonboolean integer")
        raw, _ = snapshot(native_root / row["output_storage"], LIMIT + 32)
        require(len(raw) == LIMIT + 32 and raw[:16] == b"\xa7" * 16 and raw[-16:] == b"\x7a" * 16
                and digest(raw[16:-16]) == row.get("output_sha256")
                and raw[16 + row["core_u32"]:-16] == b"\xa5" * (LIMIT - row["core_u32"]),
                "native output backing or untouched tail changed")
        products[name] = raw[16:16 + row["core_u32"]]
        work, _ = snapshot(native_root / row["workspace_storage"], LIMIT + 32)
        require(len(work) == LIMIT + 32 and work[:16] == b"\xa7" * 16 and work[-16:] == b"\x7a" * 16
                and digest(work[16:-16]) == row.get("workspace_sha256"), "native workspace backing changed")
        observed, _ = record(native_root / ("invoke-" + row["name"] + ".observation.json"), 65536)
        require(same(observed, row), "original native call observation changed")
    if kind != "published":
        require(not (root / "installation-files").exists(), "interrupted build published an installation")
    if kind == "native":
        require(result.get("installation") is None and not (root / "prepared-files").exists(),
                "interrupted native products became eligible")
        members = {}
    else:
        require(type(report.get("prepared_files")) is dict and set(report["prepared_files"]) == set(FILES),
                "full original prepared inventory required")
        members = {}
        for name, pin in report["prepared_files"].items():
            raw, observation = pinned(root / "prepared-files" / name, pin)
            members[name] = observation
            if name in products:
                require(raw == products[name], "prepared product is not its original native output")
        require(snapshot(root / "prepared-files/complete-compiler.o")[0] == snapshot(closure["object"]["path"])[0]
                and snapshot(root / "prepared-files/object-compiler.image.bin")[0] ==
                    snapshot(closure["image"]["path"])[0], "installation replaced the actual complete compiler")
    return {"kind": kind, "root": str(root), "observed_exit_code": observed_exit_code, "result": result_pin,
        "report": report_pin, "native": native_pin, "request": request_pin, "prepared_files": members,
        "lineage": closure["lineage"], "installed": kind == "published"}


def select_interruption(root, closure_path, kind, observed_exit_code):
    closure, closure_pin = read_closure(closure_path)
    require(kind in ("native", "controller"), "only the two original interruption controls are selectable")
    observation = installation_records(root, closure, kind, observed_exit_code)
    return {"schema": "hepta.runtime.current-object-installation-interruption.v1",
        "closure_selection": closure_pin, "observation": observation,
        "selection_only": True, "runtime_mcp_qualified": False}


def select_manifest(root, closure_path, native_path, controller_path):
    closure, closure_pin = read_closure(closure_path)
    interruptions = {}
    for kind, path in (("native", native_path), ("controller", controller_path)):
        value, pin = record(path)
        require(value.get("schema") == "hepta.runtime.current-object-installation-interruption.v1"
                and same(value.get("closure_selection"), closure_pin), "same-closure interruption selection required")
        original = value["observation"]
        current = installation_records(original["root"], closure, kind, original["observed_exit_code"])
        require(same(current, original), "original interrupted construction changed")
        interruptions[kind] = {"selection": pin, "observation": current}
    root = Path(root).absolute()
    require(len({str(root), *(v["observation"]["root"] for v in interruptions.values())}) == 3,
            "both interruptions and fresh recovery require three distinct original directories")
    construction = installation_records(root, closure, "published", 0)
    result, _ = record(root / "result.json")
    manifest, manifest_pin = record(root / "installation-files" / MANIFEST_NAME)
    fields(manifest, {"schema": MANIFEST_SCHEMA, "profile": PROFILE, "target": "x86_64-unknown-linux-gnu",
        "qualification": "development", "source_map_sha256": closure["source_map_sha256"],
        "baseline_module_manifest": closure["module_manifest"]["path"],
        "baseline_module_manifest_sha256": closure["module_manifest"]["sha256"],
        "closure_root": closure["root"], "closure_result_sha256": closure["result"]["sha256"],
        "worker_report": closure["worker_report"]["path"], "worker_report_sha256": closure["worker_report"]["sha256"],
        "controller": {"directory": str(root), "owner": result["owner"],
                       "report_sha256": construction["report"]["sha256"]}},
        "published manifest is not the original complete construction")
    require_scope(manifest.get("scope"))
    require(type(manifest.get("files")) is dict and set(manifest["files"]) == set(FILES),
            "published closed installation inventory differs")
    require(set(p.name for p in (root / "installation-files").iterdir()) ==
            set(FILES) | {"compiler-manifest.json", MANIFEST_NAME}, "unexpected installed member")
    for name, pin in manifest["files"].items():
        raw, _ = pinned(root / "installation-files" / name, pin)
        require(raw == snapshot(root / "prepared-files" / name)[0], "published member differs from original prepared bytes")
    legacy_raw, _ = pinned(root / "installation-files/compiler-manifest.json", manifest["compiler_manifest_sha256"])
    legacy = decode(legacy_raw)
    require(legacy.get("cold_report_sha256") is None and legacy.get("compiler_sha256") == IMAGE_SHA
            and legacy.get("executable_sha256") == manifest["files"]["hia-core-json"]["sha256"],
            "selected complete compiler gained inherited cold authority or changed executable")
    installation = result.get("installation")
    require(type(installation) is dict and same({k: installation[k] for k in ("path", "sha256", "bytes")}, manifest_pin),
            "publication result does not bind the actual manifest")
    identity = installation["producer"]
    fields(identity, {"schema": MANIFEST_SCHEMA, "profile": PROFILE,
        "manifest_sha256": manifest_pin["sha256"], "source_map_sha256": closure["source_map_sha256"],
        "baseline_module_manifest_sha256": closure["module_manifest"]["sha256"],
        "qualification": "development", "scope": manifest["scope"], "complete_object_lineage": closure["lineage"]},
        "published producer identity differs")
    require(identity.get("compiler_source_sha256") ==
            snapshot(Path(closure["hepta_root"]) / "examples/hia_bootstrap/selfhost.hepta")[1]["sha256"],
            "published compiler source identity differs")
    return {"schema": "hepta.runtime.current-object-compiler-manifest-selection.v1",
        "root": str(root), "manifest": manifest_pin, "closure_selection": closure_pin,
        "interruptions": interruptions, "construction": construction, "identity": identity,
        "compiler_executable_sha256": legacy["executable_sha256"],
        "selection_only": True, "runtime_mcp_qualified": False}


def read_manifest(path):
    value, pin = record(path, 8 << 20)
    require(value.get("schema") == "hepta.runtime.current-object-compiler-manifest-selection.v1"
            and value.get("selection_only") is True and value.get("runtime_mcp_qualified") is False,
            "original complete compiler installation selection required")
    current = select_manifest(value["root"], value["closure_selection"]["path"],
        value["interruptions"]["native"]["selection"]["path"],
        value["interruptions"]["controller"]["selection"]["path"])
    require(same(current, value), "installation selection or original evidence changed")
    return value, pin


def select_objects(manifest_path, worker_root):
    selected, selected_pin = read_manifest(manifest_path)
    closure, _ = record(selected["closure_selection"]["path"])
    worker_root = Path(worker_root).absolute()
    worker, worker_pin = record(worker_root / "report.json", 64 << 20)
    fields(worker, {"schema": "hepta.audit.complete-object-compiler-installed-worker-local.v1",
        "status": "ACTUAL_COMPLETE_OBJECT_COMPILER_WORKER_TOOL_PATH_PASS",
        "manifest_sha256": selected["manifest"]["sha256"],
        "source_map_sha256": selected["identity"]["source_map_sha256"]}, "fresh sixth ordinary Worker required")
    checks(worker.get("checks"), NEW_WORKER_CHECKS)
    fields(worker.get("scope"), {"actual_installed_worker": True, "rust_mcp_exercised": False,
        "ssh_exercised": False, "generated_object_invocations": 0, "full_cold_qualification_passed": False,
        "default_selected": False, "object_only": True, "copied_state_restores_physical_custody": False,
        "local_worker_owner_seconds": 45, "frozen_context_total_wall_ms": 600000,
        "frozen_context_native_wall_ms": 10000, "native_compiler_uses_remaining_context_deadline": True,
        "cleanup_seconds": 3}, "sixth Worker authority or original request/context budget differs")
    full_subject(worker.get("complete_compiler"))
    counts = worker_records(worker_root, worker, hepta_root=closure["hepta_root"],
        manifest=selected["manifest"], profile=WORKER_PROFILE)
    fields(worker.get("selected_compiler_execution"), {
        "origin": "ordinary-worker-complete-object", "selected_compiler_image_sha256": IMAGE_SHA,
        "selected_compiler_executable_sha256": selected["compiler_executable_sha256"],
        "word_and_complete_subjects_emitted_by_selected_compiler": True,
        "newly_emitted_target_object_executed": False, "lineage": selected["identity"]["complete_object_lineage"]},
        "ordinary Worker did not retain its exact complete compiler lineage")
    objects = {}
    for label, filename, receipt_name in (("word", "candidate.o", "build-receipt.json"),
            ("complete", "complete-compiler.o", "complete-compiler-build.json")):
        _, object_pin = snapshot(worker_root / filename)
        build, build_pin = record(worker_root / receipt_name, 8 << 20)
        producer = build.get("native_build", {}).get("producer_receipt", {})
        fields(producer, {"artifact_sha256": object_pin["sha256"], "artifact_bytes": object_pin["bytes"],
            "module_installation": selected["identity"]}, "ordinary object receipt lost its compiler or complete bytes")
        require(build.get("output_kind") == "object"
                and build.get("native_artifact", {}).get("sha256") == object_pin["sha256"],
                "ordinary object artifact binding differs")
        fields(producer.get("capture"), {"execution": "sealed-memfd-exec", "leader_reaped": True,
            "returncode": 0}, "ordinary compiler did not complete through the original sealed owner")
        require(producer.get("compiler_provenance", {}).get("compiler_sha256") == IMAGE_SHA,
                "ordinary object was produced by another compiler")
        objects[label] = {**object_pin, "build_receipt": build_pin}
    require(objects["complete"]["sha256"] == OBJECT_SHA, "full 126-function object changed")
    return {"schema": "hepta.runtime.current-object-compiler-object-selection.v1",
        "selected_profile": WORKER_PROFILE, "manifest_selection": selected_pin,
        "manifest": selected["manifest"], "identity": selected["identity"], "worker_report": worker_pin,
        "worker_counts": counts, "objects": objects, "object_only": True,
        "generated_object_invocations": 0, "object_pins_are_not_mcp_qualification": True}


def mcp_owner(root, label, observation, pins, worker_config, calls):
    """Consume retained Rust-owner bytes; this never recreates a process owner."""
    require(type(observation) is dict, "original MCP owner observation missing")
    owner, status, capture = (observation.get(k) for k in ("owner", "status", "capture"))
    require(type(owner) is dict and type(owner.get("id")) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner["id"]) is not None,
            "original MCP owner identity missing")
    ident = owner["id"]
    fields(status, {"job_id": ident, "state": "succeeded", "exit_code": 0,
        "terminal_publication_confirmed": True, "timed_out": False, "cancelled": False},
        "MCP owner lacks its original successful terminal state")
    fields(capture, {"job_id": ident, "host": "loopback", "status": "COMPLETE",
        "limit_per_stream": 512 * 1024}, "MCP worker capture is missing or a bounded prefix")
    require(type(capture.get("read_calls")) is int and 0 < capture["read_calls"] <= 32,
            "MCP worker capture count differs")
    folder = Path(root) / ("owner-" + label)
    captured, _ = record(folder / (ident + ".json"), 1 << 20)
    require(same(captured, capture), "MCP capture receipt changed")
    streams = capture.get("streams")
    require(type(streams) is dict and set(streams) == {"stdout", "stderr"}, "complete MCP streams required")
    contents = {}
    for name, row in streams.items():
        require(type(row) is dict and row.get("path") == ident + "." + name
                and type(row.get("retained_bytes")) is int and 0 <= row["retained_bytes"] <= 512 * 1024,
                "MCP stream path or exact extent differs")
        raw, _ = pinned(folder / row["path"], {"sha256": row["sha256"], "bytes": row["retained_bytes"]},
                        limit=512 * 1024, empty=name == "stderr")
        fields(row.get("observation"), {"next_offset": len(raw), "size": len(raw), "eof": True},
               "original MCP stream has not reached complete EOF")
        contents[name] = raw
    require(contents["stderr"] == b"", "original MCP worker stderr is not empty")
    worker = decode(contents["stdout"])
    require(same(worker, observation.get("worker")), "original complete MCP worker bytes changed")
    fields(worker, {"schema": "hia-agent-worker-report-v1", "complete": True,
        "profile_sha256": digest(wire(worker_config)), **pins}, "MCP worker source/profile identity differs")
    require(type(calls) is list and calls, "original complete MCP tool transcript required")
    matching = []
    for call in calls:
        require(type(call) is dict and set(call) == {"tool", "arguments", "response", "elapsed_ns"},
                "original MCP tool record shape differs")
        body = {"schema": "hia-agent-worker-request-v1", "tool": call["tool"],
                "arguments": call["arguments"], "profile_sha256": worker["profile_sha256"],
                "catalog_sha256": pins["catalog_sha256"]}
        if digest(wire(body)) == worker.get("request_sha256"):
            require(call["tool"] == worker.get("tool") and same(call["response"], worker.get("response")),
                    "MCP original request and response were rebound")
            matching.append(call)
    require(matching, "retained MCP worker lost its actual original request")
    arguments = matching[0]["arguments"]
    key = arguments.get("request_key")
    key_body = ({"tool": worker["tool"], "key": key} if type(key) is str else
                {"tool": worker["tool"], "readonly_request_sha256": worker["request_sha256"]})
    require(owner.get("idempotency_key") == "hia-agent-" + digest(wire(key_body)),
            "MCP durable owner belongs to another original request")
    return worker


def mcp_binding(objects_path, mcp_path, runtime_sha, hepta_sha):
    selected, selection_pin = record(objects_path, 8 << 20)
    require(selected.get("schema") == "hepta.runtime.current-object-compiler-object-selection.v1",
            "fresh sixth object selection required")
    actual = select_objects(selected["manifest_selection"]["path"], Path(selected["worker_report"]["path"]).parent)
    require(same(actual, selected), "sixth object selection or its original byte evidence changed")
    mcp, mcp_pin = record(mcp_path, 64 << 20)
    fields(mcp, {"schema": "hepta.runtime.current-v9-module-mcp.v1", "status": "PASS",
        "environment_profile": "github-disposable-ssh-v1", "cleanup_errors": [],
        "complete_object_compiler_selection": selected["identity"],
        "expected_objects_must_come_from_new_local_gate": True,
        "expected_object_pins_are_not_mcp_qualification": True},
        "sixth actual Rust MCP result, cleanup or compiler identity differs")
    checks(mcp.get("checks"), MCP_CHECKS)
    fields(mcp.get("scope"), {"selected_profile": WORKER_PROFILE, "development_only": True,
        "object_only": True, "cold_report_sha256": None, "full_cold_qualification_passed": False,
        "generated_object_invocations": 0, "independent_refinement_proved": False,
        "default_profile_changed": False, "production_deployed": False,
        "copied_state_grants_execution_authority": False,
        "complete_object_compiler_selected": True, "complete_object_construction_native_calls": 34,
        "compiler_installation_native_calls": 3, "previous_profile_qualification_inherited": False,
        "fresh_refusal_preparation_is_retained_replay": False,
        "fresh_refusal_preparation_performed_new_object_codegen": True},
        "sixth MCP authority or finite construction scope differs")
    sources = mcp.get("sources", {})
    require(sources.get("runtime", {}).get("commit") == runtime_sha
            and sources.get("hepta", {}).get("commit") == hepta_sha
            and same(mcp.get("sources_after"), sources), "MCP source pair differs or changed")
    manifest, _ = record(selected["manifest_selection"]["path"], 8 << 20)
    closure, _ = record(manifest["closure_selection"]["path"])
    _, observer = snapshot(Path(closure["hepta_root"]) / MCP_OBSERVER)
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
        "memory_max_bytes": 1073741824}, "original MCP worker selection or budgets differ")
    pins = mcp.get("installation")
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v) for v in pins.values()),
            "original MCP installation identity required")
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
            "module_installation": selected["identity"]}, "MCP build receipt lost exact compiler lineage")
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
        retained = {}
        for phase in ("source-capture", "import", "core-admission", "emission-original", "encoding"):
            key = label + "-" + phase
            retained[phase] = mcp_owner(Path(mcp_path).parent, key, owners.get(key),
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
                replay_worker = mcp_owner(Path(mcp_path).parent, key, owners.get(key),
                                          pins, worker_config, mcp.get("calls"))
                require(same(replay_worker, retained["emission-original"])
                        and owners[key]["owner"]["id"] == subject[phase.replace("-", "_")]["owner_id"],
                        "MCP replay booleans cannot replace original complete worker bytes or owner")
    return selection_pin, mcp_pin


def stage_outcomes(steps, mcp_path, objects_path, runtime_sha, hepta_sha):
    outcomes = {name: (steps[name].get("outcome", "missing")
                      if type(steps) is dict and name in steps and type(steps[name]) is dict
                      else "missing" if type(steps) is dict and name not in steps else "invalid")
                for name in STAGES}
    passed, selection_pin, mcp_pin, error = False, None, None, None
    try:
        require(all(type(pin) is str and re.fullmatch("[0-9a-f]{40}", pin)
                    for pin in (runtime_sha, hepta_sha)), "exact source pair required")
        selection_pin, mcp_pin = mcp_binding(objects_path, mcp_path, runtime_sha, hepta_sha)
        passed = all(value == "success" for value in outcomes.values())
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    return {"schema": "hepta.runtime.current-object-compiler-ci-stages.v1",
        "status": "PASS" if passed else "HOLD", "required_stage_outcomes": outcomes,
        "runtime_source": runtime_sha, "hepta_source": hepta_sha, "selected_profile": WORKER_PROFILE,
        "object_selection": selection_pin, "mcp_report": mcp_pin, "binding_error": error,
        "runtime_mcp_qualified": passed, "object_only": True, "generated_object_invocations": 0,
        "production_deployed": False, "whole_language_soundness_proved": False,
        "historical_qualification_inherited": False, "job_timeout_minutes": 60,
        "cold_wall_seconds": 180, "cold_cleanup_seconds": 3,
        "construction_native_calls": {"closure": 34, "native_interruption": 3,
                                      "controller_interruption": 3, "fresh_installation": 3}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    closure = sub.add_parser("closure")
    for name in ("root", "module-selection", "worker-root", "hepta-root", "output"):
        closure.add_argument("--" + name, type=Path, required=True)
    closure.add_argument("--hepta-sha", required=True)
    interrupted = sub.add_parser("interruption")
    interrupted.add_argument("--kind", choices=("native", "controller"), required=True)
    interrupted.add_argument("--observed-exit-code", type=int, required=True)
    for name in ("root", "closure-selection", "output"):
        interrupted.add_argument("--" + name, type=Path, required=True)
    installed = sub.add_parser("manifest")
    for name in ("root", "closure-selection", "native-interruption-selection",
                 "controller-interruption-selection", "output"):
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
    if args.command == "closure":
        value = closure_selection(args.root, args.module_selection, args.worker_root, args.hepta_root, args.hepta_sha)
        outputs = {"closure_result_sha256": value["result"]["sha256"],
                   "worker_report_sha256": value["worker_report"]["sha256"]}
    elif args.command == "interruption":
        value = select_interruption(args.root, args.closure_selection, args.kind, args.observed_exit_code)
    elif args.command == "manifest":
        value = select_manifest(args.root, args.closure_selection,
            args.native_interruption_selection, args.controller_interruption_selection)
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

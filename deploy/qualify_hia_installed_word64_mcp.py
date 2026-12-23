#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Independent installed word64 workspace qualification through ordinary MCP.

This gate executes the explicit borrowed-entry compiler route only when invoked.
Every graph and complete compile has its own retained owner originals. Previous
M3 qualification, wheel provenance and metadata preparation grant no word64 PASS.
Generated ELF is retained without executing it; machine refinement is unsupported.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_private_release as base
import package_hia_release_pair as pair
import hia_installed_worker_entry as entry
import qualify_hia_installed_mcp as installed
import prepare_hia_installed_word64_compiler as preparation

PROFILE = preparation.PROFILE
SCHEMA = "hepta.runtime.installed-word64-workspace-mcp.v1"
BACKEND = "hia-native-installed-m3-word64-workspace"
TARGET = "x86_64-unknown-linux-gnu"
WORKER_SECONDS = 120
TRANSPORT_SECONDS = 180
RESPONSE_SECONDS = 30
CONTEXT_WALL_MS = 600000
BUDGETS = {
    "worker_seconds": WORKER_SECONDS, "worker_memory_bytes": 1073741824,
    "transport_seconds": TRANSPORT_SECONDS, "response_seconds": RESPONSE_SECONDS,
    "per_context_wall_ms": CONTEXT_WALL_MS, "per_context_native_wall_ms": 10000,
    "per_context_memory_bytes": 536870912, "portable_prepare_seconds": 120,
    "native_stage_seconds": 20, "native_cleanup_seconds": 3,
    "native_cpu_seconds": 10, "native_address_space_bytes": 256 << 20,
    "native_stack_bytes": 8 << 20, "native_core_bytes": 0,
    "retained_operation_bytes": 64 << 20, "artifact_bytes": 8 << 20,
}
ORIGINALS_PROFILE = {
    "schema": "hepta.hia.agent.installed-word64-originals.v2",
    "aggregate_byte_limit": str(64 << 20), "chunk_byte_limit": str(1 << 20),
    "guarded_backing_capacity_included": True, "duplicate_logical_files_counted": True,
    "complete_actual_inventory_required": True, "module_wire_lengths_affect_capture_capacity": True,
}
CHECKS = frozenset({
    "same_job_source_cold_M3_Core_and_fresh_wheel_bound",
    "actual_twelve_tools_and_separate_installed_profile",
    "complete_two_module_borrowed_workspace_issued",
    "candidate_and_verification_have_distinct_owned_graph_calls",
    "full_issued_Core_recompilation_all_four_roles_and_linked_ELF",
    "unsupported_format_output_backend_claims_and_execution_refused",
    "adoption_rollback_and_slot_access_refused_before_effects",
    "controller_restart_original_receipt", "fresh_worker_original_receipt",
    "public_caller_cannot_select_installed_profile",
    "wrong_wrapper_pin_unknown_preserves_original_owner",
    "all_original_worker_streams_origins_and_terminal_owners",
    "all_native_operation_owners_join_actual_installed_worker",
    "full_source_installed_native_and_binary_unchanged",
})
FALSE_SCOPES = (
    "qualification_inherited", "original_M3_qualification_transferred",
    "old_four_profile_union_extended", "fresh_replay_is_new_codegen",
    "fresh_replay_repeats_solver", "original_source_records_rewritten",
    "original_physical_custody_restored", "installed_cold_rebuild_verified",
    "whole_worker_native", "universal_machine_refinement_proved",
    "encoding_check_supported", "slot_invocation_supported",
    "default_selected", "production_activated",
)


def same(left, right):
    return preparation.same(left, right)


def digest(value):
    return (type(value) is str and len(value) == 64
        and all(letter in "0123456789abcdef" for letter in value))


def source_identity(value):
    return (type(value) is dict and set(value) == {"commit", "tree"}
        and all(type(pin) is str and len(pin) == 40
            and all(letter in "0123456789abcdef" for letter in pin) for pin in value.values()))


def scope(verified):
    return {"selected_profile": PROFILE, "installed_word64_MCP_verified": verified,
        "generated_target_invocations": 0, **{name: False for name in FALSE_SCOPES}}


def worker_argv(profile):
    return preparation.worker_argv(profile)


def discovery_argv(launcher):
    return preparation.discovery_argv(launcher)


def operator_pins(pins, binding):
    base.require(type(pins) is dict
        and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
        and all(digest(pin) for pin in pins.values())
        and binding.get("profile") == PROFILE,
        "word64 discovery requires exactly its Worker/backend/catalog pins and no helper authority")
    return copy.deepcopy(pins)

def bind_support_processes(observations, launchers, output, helper):
    """Bind the actual installed discovery; no consumer or lease is selected."""
    base.require(set(launchers) == {"worker"}
        and all(row["mode"] == "worker" for _, row, _ in observations),
        "installed word64 compile-only qualification cannot acquire a consumer")
    rows = [(row, streams) for _, row, streams in observations
            if "--installation-manifest" in row["argv"]]
    base.require(len(rows) == 1, "one original installed word64 discovery is required")
    row, streams = rows[0]
    base.require(type(row["returncode"]) is int and row["returncode"] == 0
        and row["argv"] == discovery_argv(launchers["worker"])
        and streams["stdin"] == b""
        and streams["stdout"] == base.capture(Path(output) / "installation.stdout.json")[0],
        "installed word64 discovery lost its original exit, argv or raw output")
    return {"discovery_processes": 1, "consumer_processes": 0, "consumer_protocol_messages": 0}


def selected_profile(session, binding):
    """Read every issued selected profile; an older qualification grants nothing."""
    manifest = session.manifest
    names = ("compiler", "target", "backend", "validation", "lowering", "plan")
    profiles = {name: session.read_json(manifest["profile_manifests"][name]) for name in names}
    compiler, target, backend = (profiles[name] for name in ("compiler", "target", "backend"))
    validation, lowering, plan = (profiles[name] for name in ("validation", "lowering", "plan"))
    identity, producer = binding["installed_identity"], compiler.get("producer")
    base.require(binding.get("profile") == PROFILE
        and identity.get("schema") == preparation.IDENTITY_SCHEMA and identity.get("profile") == PROFILE
        and identity.get("wrapper_path") == binding["manifest_path"]
        and identity.get("wrapper_sha256") == binding["manifest_identity"]["sha256"]
        and type(producer) is dict and producer.get("profile") == PROFILE
        and producer.get("kind") == "installed-word64-workspace-elf"
        and producer.get("codegen_backend") == compiler.get("backend") == BACKEND
        and producer.get("target_triple") == TARGET and producer.get("object_format") == "elf"
        and producer.get("output_kind") == "executable"
        and producer.get("verification_claims") == ["core_admission"]
        and producer.get("lowering_selection") == "canonical"
        and producer.get("selection_implies_native_entry") is False and producer.get("compile_only") is True
        and same(producer.get("selection"), identity) and same(backend.get("producer"), producer),
        "issued word64 producer does not bind its exact independent installed selection")
    expected_scope = {
        "default_selected": False, "generated_target_execution": False,
        "evaluation": False, "adoption": False, "rollback": False, "slot_invocation": False,
        "encoding_check": False, "machine_refinement": False,
        "installed_cold_rebuild_verified": False, "release_qualified": False,
        "original_M3_qualification_transferred": False,
    }
    protocol = {
        "workspace_schema": "hepta.hia.core-workspace.v1",
        "source_format": "core-workspace-json.v1", "module_input_schema": "hepta.hia.comp-json.v5",
        "parameters": ["readbuf", "mutbuf", "mutbuf"], "returns": ["u32"],
        "effects": ["read", "write", "trap"], "native_owner_ABI": "classic-six-C-arguments",
        "entry_identifier": "[A-Za-z_][A-Za-z0-9_]{0,63}",
    }
    base.require(same(identity.get("scope"), expected_scope)
        and same(producer.get("scope"), expected_scope) and same(backend.get("scope"), expected_scope)
        and same(identity.get("entry_protocol"), protocol) and same(backend.get("entry_protocol"), protocol)
        and same(identity.get("budgets"), {
            "native_stage_seconds": 20, "native_cleanup_seconds": 3,
            "native_cpu_seconds": 10, "native_address_space_bytes": 256 << 20,
            "native_stack_bytes": 8 << 20, "native_core_bytes": 0,
            "external_Worker_seconds": WORKER_SECONDS, "external_transport_seconds": TRANSPORT_SECONDS}),
        "word64 discovery changed its borrowed ABI, original budgets or compile-only scope")
    base.require(backend.get("profile") == PROFILE and backend.get("target") == TARGET
        and backend.get("core_schemas") == ["hepta.hia.program.v8", "hepta.hia.program.v9"]
        and backend.get("candidate_import_format") == "core-workspace-json.v1"
        and type(backend.get("workspace_modules")) is int and backend["workspace_modules"] == 64
        and backend.get("workspace_modules_bound_kind") == "graph-syntax-upper-bound"
        and same(backend.get("retained_originals"), ORIGINALS_PROFILE)
        and backend.get("output_kinds") == ["executable"] and backend.get("codegen_kinds") == ["canonical"]
        and backend.get("object_format") == "elf" and backend.get("native_graph_admission") is True
        and backend.get("native_Core_helper_called") is False
        and backend.get("whole_Core_admission") == "original hosted verifier following one native graph call"
        and all(backend.get(name) is False for name in (
            "machine_plans", "public_zero_argument_scalar_entry", "scalar_f0_substitution",
            "target_execution_enabled", "whole_worker_self_hosted", "whole_native_delivery_qualified",
            "universal_backend_refinement_proved"))
        and all(compiler.get(name) is False for name in (
            "implicit_profitability_optimizer", "llvm_codegen", "external_assembler")),
        "word64 backend changed its Core owner, emitter or execution domain")
    base.require(target.get("triple") == TARGET and target.get("compile_only") is True
        and target.get("target_hardware_observed") is False and target.get("target_execution_enabled") is False
        and same(target.get("native_compiler_limits"), {
            "cpu_seconds": 10, "address_space_bytes": 256 << 20, "stack_bytes": 8 << 20, "core_bytes": 0})
        and validation.get("supported_claims") == ["core_admission"]
        and validation.get("supported_subjects") == ["core"]
        and all(validation.get(name) == "unsupported" for name in (
            "behavior_equivalence", "machine_plan_refinement", "encoding_check"))
        and validation.get("independent_native_refinement", {}).get("available") is False
        and validation.get("sample_tests_are_proofs") is False
        and validation.get("unscoped_legacy_receipts_accepted") is False
        and lowering.get("profile") == PROFILE and lowering.get("codegen_kinds") == ["canonical"]
        and all(lowering.get(name) is False for name in (
            "machine_plans", "target_execution_enabled", "independent_machine_refinement"))
        and plan.get("profile") == PROFILE and plan.get("supported") is False
        and plan.get("supported_schemas") == [] and plan.get("operations") == [],
        "word64 discovery widened its proof, plan or actual machine execution authority")
    registry = session.read_json(manifest["resources"]["language_registry"])
    capabilities = manifest.get("selected_capabilities")
    base.require(type(capabilities) is dict
        and capabilities.get("schema") == registry["capability_layers"]["schema"]
        and capabilities.get("registry_sha256") == registry["registry_sha256"]
        and same(capabilities["compiler"].get("producer"), producer)
        and capabilities["frontend"].get("source_formats") == ["core-workspace-json.v1"]
        and capabilities["frontend"].get("core_schemas") == backend["core_schemas"]
        and capabilities["backend"].get("output_kinds") == ["executable"]
        and capabilities["backend"].get("machine_plan_schemas") == []
        and capabilities["execution"].get("selected_profile_permits_target_execution") is False
        and capabilities["execution"].get("execution_authority_granted") is False
        and capabilities["execution"].get("whole_native_delivery_qualified") is False,
        "issued word64 capabilities lost their actual registry or changed execution selection")
    return {"profiles": profiles, "producer": producer, "entry_protocol": protocol,
        "capabilities": copy.deepcopy(capabilities), "registry_sha256": registry["registry_sha256"]}


def complete_workspace(examples):
    """Require the actually issued complete cross-module borrowed word example."""
    base.require(type(examples) is dict
        and examples.get("schema") == "hepta.hia.agent.installed-word64-examples.v1"
        and examples.get("change_format") == "core-workspace-json.v1"
        and examples.get("output_kind") == "executable" and examples.get("codegen_kind") == "canonical"
        and examples.get("examples_admitted_or_executed") is False
        and examples.get("generated_target_execution") is False
        and same(examples.get("retained_originals"), ORIGINALS_PROFILE)
        and examples.get("workload") == {"schema": "hepta.hia.agent.compile-only-workload.v1", "entry": "entry"}
        and examples.get("objective", {}).get("required_claims") == ["core_admission"]
        and examples["objective"].get("require_net_benefit") is False,
        "installed examples require complete source data and the actual borrowed compile-only workload")
    workspace = examples.get("workspace")
    base.require(type(workspace) is dict and workspace.get("schema") == "hepta.hia.core-workspace.v1"
        and workspace.get("entry") == "app" and type(workspace.get("modules")) is list
        and len(workspace["modules"]) == 2, "issued example lacks two actual complete Core modules")
    app, word = workspace["modules"]
    base.require(app.get("imports") == [{"alias": "copy_word", "module": "word", "symbol": "copy_word"}]
        and app.get("exports") == ["entry"] and word.get("imports") == []
        and word.get("exports") == ["copy_word"], "issued example lost its explicit import/export interface")
    params = [{"name": "source", "type": "readbuf"}, {"name": "target", "type": "mutbuf"},
              {"name": "result", "type": "mutbuf"}]
    for module, module_name, function_name in ((app, "app", "entry"), (word, "word", "copy_word")):
        core = module.get("core")
        base.require(type(core) is dict and core.get("schema") == "hepta.hia.program.v9"
            and core.get("module") == module_name and type(core.get("functions")) is list
            and len(core["functions"]) == 1, "issued module is not its complete original v9 Core")
        function = core["functions"][0]
        base.require(function.get("name") == function_name and same(function.get("params"), params)
            and function.get("returns") == ["u32"] and function.get("effects") == ["read", "write", "trap"]
            and function.get("entry") == "start" and type(function.get("blocks")) is list
            and len(function["blocks"]) == 1 and same(function["blocks"][0].get("params"), params)
            and function["blocks"][0].get("term") == {"op": "ret", "values": ["copied"]},
            "issued workspace substituted scalar f0 or lost explicit borrowed semantics")
    app_ops, word_ops = (row["core"]["functions"][0]["blocks"][0]["ops"] for row in (app, word))
    base.require(app_ops == [{"op": "call", "args": ["source", "target", "result"],
        "out": [{"name": "copied", "type": "u32"}], "attrs": {"function": "copy_word"}}]
        and [op["op"] for op in word_ops] == [
            "const", "buffer.load.u64.le", "buffer.store.u64.le", "buffer.store.u64.be", "const"]
        and word_ops[1]["args"] == ["source", "zero"] and word_ops[1]["out"] == [{"name": "word", "type": "u64"}]
        and word_ops[2]["args"] == ["target", "zero", "word"]
        and word_ops[3]["args"] == ["result", "zero", "word"]
        and word_ops[0].get("attrs") == {"value": 0} and word_ops[-1].get("attrs") == {"value": 8},
        "issued complete workspace lost its cross-module word64 copy and byte-order operations")
    return copy.deepcopy(workspace)


def integer(value, minimum=0, maximum=(1 << 63) - 1):
    return type(value) is int and minimum <= value <= maximum


def native_wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def worker_wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def expected_original_names(operation):
    outer = {
        "controller-request.json", "worker-request.original.json", "context.original.json", "workspace.json",
        "owner.json", "owner.json.request.json", "owner.json.stdout.log", "owner.json.stderr.log",
        "controller.stdout.raw", "controller.stderr.raw", "controller-binding.json", "controller-result.json",
        "worker-admission.json",
    }
    inner = {
        "request.json", "workspace.json", "owner.json", "owner.json.request.json",
        "owner.json.stdout.log", "owner.json.stderr.log", "child.stdout.raw", "child.stderr.raw",
        "child-process-binding.json", "native-result.json", "installed-word64-selection.before.json",
        "installed-word64-selection.after.json", "graph.facts.bin", "graph.result.bin",
        "complete-core.json", "workspace-binding.json", "admission.json",
    }
    roles = ("graph",)
    if operation == "full_compile":
        roles += ("frontend", "object", "frontend", "object", "linker")
        outer.add("expected-core.json")
        inner.update(("expected-core.json", "linker.input.bin", "compiled.linked", "compiled.elf", "compiled.abi"))
        for index in range(2):
            inner.update("module-%03d%s" % (index, suffix) for suffix in (".wire.json", ".packet", ".o"))
    else:
        base.require(operation == "graph_admit", "unselected native operation")
    for index in range(len(roles)):
        inner.update("call-%03d%s" % (index, suffix)
            for suffix in (".input.bin", ".request.json", ".observation.json"))
        inner.update("owned-workspace-%03d-%s.bin" % (index, name) for name in ("output", "workspace"))
    return outer | {"native/" + name for name in inner}


def original_terminal(owner, raw, process_raw, child, supervisor, parent, *, seconds,
                      command, folder, stream_prefix, implementation_sha256):
    """Bind raw owner bytes, actual kernel exit, births and unchanged durations."""
    terminal, process = base.document(raw), base.document(process_raw)
    additions = {"supervisor_returncode", "receipt_sha256"}
    base.require(type(owner) is dict and type(terminal) is dict
        and set(owner) == set(terminal) | additions
        and same({name: value for name, value in owner.items() if name not in additions}, terminal)
        and owner.get("receipt_sha256") == base.sha256(raw)
        and owner.get("request_sha256") == base.sha256(process_raw)
        and type(owner.get("supervisor_returncode")) is int and owner["supervisor_returncode"] == 0
        and owner.get("schema") == process.get("schema") == "hepta.hia.selfhost-process-owner.v1"
        and owner.get("status") == "OWNED_PROCESS_COMPLETED"
        and type(owner.get("returncode")) is int and owner["returncode"] == 0
        and owner.get("qualification_started") is True and owner.get("subreaper_enabled") is True
        and owner.get("timed_out") is False and owner.get("exit_observed_before_deadline") is True
        and owner.get("event_overflow") is False and owner.get("interrupted_signals") == []
        and type(owner.get("qualification_seconds")) is int and owner["qualification_seconds"] == seconds
        and type(owner.get("cleanup_seconds")) is int and owner["cleanup_seconds"] == 3,
        "original word64 owner did not finish its bounded child without cancellation")
    cleanup = owner.get("cleanup")
    base.require(type(cleanup) is dict
        and all(cleanup.get(name) is True for name in ("complete", "observed_echild", "leader_reaped"))
        and cleanup.get("deadline_exceeded") is False
        and cleanup.get("errors") == cleanup.get("remaining_direct_children") == []
        and integer(cleanup.get("elapsed_ns"), maximum=2_999_999_999),
        "original word64 owner has incomplete descendant cleanup or no ECHILD")
    for row in (child, supervisor, parent):
        base.require(type(row) is dict and set(row) == {"pid", "ppid", "pgid", "sid", "start_ticks"}
            and all(integer(value, 1) for value in row.values()), "original complete process birth required")
    base.require(type(owner.get("qualification_pid")) is int and type(owner.get("supervisor_pid")) is int
        and child["pid"] == owner["qualification_pid"]
        and child["ppid"] == supervisor["pid"] == owner["supervisor_pid"]
        and supervisor["ppid"] == parent["pid"]
        and child["sid"] == child["pgid"] == supervisor["sid"] == supervisor["pgid"] == supervisor["pid"]
        and type(owner.get("parent_pid")) is int and owner["parent_pid"] == parent["pid"]
        and type(process.get("parent_pid")) is int and process["parent_pid"] == parent["pid"]
        and process.get("command") == command and process.get("cwd") == str(folder)
        and process.get("env") == {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                                  "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}
        and process.get("stdout_path") == str(folder / (stream_prefix + ".stdout.raw"))
        and process.get("stderr_path") == str(folder / (stream_prefix + ".stderr.raw"))
        and process.get("receipt_path") == str(folder / "owner.json")
        and type(process.get("qualification_seconds")) is int and process["qualification_seconds"] == seconds
        and type(process.get("cleanup_seconds")) is int and process["cleanup_seconds"] == 3
        and integer(process.get("started_ns"), 1) and integer(process.get("deadline_ns"), 1)
        and process["deadline_ns"] - process["started_ns"] == seconds * 1_000_000_000
        and owner.get("implementation_sha256") == process.get("implementation_sha256") == implementation_sha256,
        "original child command, parent, implementation or duration differs")
    inventory, events = owner.get("direct_and_adopted_children"), owner.get("events")
    base.require(type(inventory) is list and len(inventory) <= 4096
        and sum(same(row, child) for row in inventory) == 1
        and type(events) is list and len(events) <= 16384,
        "original child birth or bounded kernel events are missing")
    exits = [row for row in events if type(row) is dict and row.get("kind") == "qualification_exit_observed"]
    reaps = [row for row in events if type(row) is dict and row.get("kind") == "owned_child_reaped"
             and row.get("pid") == child["pid"]]
    base.require(len(exits) == len(reaps) == 1
        and type(exits[0].get("pid")) is int and exits[0]["pid"] == child["pid"]
        and type(exits[0].get("si_code")) is int and exits[0]["si_code"] == os.CLD_EXITED
        and type(exits[0].get("si_status")) is int and exits[0]["si_status"] == 0
        and integer(exits[0].get("monotonic_ns"), 1)
        and process["started_ns"] <= exits[0]["monotonic_ns"] < process["deadline_ns"]
        and type(reaps[0].get("returncode")) is int and reaps[0]["returncode"] == 0
        and type(reaps[0].get("start_ticks")) is int and reaps[0]["start_ticks"] == child["start_ticks"],
        "original kernel exit was absent, late, unsuccessful or not reaped")
    return process, exits[0]["monotonic_ns"]


def review_operation(files, observation, *, context, workspace, canonical, binding, pins, original_call, installed_root):
    """Independent custody joins over retained bytes; these are historical witnesses."""
    operation = observation["operation"]
    names = expected_original_names(operation)
    base.require(type(files) is dict and set(files) == names
        and all(type(raw) is bytes for raw in files.values())
        and sum(map(len, files.values())) <= 64 << 20,
        "word64 operation lacks its closed complete original file inventory")
    request = base.document(files["controller-request.json"])
    outer = base.document(files["worker-admission.json"])
    control = base.document(files["controller-binding.json"])
    returned = base.document(files["controller-result.json"])
    worker = base.document(files["worker-request.original.json"])
    body = {name: value for name, value in worker.items() if name != "request_sha256"}
    base.require(set(worker) == {"schema", "tool", "arguments", "request_sha256", "profile_sha256", "catalog_sha256"}
        and worker.get("schema") == "hia-agent-worker-request-v1"
        and worker.get("tool") == original_call["tool"]
        and same(worker.get("arguments"), original_call["arguments"])
        and worker.get("request_sha256") == base.sha256(worker_wire(body))
        and worker.get("profile_sha256") == original_call["profile_sha256"]
        and worker.get("catalog_sha256") == pins["catalog_sha256"],
        "retained native operation belongs to another actual original MCP request")
    base.require(request.get("schema") == "hepta.audit.installed-word64-controller-request.v1"
        and request.get("operation") == operation and request.get("entry") == "entry"
        and request.get("wrapper_path") == binding["manifest_path"]
        and request.get("wrapper_sha256") == binding["manifest_identity"]["sha256"]
        and same(request.get("selection"), binding["installed_identity"])
        and request.get("workspace") == {"name": "workspace.json", "bytes": len(workspace), "sha256": base.sha256(workspace)}
        and request.get("worker_request") == {"name": "worker-request.original.json",
            "bytes": len(files["worker-request.original.json"]), "sha256": base.sha256(files["worker-request.original.json"])}
        and files["workspace.json"] == workspace and files["native/workspace.json"] == workspace,
        "original controller request changed its installed wrapper or complete workspace")
    selected_sources = binding["installed_identity"]["implementation"]
    required_sources = {
        "hepta/hia_installed_word64_workspace_owner.py", "hepta/hia_installed_word64_owner_view.py",
        "hepta/hia_word64_workspace_owned.py", "hepta/hia_word64_workspace_process_owner.py",
        "hepta/hia_word64_workspace_products.py", "hepta/hia_word64_workspace_protocol.py",
        "hepta/hia_word64_workspace_pipeline.py", "hepta/hia_word64_workspace_transport.py",
        "hepta/hia_installed_word64_workspace_selection.py", "hepta/hia_installed_word64_workspace_bridge.py",
        "hepta/hia_installed_word64_workspace_agent.py",
    }
    base.require(type(request.get("implementation")) is dict
        and set(request["implementation"]) == required_sources, "complete original implementation roster required")
    for name, item in request["implementation"].items():
        base.require(type(item) is dict and set(item) == {"path", "bytes", "sha256", "identity"}
            and item["path"] == str(Path(installed_root) / name)
            and same({key: item[key] for key in ("bytes", "sha256")}, selected_sources[name])
            and type(item["identity"]) is list and len(item["identity"]) == 8
            and all(type(number) is int for number in item["identity"]),
            "original implementation escaped its actual installed source and physical witness")
    projection = request["context"]
    frozen = base.document(files["context.original.json"])
    base.require(same(projection.get("context_ref"), context)
        and projection.get("context_sha256") == context["sha256"] == base.sha256(files["context.original.json"])
        and type(projection.get("context_bytes")) is int and projection["context_bytes"] == len(files["context.original.json"])
        and projection.get("deadline_scope") == "original-context-conservative-projection"
        and projection.get("outer_Worker_deadline_available") is False
        and same(frozen.get("installation"), pins) and frozen.get("word64_workspace_profile") == PROFILE
        and frozen.get("word64_workspace_entry") == "entry" and frozen.get("compile_only") is True
        and frozen.get("execution_workload") is False and frozen.get("baseline_program") is None
        and frozen.get("foreign_buffer_exports") == []
        and type(frozen["budget"].get("max_total_wall_ms")) is int
        and frozen["budget"]["max_total_wall_ms"] == CONTEXT_WALL_MS
        and type(frozen["budget"].get("max_native_wall_ms")) is int
        and frozen["budget"]["max_native_wall_ms"] == 10000
        and frozen["budget"].get("max_memory_bytes") == "536870912",
        "original word64 context was renewed or widened")
    for name in ("context_created_epoch_ns", "context_deadline_epoch_ns",
                 "projection_started_monotonic_ns", "remaining_ms_observed", "projected_deadline_ns"):
        base.require(integer(projection.get(name), 1), "exact original context timing required")
    base.require(projection["context_deadline_epoch_ns"] == projection["context_created_epoch_ns"] + 600_000_000_000
        and projection["projected_deadline_ns"] == min(
            projection["projection_started_monotonic_ns"] + projection["remaining_ms_observed"] * 1_000_000,
            projection["projection_started_monotonic_ns"] + 180_000_000_000)
        and same(request.get("projected_deadline_ns"), projection["projected_deadline_ns"])
        and same(request.get("context_deadline_epoch_ns"), projection["context_deadline_epoch_ns"])
        and integer(request.get("controller_seconds"), 29, 180)
        and type(request.get("cleanup_seconds")) is int and request["cleanup_seconds"] == 3,
        "original projection or controller owner duration differs")
    base.require(outer.get("schema") == "hepta.audit.installed-word64-controller-admission.v1"
        and outer.get("status") == "OWNED_CONTROLLER_AND_NATIVE_ADMITTED_UNEXECUTED"
        and outer.get("operation") == operation and outer.get("target_image_executed") is False
        and outer.get("machine_refinement_proved") is False and outer.get("outer_Worker_deadline_available") is False
        and all(outer.get(name) is True for name in (
            "actual_controller_terminal_and_ECHILD", "actual_native_terminal_and_ECHILD", "complete_guarded_output_recheck"))
        and same(outer.get("selection"), request["selection"])
        and same(outer.get("original_context_projection"), projection)
        and outer.get("request_sha256") == base.sha256(files["controller-request.json"])
        and outer.get("controller_binding_sha256") == base.sha256(files["controller-binding.json"])
        and outer.get("controller_result_sha256") == base.sha256(files["controller-result.json"])
        and outer.get("inner_admission_sha256") == base.sha256(files["native/admission.json"])
        and same(outer.get("original_file_pins"), {name: {"bytes": len(raw), "sha256": base.sha256(raw)}
            for name, raw in files.items() if name != "worker-admission.json"}),
        "outer admission differs from its complete original custody")
    process = base.document(files["owner.json.request.json"])
    folder = Path(process["cwd"])
    command = [request["interpreter"]["launch"], "-I", "-S", "-B",
        request["implementation"]["hepta/hia_installed_word64_workspace_bridge.py"]["path"],
        "--controller", "--output", str(folder), "--request-sha256", base.sha256(files["controller-request.json"])]
    process, outer_exit = original_terminal(outer["owner"], files["owner.json"], files["owner.json.request.json"],
        control["controller"], control["supervisor"], request["worker"],
        seconds=request["controller_seconds"], command=command, folder=folder, stream_prefix="controller",
        implementation_sha256=request["implementation"]["hepta/hia_word64_workspace_process_owner.py"]["sha256"])
    base.require(control.get("schema") == "hepta.audit.installed-word64-controller-child.v1"
        and control.get("operation") == operation
        and control.get("outer_request_sha256") == base.sha256(files["controller-request.json"])
        and control.get("process_request_sha256") == base.sha256(files["owner.json.request.json"])
        and control.get("worker_request_sha256") == base.sha256(files["worker-request.original.json"])
        and same(control.get("worker"), request["worker"]) and same(control.get("context_ref"), context)
        and same(control.get("boot"), request["boot"])
        and same(control.get("context_deadline_epoch_ns"), projection["context_deadline_epoch_ns"])
        and same(control.get("projected_deadline_ns"), projection["projected_deadline_ns"])
        and same(control.get("owned_controller_deadline_ns"), process["deadline_ns"])
        and control.get("wrapper_sha256") == request["wrapper_sha256"]
        and projection["projection_started_monotonic_ns"] <= process["started_ns"]
        and process["deadline_ns"] + 8_000_000_000 <= projection["projected_deadline_ns"],
        "original controller binding lost its actual Worker or unchanged owner deadline")


    inner_request = base.document(files["native/request.json"])
    inner = base.document(files["native/admission.json"])
    live = base.document(files["native/child-process-binding.json"])
    observed = base.document(files["native/native-result.json"])
    inner_process = base.document(files["native/owner.json.request.json"])
    native_folder = Path(inner_process["cwd"])
    base.require(returned.get("schema") == "hepta.audit.installed-word64-controller-result.v1"
        and returned.get("status") == "RETURNED_AWAITING_WORKER_ADMISSION"
        and returned.get("operation") == operation and returned.get("source_unchanged") is True
        and returned.get("target_image_executed") is False and returned.get("machine_refinement_proved") is False
        and returned.get("request_sha256") == base.sha256(files["controller-request.json"])
        and returned.get("controller_binding_sha256") == base.sha256(files["controller-binding.json"])
        and returned.get("native_admission_sha256") == base.sha256(files["native/admission.json"])
        and returned.get("native_request_sha256") == base.sha256(files["native/request.json"]),
        "original controller result is not this admitted inner operation")
    base.require(inner_request.get("schema") == "hepta.audit.installed-word64-owned-operation.v1"
        and inner_request.get("operation") == operation and inner_request.get("entry") == "entry"
        and inner_request.get("manifest") == binding["original_m3"]["manifest_path"]
        and inner_request.get("manifest_sha256") == binding["original_m3"]["manifest_identity"]["sha256"]
        and same(inner_request.get("selection"), binding["installed_identity"]["four_roles"])
        and same(inner_request.get("controller_binding"), control)
        and same(inner_request.get("parent"), control["controller"])
        and same(inner_request.get("boot"), control["boot"])
        and same(inner_request.get("interpreter"), request["interpreter"])
        and same(inner_request.get("implementation"), request["implementation"])
        and same(inner_request.get("workspace"), request["workspace"])
        and same(inner_request.get("controller_deadline_ns"), process["deadline_ns"])
        and same(inner_request.get("budgets"), {
            "stage_seconds": 20, "cleanup_seconds": 3, "cpu_seconds": 10,
            "address_space_bytes": 256 << 20, "stack_bytes": 8 << 20, "core_bytes": 0}),
        "inner native request changed the actual M3 path, source, parent or original limits")
    command = [inner_request["interpreter"]["launch"], "-I", "-S", "-B",
        inner_request["implementation"]["hepta/hia_installed_word64_workspace_owner.py"]["path"],
        "--child", "--output", str(native_folder), "--request-sha256", base.sha256(files["native/request.json"])]
    inner_process, inner_exit = original_terminal(inner["owner"], files["native/owner.json"],
        files["native/owner.json.request.json"], live["child"], live["supervisor"], control["controller"],
        seconds=20, command=command, folder=native_folder, stream_prefix="child",
        implementation_sha256=inner_request["implementation"]["hepta/hia_word64_workspace_process_owner.py"]["sha256"])

    base.require(live.get("schema") == "hepta.audit.installed-word64-live-child.v1"
        and live.get("invocation") == inner_request["invocation"]
        and live.get("request_sha256") == base.sha256(files["native/request.json"])
        and live.get("process_request_sha256") == base.sha256(files["native/owner.json.request.json"])
        and same(live.get("parent"), control["controller"]) and same(live.get("boot"), request["boot"])
        and live.get("implementation_sha256") == inner_process["implementation_sha256"]
        and live.get("installed_selection_sha256") == base.sha256(native_wire(inner_request["selection"]))
        and same(live.get("started_ns"), inner_process["started_ns"])
        and same(live.get("deadline_ns"), inner_process["deadline_ns"])
        and same(live.get("actual_environment"), inner_process["env"])
        and process["started_ns"] <= inner_process["started_ns"] <= inner_exit <= outer_exit
        and inner_process["deadline_ns"] < process["deadline_ns"],
        "original nested child binding or time ordering differs")
    base.require(inner.get("schema") == "hepta.audit.installed-word64-owned-admission.v1"
        and inner.get("status") == ("OWNED_GRAPH_CORE_ADMITTED_UNEXECUTED" if operation == "graph_admit"
                                    else "OWNED_WORKSPACE_COMPILED_UNEXECUTED")
        and inner.get("request_sha256") == base.sha256(files["native/request.json"])
        and inner.get("process_binding_sha256") == base.sha256(files["native/child-process-binding.json"])
        and inner.get("native_sha256") == base.sha256(files["native/native-result.json"])
        and inner.get("actual_terminal_and_ECHILD_verified") is True
        and inner.get("original_product_checks_completed") is True
        and inner.get("target_execution_authority") is False
        and inner.get("ordinary_Worker_or_MCP_admission") is False
        and observed.get("schema") == "hepta.audit.installed-word64-native-result.v1"
        and observed.get("status") == "RETURNED_AWAITING_PARENT_ADMISSION"
        and observed.get("request_sha256") == base.sha256(files["native/request.json"])
        and observed.get("process_binding_sha256") == base.sha256(files["native/child-process-binding.json"])
        and observed.get("source_unchanged") is True and observed.get("target_executed") is False
        and observed.get("ordinary_Worker_or_MCP_admission") is False
        and same(observed.get("selection"), inner_request["selection"])
        and same(inner.get("result"), observed.get("result")),
        "inner original result is not the complete admitted compile-only operation")
    result, rows = observed["result"], observed["observations"]
    roles = ["graph"] if operation == "graph_admit" else ["graph", "frontend", "object", "frontend", "object", "linker"]
    base.require(type(rows) is list and len(rows) == len(roles)
        and type(observed.get("completed_native_calls")) is int and observed["completed_native_calls"] == len(roles)
        and type(inner.get("completed_native_calls")) is int and inner["completed_native_calls"] == len(roles)
        and type(inner.get("actual_guarded_mutable_files_reconciled")) is int
        and inner["actual_guarded_mutable_files_reconciled"] == 2 * len(roles)
        and integer(result.get("started_ns"), 1) and integer(result.get("completed_ns"), 1)
        and inner_process["started_ns"] <= result["started_ns"] <= result["completed_ns"] <= inner_exit
        and files["native/complete-core.json"] == canonical,
        "actual pipeline lost the exact issued Core, role count or bounded interval")

    if operation == "graph_admit":
        base.require(type(result.get("module_count")) is int and result["module_count"] == 2
            and result.get("frontend_object_linker_called") is False
            and inner_request.get("expected_core") is None and request.get("expected_core") is None,
            "graph-only admission performed another compiler role or borrowed an issued Core")
    else:
        base.require(type(result.get("modules")) is list and len(result["modules"]) == 2
            and files["expected-core.json"] == files["native/expected-core.json"] == canonical
            and same(inner_request.get("expected_core"), request.get("expected_core"))
            and request["expected_core"] == {"name": "expected-core.json",
                "bytes": len(canonical), "sha256": base.sha256(canonical)}
            and files["native/compiled.elf"][:4] == b"\x7fELF",
            "full compilation did not compare issued Core before its actual linked ELF")
    previous = result["started_ns"]
    specs = binding["installed_identity"]["four_roles"]["roles"]
    for index, (row, role) in enumerate(zip(rows, roles, strict=True)):
        base.require(type(row) is dict and type(row.get("sequence")) is int and row["sequence"] == index
            and row.get("role") == role and row.get("ABI") == "classic-six-C-arguments"
            and row.get("image_sha256") == specs[role]["specification"]["sha256"]
            and integer(row.get("core_u32"), maximum=0xffffffff)
            and integer(row.get("native_started_ns"), 1) and integer(row.get("native_finished_ns"), 1)
            and previous <= row["native_started_ns"] <= row["native_finished_ns"] <= result["completed_ns"]
            and same(base.document(files["native/call-%03d.observation.json" % index]), row),
            "actual original call role, image, full-width result or order differs")
        previous = row["native_finished_ns"]
    recorded = inner.get("output_files")
    inner_files = {name[7:]: raw for name, raw in files.items() if name.startswith("native/")}
    base.require(type(recorded) is dict and set(recorded) == set(inner_files) - {"admission.json"},
        "original complete guarded file custody is missing")
    for name, record in recorded.items():
        pin, raw = record["pin"], inner_files[name]
        base.require(set(record) == {"pin", "limit", "allow_empty"}
            and integer(record.get("limit"), 1) and len(raw) <= record["limit"]
            and type(record.get("allow_empty")) is bool and (record["allow_empty"] or len(raw) > 0)
            and set(pin) == {"bytes", "sha256", "identity"}
            and type(pin.get("bytes")) is int and pin["bytes"] == len(raw)
            and pin.get("sha256") == base.sha256(raw)
            and type(pin.get("identity")) is list and len(pin["identity"]) == 9
            and all(type(number) is int for number in pin["identity"])
            and pin["identity"][6] == len(raw),
            "retained original file lost its exact bytes or historical physical witness")
    before = base.document(files["native/installed-word64-selection.before.json"])
    after = base.document(files["native/installed-word64-selection.after.json"])
    base.require(same(before, inner_request["selection"]) and same(after.get("selection"), before)
        and after.get("composition_returned") is True and after.get("fresh_process_owner_verified") is False
        and after.get("guarded_mutable_outputs_reconciled_by_parent") is False,
        "child selection changed or became admission authority")

    return {"operation": operation, "roles": roles, "completed_native_calls": len(roles),
        "canonical_core_sha256": base.sha256(canonical), "canonical_core_bytes": len(canonical),
        "workspace_sha256": base.sha256(workspace), "entry": "entry",
        "worker_request": worker, "worker_stdin_sha256": base.sha256(files["worker-request.original.json"]),
        "worker": request["worker"], "controller": control["controller"], "native_child": live["child"],
        "outer_request_sha256": base.sha256(files["controller-request.json"]),
        "inner_request_sha256": base.sha256(files["native/request.json"]),
        "original_file_pins": {name: {"bytes": len(raw), "sha256": base.sha256(raw)} for name, raw in files.items()},
        "actual_owner_join_pending": True, "generated_target_invocations": 0,
        "original_terminal_and_ECHILD_verified": True,
        "reconstructed_bytes_used_as_original": False, "historical_inode_custody_restored": False,
        "machine_refinement_proved": False}


def join_operation_owners(operations, epochs):
    """Each operation must belong to one original actual installed Worker."""
    for label, operation in operations.items():
        matches = [row for epoch in epochs for row in epoch["workers"]
            if row.get("actual_entry_pid") == operation["worker"]["pid"]
            and row.get("stdin_sha256") == operation["worker_stdin_sha256"]
            and same(row.get("request"), operation["worker_request"])]
        base.require(len(matches) == 1, "word64 operation lacks its single actual Worker owner: " + label)
        worker = matches[0]
        base.require(worker["terminal"].get("terminal_publication_confirmed") is True
            and worker["terminal"].get("state") == "succeeded"
            and type(worker["terminal"].get("exit_code")) is int and worker["terminal"]["exit_code"] == 0,
            "word64 operation's original Worker has no successful terminal publication")
        operation["actual_owner_join"] = {
            "owner_id": worker["owner"]["id"], "entry_observation": worker["entry_observation"],
            "actual_entry_pid": worker["actual_entry_pid"], "epoch": worker["epoch"],
            "request_sha256": worker["request_sha256"], "stdin_sha256": worker["stdin_sha256"],
            "terminal_publication_confirmed": True}
        operation["actual_owner_join_pending"] = False
    base.require(len({row["outer_request_sha256"] for row in operations.values()}) == 3
        and len({row["inner_request_sha256"] for row in operations.values()}) == 3,
        "candidate, Core verification and emission reused a native invocation")


def decimal_bytes(value, maximum):
    base.require(type(value) is str and 1 <= len(value) <= len(str(maximum))
        and value.isascii() and value.isdecimal()
        and value == str(int(value)) and 0 <= int(value) <= maximum,
        "original byte extent must be a bounded canonical decimal string")
    return int(value)


def read_original_chunks(session, inventory, *, context, pins, operation):
    """Admit all v2 extents, read every chunk, then recompute every whole digest."""
    base.require(type(inventory) is dict
        and set(inventory) == {"schema", "installation", "context", "operation", "files",
                               "historical_inode_custody_restored", "chunk_byte_limit"}
        and inventory["schema"] == "hepta.hia.agent.installed-word64-originals.v2"
        and inventory["chunk_byte_limit"] == "1048576"
        and same(inventory["installation"], pins) and same(inventory["context"], context)
        and inventory["operation"] == operation and inventory["historical_inode_custody_restored"] is False
        and type(inventory["files"]) is dict and 0 < len(inventory["files"]) <= 1039,
        "retained original inventory is not the exact bounded chunked word64 operation")
    total = 0
    for name, row in inventory["files"].items():
        base.require(type(name) is str and "\0" not in name and "\\" not in name
            and (Path(name).name == name or name == "native/" + Path(name).name)
            and Path(name).name not in ("", ".", "..")
            and type(row) is dict and set(row) == {"byte_length", "sha256", "chunks"}
            and digest(row["sha256"]) and type(row["chunks"]) is list,
            "retained original filename, digest or chunk fields differ")
        length = decimal_bytes(row["byte_length"], 64 << 20)
        total += length
        base.require(total <= 64 << 20
            and len(row["chunks"]) == max(1, (length + (1 << 20) - 1) // (1 << 20)),
            "retained original aggregate or exact fixed chunk count exceeds its unchanged bound")
        for index, chunk in enumerate(row["chunks"]):
            base.require(type(chunk) is dict and set(chunk) == {"offset", "byte_length", "sha256", "artifact"}
                and digest(chunk["sha256"]) and type(chunk["artifact"]) is dict
                and set(chunk["artifact"]) == {"id", "sha256", "uri"}
                and chunk["artifact"]["sha256"] == chunk["sha256"]
                and chunk["offset"] == str(index * (1 << 20))
                and chunk["byte_length"] == str(min(1 << 20, length - index * (1 << 20))),
                "original chunk reference, fixed order or exact extent differs")
    files = {}
    for name, row in sorted(inventory["files"].items()):
        length, data = int(row["byte_length"]), bytearray()
        for chunk in row["chunks"]:
            raw = session.read(chunk["artifact"])
            base.require(type(raw) is bytes and len(raw) <= 1 << 20
                and chunk["offset"] == str(len(data)) and chunk["byte_length"] == str(len(raw))
                and base.sha256(raw) == chunk["sha256"] and len(data) + len(raw) <= length,
                "original chunk bytes differ from their issued exact extent and digest")
            data.extend(raw)
        raw = bytes(data)
        base.require(len(raw) == length and base.sha256(raw) == row["sha256"],
            "complete original reconstruction differs from whole-file bytes or digest")
        files[name] = raw
    base.require(sum(map(len, files.values())) == total, "retained original aggregate differs")
    return files


def recheck_original_products(files, binding, workspace, operation):
    """Run only retained-byte policy checks; never map images or execute ELF."""
    from hepta import hia_word64_workspace_products as products
    from hepta import hia_word64_workspace_transport as transport
    from hepta.hia_installed_word64_workspace_owner import _Capture
    inner = {name[7:]: raw for name, raw in files.items() if name.startswith("native/")}
    admission, observed = (base.document(inner[name]) for name in ("admission.json", "native-result.json"))
    folder = Path(base.document(inner["owner.json.request.json"])["cwd"])
    records = admission["output_files"]
    specifications = binding["installed_identity"]["four_roles"]["roles"]

    class RetainedCaptures:
        ROLES = {role: tuple(row["specification"][field]
            for field in ("source", "source_sha256", "sha256", "bytes"))
            for role, row in specifications.items()}
        recorded_names = frozenset(inner)

        @staticmethod
        def capture_file(path, limit):
            path = Path(path)
            base.require(path.parent == folder and path.name in records,
                "retained product read escaped its original file roster")
            raw, record = inner[path.name], records[path.name]
            base.require(integer(limit, 1) and len(raw) <= limit
                and len(raw) <= record["limit"] and (record["allow_empty"] or len(raw) > 0)
                and record["pin"]["bytes"] == len(raw)
                and record["pin"]["sha256"] == base.sha256(raw),
                "retained product bytes exceed their original current policy")
            # The identity is the recorded historical witness. It is not a stat
            # of the copy, and no physical custody is recreated by this recheck.
            return _Capture(path, raw, tuple(record["pin"]["identity"]))

    expected = 1 if operation == "graph_admit" else 6
    base.require(products.reconcile_retained_mutable_records(folder, observed, RetainedCaptures) == 2 * expected,
        "original guarded mutable output or workspace bytes no longer reconcile")
    count = (products.reconcile_graph_result(folder, observed, RetainedCaptures, "entry", workspace)
        if operation == "graph_admit" else
        products.reconcile_compiled_result(folder, observed, RetainedCaptures, transport, "entry", workspace))
    base.require(type(count) is int and count == expected,
        "original graph/Core/module/object/linker bytes no longer reconcile")
    return {"original_source_product_policy_rechecked": True,
        "native_calls": count, "generated_target_invocations": 0,
        "historical_inode_custody_restored": False, "independent_machine_refinement_proved": False}

def terminal_original(status, job, nonce, exit_code, streams):
    base.require(status.get("job_id") == job and status.get("launch_nonce") == nonce
        and type(status.get("terminal_publication_protocol")) is int
        and status["terminal_publication_protocol"] == 1
        and type(exit_code) is int and exit_code in (0, 2)
        and type(status.get("exit_code")) is int and status["exit_code"] == exit_code
        and status.get("state") == ("succeeded" if exit_code == 0 else "failed")
        and all(status.get(name) is True for name in
                ("terminal_publication_confirmed", "output_complete", "output_durable"))
        and all(status.get(name) is False for name in ("automatic_retry", "cancelled", "timed_out"))
        and all(type(status.get(name)) is dict and set(status[name]) == {"stdout", "stderr"}
                for name in ("log_synced", "log_truncated", "log_errors", "log_bytes"))
        and all(status["log_synced"][name] is True and status["log_truncated"][name] is False
                and status["log_errors"][name] is None for name in streams)
        and same(status["log_bytes"], {name: {"seen": len(raw), "stored": len(raw)}
                                     for name, raw in streams.items()}),
        "installed word64 original owner lacks full durable untruncated terminal logs")

def retain_epoch_origins(helper, custody, transport, config, output, journal, launchers, calls,
                         *, epoch, excluded, discovery):
    """Join one settled controller epoch; never merge same keys across owners."""
    source = Path(output) / "entry-observations"
    names = {path.name for path in source.glob("*.json")}
    base.require(excluded <= names, "an earlier installed entry observation disappeared")
    current = sorted(names - excluded)
    base.require(bool(current), "installed controller epoch has no actual Worker observations")
    target = Path(output) / ("origins-" + epoch)
    copied = target / "entry-observations"
    copied.mkdir(mode=0o700, parents=True)
    original_pins = {}
    for name in current:
        original = source / name
        row, streams = installed.verify_entry_observation(original, launchers)
        selection = row.get("installed_word64_selection")
        base.require(type(selection) is dict
            and same(selection.get("identity"), launchers["worker"]["configuration"]["object_compiler"]["installed_identity"])
            and selection.get("selector_admitted_before_worker") is True
            and selection.get("selector_rechecked_after_worker") is True
            and selection.get("original_M3_qualification_transferred") is False
            and selection.get("generated_target_execution") is False,
            "actual installed entry lacks the same before/after portable selection")
        for filename in [name, *(row["streams"][stream]["path"] for stream in streams)]:
            original_raw, pin = base.capture(source / base.relative(filename))
            base.write_new(copied / filename, original_raw, int(pin["mode"], 8))
            original_pins[filename] = pin
    if discovery:
        base.write_new(target / "installation.stdout.json",
                       base.capture(Path(output) / "installation.stdout.json")[0])
        support = bind_support_processes
    else:
        def support(rows, selected, destination, api):
            base.require(set(selected) == {"worker"}
                and all(row["mode"] == "worker" and "--installation-manifest" not in row["argv"]
                        for _, row, _ in rows), "fresh Worker replay gained a discovery or consumer operation")
            return {"discovery_processes": 0, "consumer_processes": 0, "consumer_protocol_messages": 0}
    result = installed.bind_all_worker_origins(helper, transport, config, target, journal, launchers,
        calls, worker_arguments=worker_argv, support_validator=support)
    for index, joined in enumerate(result["workers"]):
        retain_epoch_worker(helper, custody, config, copied, target, index, joined, launchers, calls, epoch)
    base.require(all(base.capture(source / name)[1] == pin for name, pin in original_pins.items()),
                 "installed epoch originals changed after bounded retention")
    result.update(epoch=epoch, original_observation_pins=original_pins,
                  copied_original_bytes_only=True, old_qualification_inherited=False)
    base.write_json(target / "epoch-originals.json", result)
    return result, names


def retain_epoch_worker(helper, custody, config, copied, target, index, joined, launchers, calls, epoch):
    row, witnesses = installed.verify_entry_observation(copied / joined["entry_observation"], launchers)
    request = base.document(witnesses["stdin"])
    matching = [call for call in calls if call["tool"] == request["tool"]
        and call["profile_sha256"] == request["profile_sha256"]
        and same(call["arguments"], request["arguments"])
        and base.sha256(helper.encoded(call["arguments"])) == row["transport_arguments_sha256"]]
    base.require(bool(matching), "installed epoch witness has no exact original call")
    profile = matching[0]["profile"]
    base.require(all(same(call["profile"], profile) for call in matching),
                 "one installed owner has ambiguous actual worker profiles")
    owner = joined["owner"]
    remote = Path(owner["remote_job_dir"])
    original_paths = {
        "owner-record.original.json": Path(config["state_dir"]) / "jobs" / (owner["id"] + ".json"),
        "request.stdin.original.bin": remote / "stdin.bin",
        "process-request.original.json": remote / "request.json",
    }
    originals = {name: custody.read_original(path, limit=8 << 20)
                 for name, path in original_paths.items()}
    process = base.document(originals["process-request.original.json"])
    base.require(same(base.document(originals["owner-record.original.json"]), owner)
        and originals["request.stdin.original.bin"] == witnesses["stdin"],
        "actual original owner or passed-through stdin differs from its entry witness")
    identity = ({"tool": request["tool"], "key": request["arguments"]["request_key"]}
                if "request_key" in request["arguments"] else
                {"tool": request["tool"], "readonly_request_sha256": request["request_sha256"]})
    arguments = {"host": "loopback", "executable": profile["python_executable"],
        "args": worker_argv(profile)[1:], "cwd": profile["working_directory"],
        "env": {"LC_ALL": "C.UTF-8",
                "HIA_TRANSPORT_ARGUMENTS_SHA256": base.sha256(helper.encoded(matching[0]["arguments"]))},
        "stdin": witnesses["stdin"].decode("utf-8"), "timeout_seconds": WORKER_SECONDS,
        "memory_max_bytes": 1073741824, "cpu_quota_percent": 100, "nice": 0,
        "idempotency_key": "hia-agent-" + base.sha256(helper.encoded(identity))}
    custody._validate_original_process({**config, "hia_worker": profile}, owner, process,
                                       witnesses["stdin"], arguments)
    capture = joined["capture"]
    folder = target / ("installed-owner-" + str(index))
    streams = {name: custody.read_original(folder / capture["streams"][name]["path"], limit=8 << 20)
               for name in ("stdout", "stderr")}
    base.require(streams["stdout"] == witnesses["stdout"],
                 "actual owner stdout differs from installed witness bytes")
    terminal_original(joined["terminal"], owner["id"], process["launch_nonce"], row["returncode"], streams)
    if row["returncode"] == 0:
        worker = base.document(streams["stdout"])
        base.require(any(same(worker.get("response"), call["response"]) for call in matching)
            and same({key: worker.get(key) for key in ("worker_sha256", "backend_sha256", "catalog_sha256")},
                     {key: profile[key] for key in ("worker_sha256", "backend_sha256", "catalog_sha256")})
            and "native_helpers_sha256" not in worker
            and "selfhost_module_native_helpers_sha256" not in profile
            and streams["stderr"] == b"",
            "installed word64 stdout changed JSON literal types or empty helper scope")
    for name, raw in originals.items():
        base.write_new(folder / name, raw)
    base.write_json(folder / "terminal.original-observation.json", joined["terminal"])
    base.require(all(custody.read_original(path, limit=8 << 20) == originals[name]
                     for name, path in original_paths.items()),
                 "original installed owner files changed while copied")
    joined.update(epoch=epoch, actual_entry_pid=row["pid"], request=request,
        originals={name: base.capture(folder / name)[1] for name in originals},
        original_source_paths={name: str(path) for name, path in original_paths.items()},
        original_custody_restored_by_copy=False)


class Qualification:
    def __init__(self, args):
        base.require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True
            and not sys.flags.optimize, "installed word64 controller requires unoptimized Python -I -B")
        base.require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and args.profile == PROFILE, "explicit Linux x86_64 installed word64 profile required")
        self.args = args
        self.runtime, self.runtime_source, self.hepta = (
            path.resolve(strict=True) for path in (args.runtime, args.runtime_source, args.hepta))
        base.require(Path(__file__).resolve(strict=True)
            == self.runtime_source / "deploy/qualify_hia_installed_word64_mcp.py",
            "installed word64 qualifier must be the exact selected Runtime source")
        self.helper = pair.load_module("installed_word64_original_runtime_helper",
            self.runtime_source / "tests/hia_native_helper_mcp_integration.py")
        workspace, self.args = installed.qualification_workspace(args, os.environ, self.helper)
        self.output = args.output.absolute()
        base.require(self.output.is_relative_to(workspace) and self.output.resolve() == self.output,
                     "installed word64 evidence needs a fresh canonical selected workspace")
        os.umask(0o077)
        self.output.mkdir(mode=0o700)
        self.private = self.output.with_name(self.output.name + ".private")
        self.private.mkdir(mode=0o700)
        self.cwd, self.observations, self.inputs = (
            self.private / "empty-cwd", self.output / "entry-observations", self.output / "inputs")
        for directory in (self.cwd, self.observations, self.inputs):
            directory.mkdir(mode=0o700)
        self.started = time.monotonic_ns()
        self.report = {"schema": SCHEMA, "status": "STARTED", "profile": PROFILE,
            "checks": {}, "operations": {}, "transport_sessions": [], "owner_observations": {},
            "environment_profile": args.environment_profile,
            "environment_observation": {key: os.environ.get(key) for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")},
            "scope": scope(False), "budgets": copy.deepcopy(BUDGETS)}
        self.journal = (self.output / "calls.jsonl").open("xb")
        self.environment = self.helper.clean_environment()
        self.environment["PYTHONDONTWRITEBYTECODE"] = "1"
        self.ssh = self.transport = self.client = self.active_config = None
        self.calls, self.epochs, self.cleanup_errors = [], [], []
        self.call_records, self.client_records = [], []
        self.transcripts = self.output / "original-protocol-records"
        self.transcripts.mkdir(mode=0o700)
        self.complete, self.seen_observations = False, set()
        self.save()


    def retain_protocol_record(self, name, value):
        """Keep full original records separately so report.json stays bounded."""
        raw = base.canonical(value) + b"\n"
        base.require(len(raw) <= 8 << 20, "one original protocol record exceeds its unchanged capture bound")
        path = self.transcripts / name
        base.write_new(path, raw, 0o400)
        return {"path": path.relative_to(self.output).as_posix(),
            "identity": base.capture(path, maximum=8 << 20)[1]}

    def save(self):
        self.report["elapsed_ns"] = str(time.monotonic_ns() - self.started)
        self.report["calls"] = self.call_records
        if self.client is not None:
            while len(self.client_records) < len(self.client.records):
                index = len(self.client_records)
                self.client_records.append(self.retain_protocol_record(
                    "tool-client-%06d.json" % index, self.client.records[index]))
        self.report["original_tool_client_records"] = self.client_records
        self.report["full_protocol_values_retained_separately"] = True
        raw = base.canonical(self.report) + b"\n"
        base.require(len(raw) <= 64 << 20, "complete qualification report exceeds its original 64 MiB capture bound")
        with (self.output / "report.json").open("wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

    def call(self, tool, arguments):
        self.check_sources()
        original = copy.deepcopy(arguments)
        profile = copy.deepcopy(self.active_config["hia_worker"])
        response = self.transport.call(tool, arguments)
        self.check_sources()
        record = {"tool": tool, "arguments": original, "response": copy.deepcopy(response),
            "profile": profile, "profile_sha256": base.sha256(self.helper.encoded(profile)),
            "controller_state": self.active_config["state_dir"]}
        self.calls.append(record)
        self.call_records.append(self.retain_protocol_record("actual-call-%06d.json" % (len(self.calls) - 1), record))
        self.save()
        return response



    def close(self):
        if self.transport is None:
            return
        active = self.transport
        session_index = len(self.report["transport_sessions"])
        row = {"initialize": active.initialized, "pid": active.process.pid,
            "controller_state": self.active_config["state_dir"]}
        self.report["transport_sessions"].append(row)
        try:
            active.close()
        finally:
            row["returncode"] = active.process.poll()
            row["stderr"] = active.stderr()
            row["protocol_records"] = [self.retain_protocol_record(
                "transport-%03d-%06d.json" % (session_index, index), record)
                for index, record in enumerate(active.protocol_records)]
            row["protocol_record_count"] = len(row["protocol_records"])
            row["complete_original_values_retained"] = True
            self.transport = None
            self.save()
        base.require(row["returncode"] == 0, "actual installed word64 controller did not exit normally")


    def check_sources(self):
        base.require(same([self.helper.source_import_inventory(root)
                          for root in (self.hepta, self.runtime_source)], self.report["controller_source_imports"]),
                     "installed word64 controller source oracle changed")


    def keep(self, label, call):
        retained = self.helper.retain_selected_worker_report(self.transport, self.active_config, call,
            self.pins, self.output, self.journal, directory_name="owner-" + label)
        self.report["owner_observations"][label] = retained
        self.save()
        return retained

    def capture_source(self, session, label, raw):
        base.require(type(raw) is bytes and 0 < len(raw) <= 8 << 20,
                     "complete workspace capture exceeds its unchanged path-artifact bound")
        path = self.inputs / (label + ".json")
        base.write_new(path, raw)
        base.require(base.capture(path, maximum=8 << 20)[0] == raw, "original workspace input changed")
        reference = self.client.result("hia_artifact", session.arguments(context=False,
            artifact_profile=session.profiles["artifact"], source={"kind": "path", "path": str(path),
                "expected_sha256": base.sha256(raw), "max_bytes": 8 << 20}))["artifact"]
        self.keep(label + "-source-capture", copy.deepcopy(self.client.records[-1]))
        base.require(reference["sha256"] == base.sha256(raw)
            and base.capture(path, maximum=8 << 20)[0] == raw,
            "original path capture lost complete Core bytes")
        return reference


    def open(self, config, filename):
        self.check_sources()
        base.require(self.transport is None, "an installed word64 controller is already active")
        path = self.output / filename
        base.write_json(path, config)
        worker_argv(config["hia_worker"])
        self.active_config = copy.deepcopy(config)
        from tools.hia_agent_native_transport import MCPStdio
        self.transport = MCPStdio(
            [str(self.runtime), "mcp", "--path", str(self.output), "--runtime-config", str(path)],
            cwd=self.cwd, env=self.ssh.env, timeout=TRANSPORT_SECONDS)

    def admit_sources(self):
        self.source_before = {
            "runtime": base.source_snapshot(self.runtime_source, self.args.expected_runtime_source),
            "hepta": base.source_snapshot(self.hepta, pair.HEPTA_SOURCE)}
        base.require(self.source_before["hepta"]["tree"] == pair.HEPTA_TREE,
                     "installed word64 source must be the exact current tracked release pair")
        self.report["sources"] = {name: {key: value[key] for key in ("commit", "tree")}
                                  for name, value in self.source_before.items()}
        base.write_json(self.output / "sources-before.json", self.source_before)
        self.report["runtime_binary"] = base.capture(self.runtime)[1]
        self.report["runtime_binary_sha256"] = self.report["runtime_binary"]["sha256"]
        self.report["client_sha256"] = base.capture(Path(__file__))[1]["sha256"]
        self.report["python"] = {"path": str(Path(sys.executable).resolve(strict=True)), "version": sys.version}
        self.report["controller_source_imports"] = self.helper.prepare_source_imports(
            [self.hepta, self.runtime_source], self.private / "controller-import-cache")
        self.custody = self.helper.load_reviewed_worker_custody(self.runtime_source)
        sys.path.insert(0, str(self.hepta))
        self.cold_path = self.args.cold_report.resolve(strict=True)
        self.compiler, self.cold_raw, self.cold_binding = self.helper.admit_cold_compiler(self.hepta, self.cold_path)
        self.module_manifest = self.args.module_manifest.resolve(strict=True)
        self.module_raw = base.capture(self.module_manifest, maximum=1 << 20)[0]
        base.require(digest(self.args.module_manifest_sha256)
            and base.sha256(self.module_raw) == self.args.module_manifest_sha256,
            "same-job M3 Core manifest differs from the original selected pin")
        module_ci = pair.load_module("installed_word64_same_job_module_consumer",
            self.runtime_source / "scripts/hia_current_module_core_ci.py")
        self.module_worker_root = self.args.module_worker_root.resolve(strict=True)
        self.reference = module_ci.select_objects("generation_core", self.module_manifest, self.module_worker_root)
        self.expected_objects = {
            name: {field: row[field] for field in ("bytes", "sha256")}
            for name, row in self.reference["objects"].items()}
        base.require(set(self.expected_objects) == {"word", "complete"},
                     "same-job reference Worker omitted a complete original subject")
        base.write_json(self.output / "same-job-reference-object-selection.json", self.reference)
        self.report["source_reference_objects"] = self.reference
        self.report["source_reference_is_installed_qualification"] = False
        self.installed_root = self.args.installed_root.resolve(strict=True)
        self.wheel_raw = base.capture(self.args.installation_report, maximum=16 << 20)[0]
        self.wheel = base.document(self.wheel_raw)
        base.require(self.wheel.get("schema") == "hepta.runtime.private-wheel-installation.v1"
            and self.wheel.get("status") == "PASS" and self.wheel.get("source_commit") == pair.HEPTA_SOURCE
            and self.wheel.get("source_tree") == pair.HEPTA_TREE
            and self.wheel.get("installed_payload_preserved") is True
            and self.wheel.get("source_owned_installed_files_equal_wheel") is True
            and self.wheel.get("installed_MCP_verified") is False
            and self.wheel.get("installed_cold_rebuild_verified") is False
            and self.wheel.get("production_activated") is False,
            "new wheel provenance is incomplete or inherits an installed qualification")
        self.installed_files = entry.inventory(self.installed_root)
        base.require(same(self.installed_files, self.wheel["installed_files"]),
                     "actual installed module/resource bytes differ from the new wheel")
        pair.verify_installed_files(self.wheel["wheel"], self.installed_files)
        self.helper_input_raw = base.capture(self.args.helper_manifests, maximum=65536)[0]
        helpers = base.document(self.helper_input_raw)
        base.require(type(helpers) is dict and set(helpers) == {"identity", "assembly-core", "assembly-renderer"}
            and all(type(path) is str and Path(path).is_absolute()
                    and str(Path(path).resolve(strict=True)) == path for path in helpers.values()),
            "same-job cold B3 helper input must name exactly three original canonical manifests")
        self.helpers = {role: Path(path) for role, path in helpers.items()}
        self.report["original_inputs"] = {
            "cold_sha256": base.sha256(self.cold_raw), "cold_binding": self.cold_binding,
            "module_manifest_sha256": base.sha256(self.module_raw),
            "wheel_installation_report_sha256": base.sha256(self.wheel_raw),
            "helper_manifests_input_sha256": base.sha256(self.helper_input_raw)}
        self.save()


    def prepare_installation(self):
        self.state_root = self.private / "worker-state"
        forbidden = [self.hepta, self.runtime_source,
            self.args.installation_report.parent / "source-export",
            self.args.installation_report.parent / "sdist-export"]
        self.prepared = preparation.prepare(self.hepta, self.output / "composition",
            sources=self.source_before["hepta"], installed_root=self.installed_root,
            installed_files=self.installed_files, module_manifest=self.module_manifest,
            module_manifest_sha256=self.args.module_manifest_sha256,
            helper_manifests=self.helpers, compiler=self.compiler, cold_report=self.cold_path,
            python=sys.executable, cwd=self.cwd, forbidden_source_roots=forbidden,
            state_root=self.state_root, artifact_root=self.inputs, environment=self.environment,
            deadline=time.monotonic() + 120)
        self.report["preparation"] = self.prepared
        self.binding = self.prepared["object_compiler"]
        self.native_root = Path(self.prepared["native_root"])
        self.native_files = self.prepared["native_files"]
        original = self.binding["original_m3"]
        config = {"schema": entry.SCHEMA, "mode": "worker", "installed_root": str(self.installed_root),
            "native_root": str(self.native_root), "cwd": str(self.cwd),
            "observation_root": str(self.observations), "installed_files": self.installed_files,
            "native_files": self.native_files, "forbidden_source_roots": [str(path) for path in forbidden],
            "bundle": original["native_helpers_path"],
            "bundle_sha256": original["native_helpers_identity"]["sha256"],
            "state_root": str(self.state_root), "artifact_root": str(self.inputs),
            "object_compiler": self.binding}
        self.launchers = {"worker": installed.make_launcher(
            self.private / "installed-word64-worker", config, sys.executable)}
        self.report["launchers"] = self.launchers
        observed = subprocess.run(discovery_argv(self.launchers["worker"]), cwd=self.cwd,
            env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=RESPONSE_SECONDS)
        base.write_new(self.output / "installation.stdout.json", observed.stdout)
        base.write_new(self.output / "installation.stderr.log", observed.stderr)
        base.require(type(observed.returncode) is int and observed.returncode == 0 and observed.stderr == b"",
            "actual installed word64 discovery failed")
        self.pins = base.document(observed.stdout)
        self.operator_pins = operator_pins(self.pins, self.binding)
        base.require(all(self.pins[name] == self.wheel["discovery"]["installation"][name]
                         for name in ("worker_sha256", "catalog_sha256"))
            and self.pins["catalog_sha256"] == pair.CATALOG_SHA256
            and self.pins["backend_sha256"] != self.wheel["discovery"]["installation"]["backend_sha256"],
            "new word64 producer lost source agreement or its separate backend identity")
        self.report["installation"] = self.pins
        self.report["checks"]["same_job_source_cold_M3_Core_and_fresh_wheel_bound"] = True
        self.save()

    def start_mcp(self):
        self.ssh = self.helper.environment_ssh(self.args, runtime_source=self.runtime_source,
            private=self.private, output=self.output, environment=self.environment)
        if self.args.environment_profile == installed.PRIVATE_LOCAL_ENVIRONMENT:
            expected = self.source_before["runtime"]["files"][self.helper.PRIVATE_LOCAL_FIXTURE]["sha256"]
            base.require(self.ssh.source_sha256 == expected,
                         "private SSH fixture differs from the actual Runtime source")
            self.report["private_local_ssh_fixture_sha256"] = expected
        self.ssh.start()
        self.config = {"state_dir": str(self.private / "controller-state"),
            "controller_workspace_roots": [str(self.output)],
            "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": self.ssh.target,
                "platform": "linux", "remote_state_dir": str(self.private / "owner-state"),
                "allow_execute": True, "allow_write": True, "allow_job_network": True,
                "allow_detached_fallback": False,
                "allowed_read_path_prefixes": [str(self.installed_root), str(self.native_root),
                    str(self.output), str(self.private), str(Path(sys.executable).resolve(strict=True).parent),
                    "/usr/bin"],
                "allowed_write_path_prefixes": [str(self.private), str(self.output)]}},
            "hia_worker": {"host": "loopback", "python_executable": self.launchers["worker"]["path"],
                "working_directory": str(self.cwd), "state_root": str(self.state_root),
                "artifact_roots": [str(self.inputs)], **self.operator_pins,
                "timeout_seconds": WORKER_SECONDS, "memory_max_bytes": 1073741824,
                "selfhost_module_profile": PROFILE,
                "selfhost_compiler_manifest": self.binding["manifest_path"],
                "selfhost_compiler_sha256": self.binding["manifest_identity"]["sha256"]}}
        if self.args.environment_profile == installed.PRIVATE_LOCAL_ENVIRONMENT:
            self.config["hosts"]["loopback"]["ssh_config_file"] = str(self.ssh.ssh_config_file)
        self.open(self.config, "runtime-config.json")
        listing = self.transport.list_tools()
        self.report["tools_list"] = listing
        catalog = pair.load_module("installed_word64_original_catalog", self.runtime_source / "deploy/hia_mcp_catalog.py")
        catalog.verify_native(listing)
        base.require(same(base.document(base.capture(
            self.runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json")[0]), catalog.freeze())
            and len(catalog.TOOL_NAMES) == 12, "unchanged original HIA twelve-tool contract differs")
        from tools.hia_agent_native_qualification import ToolClient, Session
        self.Session = Session
        self.client = ToolClient(self.call, catalog_path=self.hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            journal=lambda event: self.helper.record(self.journal, event))
        session = self.Session(self.client, prefix="installed-word64-discovery/" + self.args.expected_runtime_source[:12])
        base.require(same(session.manifest["installation"], self.pins),
                     "ordinary MCP discovery changed the actual installed identity")
        self.session = session
        self.selected = selected_profile(session, self.binding)
        self.report["selected_profile"] = self.selected
        self.report["checks"]["actual_twelve_tools_and_separate_installed_profile"] = True
        self.save()


    def workspace_scene(self):
        session = self.session
        examples_raw = session.read(session.manifest["resources"]["examples"])
        examples = base.document(examples_raw)
        workspace = complete_workspace(examples)
        base.require(same(examples.get("required_entry_signature"), self.selected["entry_protocol"]),
            "issued complete example changed the actual selected borrowed ABI")
        self.workspace_raw = base.canonical(workspace)
        base.write_new(self.output / "examples.original.json", examples_raw)
        self.report["checks"]["complete_two_module_borrowed_workspace_issued"] = True
        session.freeze(examples["workload"], objective=examples["objective"])
        source = self.capture_source(session, "complete-word64-workspace", self.workspace_raw)
        imported = self.client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-workspace-json.v1", "source": source}))
        candidate_call = copy.deepcopy(self.calls[-1])
        self.keep("word64-candidate", copy.deepcopy(self.client.records[-1]))
        base.require(imported.get("core_admitted") is True and imported.get("behavior_equivalence_proved") is False
            and imported.get("base_program") is None and imported.get("adopted") is False,
            "actual workspace candidate did not finish Core admission without widening claims")
        candidate = imported["candidate"]
        admitted = session.verify(candidate)
        verification_call = copy.deepcopy(self.calls[-1])
        self.keep("word64-core-admission", copy.deepcopy(self.client.records[-1]))
        base.require(type(admitted.get("checks")) is list and len(admitted["checks"]) == 1
            and admitted["checks"][0].get("claim") == "core_admission"
            and admitted["checks"][0].get("status") == "proved"
            and admitted["checks"][0].get("checker", {}).get("method") == "core_admission"
            and admitted.get("target_triple") == TARGET and admitted.get("object_format") == "elf"
            and admitted.get("adopted") is False,
            "actual word64 verification is not the hosted exact Core-only public result")
        arguments = session.arguments(candidate=candidate, backend_profile=session.backend,
            output_kind="executable", codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
            verification_receipts=[admitted["verification_receipt"]])
        response = self.client.call("hia_emit", arguments)
        emission_call = copy.deepcopy(self.calls[-1])
        emitted = response["result"]
        first_owner = self.keep("word64-emission-original", copy.deepcopy(self.client.records[-1]))
        base.require(emitted.get("codegen_backend") == BACKEND and emitted.get("linker_used") is True
            and all(emitted.get(name) is False for name in (
                "llvm_codegen_used", "external_assembler_used", "native_execution_observed", "adopted")),
            "actual word64 emission differs from the selected linked unexecuted ELF backend")
        self.subject = {"session": session, "source": source, "candidate": candidate, "imported": imported,
            "admitted": admitted, "emitted": emitted, "arguments": arguments, "response": response,
            "first_owner": first_owner, "candidate_call": candidate_call,
            "verification_call": verification_call, "emission_call": emission_call}
        self.refuse_requests()
        self.read_small_subject_originals()
        self.save()

    def read_small_subject_originals(self):
        """Capture small issued references before replay; bulk pages come afterward."""
        subject, session = self.subject, self.session
        self.core_raw = session.read(subject["candidate"])
        from hepta.hia_program import verify_program
        checked = verify_program(self.core_raw)
        base.require(checked.canonical_bytes == self.core_raw
            and checked.sha256 == subject["candidate"]["sha256"]
            and checked.as_dict()["schema"] == "hepta.hia.program.v9",
            "actual complete linked Core is not its exact original canonical v9 subject")
        diagnostic = session.read_json(subject["imported"]["diagnostics"])
        evidence_raw = session.read(subject["admitted"]["checks"][0]["evidence_artifact"])
        evidence = base.document(evidence_raw)
        verification_raw = session.read(subject["admitted"]["verification_receipt"])
        verification = base.document(verification_raw)
        build_raw = session.read(subject["emitted"]["build_receipt"])
        built = base.document(build_raw)
        elf = session.read(subject["emitted"]["native_artifact"])
        word64 = evidence.get("word64_workspace_admission")
        base.require(type(word64) is dict and word64.get("canonical_core_sha256") == checked.sha256
            and same(word64.get("workspace"), subject["source"])
            and word64.get("entry") == "entry"
            and same(word64.get("original_graph_receipt"), diagnostic["graph_receipt"])
            and not same(word64.get("completed_graph_receipt"), diagnostic["graph_receipt"])
            and verification.get("word64_workspace_profile") == PROFILE
            and verification.get("target_triple") == TARGET and verification.get("object_format") == "elf"
            and verification.get("base_program") is None and verification.get("base_core_sha256") is None
            and same(verification.get("context"), session.context)
            and same(verification.get("candidate"), subject["candidate"])
            and verification.get("candidate_core_sha256") == checked.sha256
            and same(verification.get("checks"), subject["admitted"]["checks"])
            and same(verification.get("installation"), self.pins),
            "issued verification lost its separate original graph admission or exact Core")


        expected_proof = {name: value for name, value in subject["admitted"]["checks"][0].items()
                          if name not in ("assumptions_artifact", "evidence_artifact")}
        base.require(same(evidence.get("proof_binding"), expected_proof)
            and built.get("schema") == "hepta.hia.agent.build.installed-word64-elf.v1"
            and built.get("word64_workspace_profile") == PROFILE
            and built.get("target_triple") == TARGET and built.get("object_format") == "elf"
            and same(built.get("context"), session.context) and same(built.get("candidate"), subject["candidate"])
            and same(built.get("workspace"), subject["source"]) and built.get("entry") == "entry"
            and built.get("core_sha256") == checked.sha256 and same(built.get("installation"), self.pins)
            and built.get("codegen_backend") == BACKEND and built.get("output_kind") == "executable"
            and same(built.get("codegen"), subject["arguments"]["codegen"])
            and same(built.get("verification_receipts"), [subject["admitted"]["verification_receipt"]])
            and same(built.get("native_artifact"), subject["emitted"]["native_artifact"])
            and same(built.get("owned_compile_observation"), built.get("producer_receipt_artifact"))
            and built.get("linker_used") is True and elf[:4] == b"\x7fELF"
            and base.sha256(elf) == subject["emitted"]["native_artifact"]["sha256"]
            and all(built.get(name) is False for name in (
                "llvm_codegen_used", "external_assembler_used", "native_execution_observed", "machine_refinement_proved",
                "adopted", "historical_inode_custody_restored")),
            "issued build lost its original linked artifact, exact source or Core-only scope")
        references = {"candidate": diagnostic["graph_receipt"],
            "verification": word64["completed_graph_receipt"], "emission": built["owned_compile_observation"]}
        base.require(len({reference["id"] for reference in references.values()}) == 3,
            "candidate, proof and full compile did not issue independent observations")
        for name, raw in (("canonical-core.json", self.core_raw), ("verification.original.json", verification_raw),
                          ("evidence.original.json", evidence_raw), ("build.original.json", build_raw),
                          ("compiled.unexecuted.elf", elf)):
            base.write_new(self.output / name, raw, 0o400)
        subject.update(build_raw=build_raw, built=built, verification_raw=verification_raw,
            verification_request=copy.deepcopy(subject["verification_call"]["arguments"]), elf=elf,
            diagnostic=diagnostic, evidence=evidence, observation_references=references)
        self.report["subject"] = {
            "candidate": subject["candidate"], "source_artifact": subject["source"],
            "context": session.context, "workspace_sha256": base.sha256(self.workspace_raw),
            "canonical_core_sha256": checked.sha256, "canonical_core_bytes": len(self.core_raw),
            "native_artifact": subject["emitted"]["native_artifact"], "elf_bytes": len(elf),
            "elf_sha256": base.sha256(elf), "descriptor_sha256": built["descriptor_sha256"],
            "observation_references": references, "generated_target_invocations": 0,
            "original_core_bytes_retained": True, "machine_refinement_proved": False}
        self.save()



    def refuse_requests(self):
        session, subject = self.session, self.subject
        rejected = {}
        def reject(label, tool, request, code):
            response = self.client.call(tool, request, expected_status="rejected")
            base.require(response.get("error", {}).get("code") == code,
                "word64 refusal changed its actual boundary: " + label)
            self.keep(label + "-refusal", copy.deepcopy(self.client.records[-1]))
            rejected[label] = response
        for kind in ("object", "shared"):
            request = copy.deepcopy(subject["arguments"])
            request.update(request_key=session.key(kind + "-refusal"), output_kind=kind)
            reject(kind, "hia_emit", request, "E_HIA_INSTALLED_WORD64")
        request = copy.deepcopy(subject["arguments"])
        request.update(request_key=session.key("missing-core-receipt"), verification_receipts=[])
        reject("missing-core-receipt", "hia_emit", request, "E_HIA_INSTALLED_WORD64")
        reject("non-workspace-format", "hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": subject["source"]}), "E_HIA_INSTALLED_WORD64")
        reject("unissued-backend", "hia_describe",
            {"section": "backend", "backend_profile": "hia.unissued-installed-word64-backend.v1"}, "E_HIA_PROFILE")
        request = copy.deepcopy(subject["arguments"])
        request["request_key"], request["backend_profile"]["sha256"] = session.key("stale-backend"), "0" * 64
        reject("stale-backend", "hia_emit", request, "E_HIA_PROFILE_STALE")
        # Reach the selected profile's refusal with catalog-valid, already issued subjects.
        for claim, base_program, verification_subject in (
            ("encoding_check", None, {"kind": "native_artifact",
                "backend_profile": session.profiles["backend"],
                "native_artifact": subject["emitted"]["native_artifact"],
                "build_receipt": subject["emitted"]["build_receipt"]}),
            ("lowering_refinement", None, {"kind": "canonical_lowering",
                "backend_profile": session.profiles["backend"],
                "lowering_profile": session.profiles["lowering"]}),
            ("behavior_equivalence", subject["candidate"], {"kind": "core"}),
        ):
            reject(claim, "hia_verify", session.arguments(candidate=subject["candidate"],
                base_program=base_program, validation_profile=session.profiles["validation"],
                subject=verification_subject, claims=[claim]),
                "E_HIA_WORD64_WORKSPACE_PROFILE")
        reject("base-program", "hia_verify", session.arguments(
            candidate=subject["candidate"], base_program=subject["candidate"],
            validation_profile=session.profiles["validation"], subject={"kind": "core"}, claims=["core_admission"]),
            "E_HIA_WORD64_WORKSPACE_PROFILE")

        plan = session.artifact({"schema": "hepta.hia.agent.machine-plan.v1",
            "core_sha256": subject["candidate"]["sha256"], "block_order": {}})
        reject("machine-plan", "hia_verify", session.arguments(candidate=subject["candidate"], base_program=None,
            validation_profile=session.profiles["validation"],
            subject={"kind": "agent_machine_plan", "backend_profile": session.profiles["backend"],
                     "plan_profile": session.profiles["plan"], "plan": plan}, claims=["lowering_refinement"]),
            "E_HIA_WORD64_WORKSPACE_PROFILE")
        reject("target-execution", "hia_evaluate", session.arguments(
            baseline_artifact=subject["emitted"]["native_artifact"],
            candidate_artifact=subject["emitted"]["native_artifact"],
            build_receipt=subject["emitted"]["build_receipt"],
            verification_receipts=[subject["admitted"]["verification_receipt"]]),
            "E_HIA_WORD64_WORKSPACE_PROFILE")
        controls = {
            "hia_slot_status": session.arguments(context=False, target_slot="word64-compile-only"),
            "hia_rollback": session.arguments(target_slot="word64-compile-only",
                expected_current={"generation": "0", "epoch": "0"}, retained_generation="0", reason="compile-only control"),
            "hia_adopt": session.arguments(target_slot="word64-compile-only",
                expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=subject["emitted"]["native_artifact"],
                evaluation_receipt=subject["admitted"]["verification_receipt"],
                verification_receipts=[subject["admitted"]["verification_receipt"]]),
        }
        for tool, request in controls.items():
            reject(tool, tool, request, "E_HIA_WORD64_WORKSPACE_PROFILE")
        self.report["refusals"] = rejected
        self.report["checks"]["unsupported_format_output_backend_claims_and_execution_refused"] = True
        self.report["checks"]["adoption_rollback_and_slot_access_refused_before_effects"] = True
        self.save()



    def retain_operation(self, label, reference, original_call):
        session, subject = self.session, self.subject
        observation_raw = session.read(reference)
        observation = base.document(observation_raw)
        expected_operation = "full_compile" if label == "emission" else "graph_admit"
        selected = {"schema": "hepta.hia.agent.installed-word64-selection.v1",
            "producer_profile": PROFILE, "installation": self.pins,
            "selection": self.binding["installed_identity"],
            "entry_protocol": self.binding["installed_identity"]["entry_protocol"],
            "scope": self.binding["installed_identity"]["scope"]}
        base.require(type(observation) is dict
            and observation.get("schema") == "hepta.hia.agent.installed-word64-owned-observation.v1"
            and observation.get("operation") == expected_operation
            and same(observation.get("context"), session.context)
            and observation.get("workspace_sha256") == base.sha256(self.workspace_raw)
            and observation.get("canonical_core_sha256") == base.sha256(self.core_raw)
            and observation.get("entry") == "entry"
            and same(observation.get("installed_binding"), selected)
            and observation.get("original_terminal_and_ECHILD_verified") is True
            and observation.get("target_executed") is False and observation.get("machine_refinement_proved") is False,
            "issued word64 observation changed its installation, source, operation or scope")
        inventory_raw = session.read(observation["originals"])
        inventory = base.document(inventory_raw)
        base.require(type(inventory.get("files")) is dict
            and set(inventory["files"]) == expected_original_names(expected_operation),
            "issued observation omits a complete original native or controller file")
        files = read_original_chunks(session, inventory, context=session.context, pins=self.pins,
                                     operation=expected_operation)
        base.require(observation["controller_admission_sha256"] == base.sha256(files["worker-admission.json"])
            and observation["native_admission_sha256"] == base.sha256(files["native/admission.json"]),
            "issued observation differs from its whole original admission bytes")
        reviewed = review_operation(files, observation, context=session.context, workspace=self.workspace_raw,
            canonical=self.core_raw, binding=self.binding, pins=self.pins, original_call=original_call,
            installed_root=self.installed_root)
        self.check_sources()
        policy = recheck_original_products(files, self.binding, self.workspace_raw, expected_operation)
        self.check_sources()

        folder = self.output / ("native-originals-" + label)
        folder.mkdir(mode=0o700)
        (folder / "native").mkdir(mode=0o700)
        base.write_new(folder / "observation.original.json", observation_raw, 0o400)
        base.write_new(folder / "inventory.original.json", inventory_raw, 0o400)
        for name, raw in files.items():
            base.write_new(folder / name, raw, 0o400)
        if label == "emission":
            base.require(files["native/compiled.elf"] == subject["elf"]
                and base.sha256(files["native/compiled.abi"]) == subject["built"]["descriptor_sha256"]
                and same(subject["built"]["producer_receipt"], observation)
                and same(subject["built"]["raw_build_files"], observation["originals"]),
                "issued ELF or borrowed descriptor differs from the complete original linked bytes")
        reviewed.update(observation_reference=reference, original_inventory_reference=observation["originals"],
            retained_directory=folder.relative_to(self.output).as_posix(),
            original_inventory_sha256=base.sha256(inventory_raw),
            original_observation_sha256=base.sha256(observation_raw),
            product_policy_recheck=policy, chunk_bytes=1 << 20,
            original_retained_bytes=sum(map(len, files.values())))
        self.report["operations"][label] = reviewed
        self.save()

    def retain_native_originals(self):
        for label in ("candidate", "verification", "emission"):
            self.retain_operation(label, self.subject["observation_references"][label],
                                  self.subject[label + "_call"])
        operations = self.report["operations"]
        base.require({name: row["completed_native_calls"] for name, row in operations.items()}
            == {"candidate": 1, "verification": 1, "emission": 6}
            and operations["candidate"]["worker_request"]["tool"] == "hia_candidate"
            and operations["verification"]["worker_request"]["tool"] == "hia_verify"
            and operations["emission"]["worker_request"]["tool"] == "hia_emit",
            "complete actual word64 compiler operations are absent or reused")
        self.report["checks"]["candidate_and_verification_have_distinct_owned_graph_calls"] = True
        self.report["checks"]["full_issued_Core_recompilation_all_four_roles_and_linked_ELF"] = True
        self.save()



    def native_directory_snapshot(self):
        folders = sorted(self.state_root.glob("installed-word64-*"))
        base.require(len(folders) == 3, "expected exactly three completed native operation directories")
        result = {}
        for folder in folders:
            base.require(folder.is_dir() and not folder.is_symlink() and folder.resolve(strict=True) == folder,
                "original native operation directory changed")
            result[folder.name] = {name: base.capture(folder / "controller" / name, maximum=4 << 20)[1]
                for name in ("controller-request.json", "owner.json", "worker-admission.json",
                             "native/request.json", "native/owner.json", "native/admission.json")}
        return result

    def replay_subject(self, original_ids, *, fresh):
        phase = "fresh_worker" if fresh else "controller_restart"
        subject = self.subject
        owners = {}
        for label, tool, request, expected in (
            ("emission", "hia_emit", subject["arguments"], subject["response"]),
            ("verification", "hia_verify", subject["verification_request"],
             subject["verification_call"]["response"]),
        ):
            response = self.client.call(tool, request)
            base.require(same(response, expected), "word64 replay changed original response: " + label)
            if not fresh:
                base.require(self.helper.job_ids(self.transport, self.journal) == original_ids,
                    "controller restart launched another original Worker")
            retained = self.keep(label + "-" + phase, copy.deepcopy(self.client.records[-1]))
            first = (subject["first_owner"] if label == "emission"
                     else self.report["owner_observations"]["word64-core-admission"])
            base.require(same(retained["worker"], first["worker"])
                and retained["worker"]["request_sha256"] == first["worker"]["request_sha256"]
                and ((retained["owner"]["id"] != first["owner"]["id"]) if fresh
                     else (retained["owner"]["id"] == first["owner"]["id"])),
                "replay changed its required original/fresh owner relation")
            owners[label] = {"owner_id": retained["owner"]["id"], "original_owner_id": first["owner"]["id"],
                "exact_worker_receipt_equal": True, "exact_response_equal": True}
        base.require(same(self.native_directory_snapshot(), self.native_snapshot),
            "replay created or changed a native operation instead of retaining originals")
        if fresh:
            base.require(self.session.read(subject["emitted"]["build_receipt"]) == subject["build_raw"]
                and self.session.read(subject["admitted"]["verification_receipt"]) == subject["verification_raw"]
                and self.session.read(subject["emitted"]["native_artifact"]) == subject["elf"],
                "fresh Worker changed original build, verification or unexecuted ELF bytes")
        self.report[phase] = {"owners": owners, "new_codegen_claimed": False,
            "new_native_invocations": 0, "original_native_directory_snapshot_equal": True}
        self.report["checks"][phase + "_original_receipt"] = True
        self.save()


    def wrong_pin_control(self):
        self.close()
        wrong = copy.deepcopy(self.config)
        correct = self.binding["manifest_identity"]["sha256"]
        wrong["hia_worker"]["selfhost_compiler_sha256"] = "0" * 64 if correct != "0" * 64 else "1" * 64
        self.open(wrong, "wrong-wrapper-pin-config.json")
        request = {"section": "manifest"}
        response = self.call("hia_describe", request)
        base.require(response.get("status") == "unknown"
            and response.get("error", {}).get("retry_action") == "observe_original"
            and type(response.get("operation", {}).get("job_id")) is str,
            "wrong wrapper pin did not preserve the original UNKNOWN owner")
        ids = self.helper.job_ids(self.transport, self.journal)
        repeated = self.call("hia_describe", request)
        base.require(same(repeated.get("operation"), response["operation"])
            and repeated.get("status") == "unknown" and self.helper.job_ids(self.transport, self.journal) == ids,
            "wrong wrapper pin retry replaced the original owner")
        self.close()
        self.open(wrong, "wrong-wrapper-pin-config-restarted.json")
        restarted = self.call("hia_describe", request)
        base.require(same(restarted.get("operation"), response["operation"])
            and restarted.get("status") == "unknown" and self.helper.job_ids(self.transport, self.journal) == ids,
            "wrong wrapper pin restart replaced the original owner")
        job = response["operation"]["job_id"]
        terminal = self.helper.generic_call(self.transport, "process_status",
            {"host": "loopback", "job_id": job}, self.journal)
        base.require(terminal.get("job_id") == job and terminal.get("state") == "failed"
            and type(terminal.get("exit_code")) is int and terminal["exit_code"] == 2
            and terminal.get("terminal_publication_confirmed") is True,
            "wrong wrapper pin lacks original failed terminal publication")
        retained = self.helper.retain_failed_worker_output(self.transport, job, self.output, self.journal,
            directory_name="wrong-wrapper-pin-original-worker")
        folder = self.output / "wrong-wrapper-pin-original-worker"
        stdout = base.capture(folder / retained["streams"]["stdout"]["path"])[0]
        stderr = base.capture(folder / retained["streams"]["stderr"]["path"])[0]
        base.require(retained.get("status") == "COMPLETE" and stdout == b""
            and b"wrapper original bytes differ" in stderr,
            "wrong wrapper pin did not stop at the actual installed selection")
        self.report["wrong_wrapper_pin"] = {"response": response, "repeated": repeated,
            "after_restart": restarted, "owner_status": terminal, "capture": retained}
        self.report["checks"]["wrong_wrapper_pin_unknown_preserves_original_owner"] = True
        self.close()
        self.open(self.config, "runtime-config-after-pin-control.json")
        self.save()



    def lifecycle_scene(self):
        self.native_snapshot = self.native_directory_snapshot()
        self.report["original_native_directories"] = self.native_snapshot
        original_ids = self.helper.job_ids(self.transport, self.journal)
        self.close()
        self.open(self.config, "runtime-config-restart.json")
        self.replay_subject(original_ids, fresh=False)
        injected = copy.deepcopy(self.subject["arguments"])
        injected["request_key"] = self.session.key("public-profile-injection")
        injected["selfhost_module_profile"] = PROFILE
        self.check_sources()
        try:
            response = self.transport.rpc("tools/call", {"name": "hia_emit", "arguments": injected})
        except Exception as exc:
            records = self.transport.protocol_records
            base.require(records and same(records[-1]["request"]["params"],
                {"name": "hia_emit", "arguments": injected})
                and type(records[-1]["response"].get("error")) is dict,
                "public selection injection lacks its explicit original MCP error")
            self.report["public_selection_refusal"] = {
                "protocol": copy.deepcopy(records[-1]), "exception": str(exc)}
        else:
            base.require(response.get("isError") is True, "public caller acquired operator selection")
            self.report["public_selection_refusal"] = {"result": response}
        self.check_sources()
        base.require(self.helper.job_ids(self.transport, self.journal) == original_ids,
            "public selection injection created another Worker")
        self.report["checks"]["public_caller_cannot_select_installed_profile"] = True
        self.wrong_pin_control()

        original_calls = [call for call in self.calls if call["controller_state"] == self.config["state_dir"]]
        epoch, self.seen_observations = retain_epoch_origins(
            self.helper, self.custody, self.transport, self.config, self.output, self.journal,
            self.launchers, original_calls, epoch="original", excluded=set(), discovery=True)
        self.epochs.append(epoch)
        self.report["original_controller_epoch"] = epoch
        self.close()
        fresh = copy.deepcopy(self.config)
        fresh["state_dir"] = str(self.private / "fresh-controller-state")
        fresh["hosts"]["loopback"]["remote_state_dir"] = str(self.private / "fresh-owner-state")
        base.require(same(fresh["hia_worker"], self.config["hia_worker"]), "fresh replay changed Worker authority")
        self.open(fresh, "runtime-config-fresh-worker.json")
        self.replay_subject(original_ids, fresh=True)
        # Context-bound operations and replay finish above. No context is renewed.
        # Bulk original custody below uses only the existing context-free read tool.
        self.retain_native_originals()
        fresh_calls = [call for call in self.calls if call["controller_state"] == fresh["state_dir"]]
        epoch, self.seen_observations = retain_epoch_origins(
            self.helper, self.custody, self.transport, fresh, self.output, self.journal,
            self.launchers, fresh_calls, epoch="fresh", excluded=self.seen_observations, discovery=False)
        self.epochs.append(epoch)
        self.report["fresh_controller_epoch"] = epoch
        join_operation_owners(self.report["operations"], self.epochs)
        base.require(same(self.native_directory_snapshot(), self.native_snapshot),
            "paginated original custody created or changed a native compiler invocation")
        self.report["checks"]["all_original_worker_streams_origins_and_terminal_owners"] = True
        self.report["checks"]["all_native_operation_owners_join_actual_installed_worker"] = True
        self.save()


    def final_source_checks(self):
        after = {"runtime": base.source_snapshot(self.runtime_source, self.args.expected_runtime_source),
                 "hepta": base.source_snapshot(self.hepta, pair.HEPTA_SOURCE)}
        base.require(same(after, self.source_before), "installed word64 qualification changed its complete source pair")
        base.write_json(self.output / "sources-after.json", after)
        self.report["sources_after"] = {name: {key: value[key] for key in ("commit", "tree")}
                                        for name, value in after.items()}
        base.require(same(base.capture(self.runtime)[1], self.report["runtime_binary"])
            and same(entry.inventory(self.installed_root), self.installed_files)
            and same(entry.inventory(self.native_root), self.native_files)
            and base.capture(self.args.installation_report, maximum=16 << 20)[0] == self.wheel_raw
            and base.capture(self.module_manifest, maximum=1 << 20)[0] == self.module_raw
            and base.capture(self.args.helper_manifests, maximum=65536)[0] == self.helper_input_raw,
            "installed word64 source, binary, payload or original preparation input changed")
        compiler, cold, binding = self.helper.admit_cold_compiler(self.hepta, self.cold_path)
        base.require(compiler == self.compiler and cold == self.cold_raw and same(binding, self.cold_binding),
                     "same-job original cold report, compiler or source binding changed")
        reference_consumer = pair.load_module("installed_word64_final_reference_consumer",
            self.runtime_source / "scripts/hia_current_module_core_ci.py")
        base.require(same(reference_consumer.select_objects(
            "generation_core", self.module_manifest, self.module_worker_root), self.reference),
            "same-job original reference objects or reports changed")
        for launcher in self.launchers.values():
            base.require(same(base.capture(Path(launcher["path"]))[1], launcher["identity"]),
                         "installed word64 launcher changed")
        base.require({path.name for path in self.observations.glob("*.json")} == self.seen_observations,
                     "an unaccounted installed Worker appeared after original retention")
        self.report["checks"]["full_source_installed_native_and_binary_unchanged"] = True
        base.require(set(self.report["checks"]) == CHECKS
            and all(value is True for value in self.report["checks"].values()),
            "installed word64 gate omitted a required original positive, refusal, owner or replay")
        self.complete = True

    def cleanup(self):
        if not self.complete and self.transport is not None:
            try:
                ids = self.helper.job_ids(self.transport, self.journal)
                for job in ids:
                    status = self.helper.generic_call(self.transport, "process_status",
                        {"host": "loopback", "job_id": job}, self.journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        self.helper.generic_call(self.transport, "process_cancel",
                            {"host": "loopback", "job_id": job}, self.journal)
                        terminal = self.helper.generic_call(self.transport, "process_wait",
                            {"host": "loopback", "job_id": job, "timeout_seconds": RESPONSE_SECONDS}, self.journal)
                        if terminal.get("terminal_publication_confirmed") is not True:
                            self.cleanup_errors.append("original job termination unconfirmed: " + job)
                self.report["cleanup_original_job_ids"] = ids
                failed = {call["response"]["operation"]["job_id"] for call in self.calls
                    if call["controller_state"] == self.active_config["state_dir"]
                    and call.get("response", {}).get("status") == "unknown"
                    and call["response"].get("operation", {}).get("host") == "loopback"
                    and type(call["response"]["operation"].get("job_id")) is str}
                self.report["failed_worker_outputs"] = []
                for job in sorted(failed):
                    base.require(job in ids, "failed installed response named a foreign owner")
                    self.report["failed_worker_outputs"].append(self.helper.retain_failed_worker_output(
                        self.transport, job, self.output, self.journal, directory_name="hold-original-" + job))
            except Exception as exc:
                self.cleanup_errors.append("original job reconciliation: " + str(exc))
        try:
            self.close()
        except Exception as exc:
            self.cleanup_errors.append("MCP: " + str(exc))
        if self.ssh is not None:
            try:
                self.cleanup_errors.extend(self.ssh.close())
            except Exception as exc:
                self.cleanup_errors.append("SSH: " + str(exc))
        self.report["cleanup_errors"] = self.cleanup_errors
        self.report["status"] = "PASS" if self.complete and not self.cleanup_errors else "HOLD"
        self.report["scope"]["installed_word64_MCP_verified"] = self.report["status"] == "PASS"
        if self.report["status"] == "PASS":
            try:
                self.report["admission"] = admit_completed(self.report)
                self.report["retained_file_readback"] = retain_report_files(self.report, self.output)
            except BaseException as exc:
                self.report["status"] = "HOLD"
                self.report["scope"]["installed_word64_MCP_verified"] = False
                self.report["error"] = {"type": type(exc).__name__, "message": str(exc),
                                        "traceback": traceback.format_exc()}
        self.save()
        self.journal.close()


    def run(self):
        try:
            self.admit_sources()
            self.prepare_installation()
            self.start_mcp()
            self.workspace_scene()
            self.lifecycle_scene()
            self.final_source_checks()
        except BaseException as exc:
            self.report["status"] = "HOLD"
            self.report["error"] = {"type": type(exc).__name__, "message": str(exc),
                                    "traceback": traceback.format_exc()}
        finally:
            self.cleanup()
        if self.report["status"] == "PASS":
            profile = {name: copy.deepcopy(value) for name, value in self.config["hia_worker"].items()
                       if name != "host"}
            base.write_json(self.output / "inactive-profile-candidate.json", {
                "schema": "hepta.runtime.installed-word64-profile-candidate.v1", "profile": PROFILE,
                "status": "EXPLICIT_HOST_BINDING_REQUIRED", "default_selected": False, "available": True,
                "availability_scope": "same actual paths, exact binary and completed independent word64 qualification only",
                "qualification_sha256": base.capture(self.output / "report.json", maximum=64 << 20)[1]["sha256"],
                "hia_worker": profile, "capabilities": self.selected["capabilities"],
                "entry_protocol": self.selected["entry_protocol"], "host_authority_included": False,
                "generated_target_execution": False, "production_activated": False,
                "previous_qualification_inherited": False})
        return self.report


def qualify(args):
    return Qualification(args).run()



def admit_completed(report):
    base.require(type(report) is dict and report.get("schema") == SCHEMA
        and report.get("status") == "PASS" and report.get("profile") == PROFILE
        and report.get("cleanup_errors") == [] and type(report.get("checks")) is dict
        and set(report["checks"]) == CHECKS and all(value is True for value in report["checks"].values())
        and same(report.get("sources"), report.get("sources_after")),
        "word64 qualification is partial, failed, borrowed or source-inconsistent")
    sources = report.get("sources")
    base.require(type(sources) is dict and set(sources) == {"runtime", "hepta"}
        and all(source_identity(source) for source in sources.values())
        and sources["hepta"] == {"commit": pair.HEPTA_SOURCE, "tree": pair.HEPTA_TREE}
        and digest(report.get("runtime_binary_sha256"))
        and type(report.get("runtime_binary")) is dict
        and report["runtime_binary"].get("sha256") == report["runtime_binary_sha256"]
        and digest(report.get("client_sha256"))
        and report.get("source_reference_is_installed_qualification") is False
        and same(report.get("scope"), scope(True)) and same(report.get("budgets"), BUDGETS),
        "word64 report changed the exact source, binary, original bounds or compile-only scope")
    pins, inputs = report.get("installation"), report.get("original_inputs")
    base.require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
        and all(digest(pin) for pin in pins.values())
        and type(inputs) is dict and all(digest(inputs.get(name)) for name in (
            "cold_sha256", "module_manifest_sha256", "wheel_installation_report_sha256", "helper_manifests_input_sha256"))
        and type(inputs.get("cold_binding")) is dict and bool(inputs["cold_binding"]),
        "word64 report lost actual same-job inputs or acquired a native helper identity")

    prepared = report.get("preparation")
    base.require(type(prepared) is dict and prepared.get("schema") == preparation.SCHEMA
        and prepared.get("status") == "PREPARED_NOT_QUALIFIED" and prepared.get("profile") == PROFILE
        and prepared.get("object_compiler", {}).get("profile") == PROFILE
        and all(prepared.get(name) is False for name in (
            "available", "default_selected", "installed_MCP_verified", "original_M3_qualification_transferred",
            "generated_target_execution", "whole_worker_native", "production_activated")),
        "metadata preparation was incorrectly promoted into word64 qualification")
    metadata_pins = prepared.get("metadata_owner_originals")
    base.require(type(metadata_pins) is dict and set(metadata_pins) == {
        "wrapper.owner.json", "wrapper.owner.json.request.json",
        "wrapper.owner.json.stdout.log", "wrapper.owner.json.stderr.log"}
        and all(type(pin) is dict and digest(pin.get("sha256")) for pin in metadata_pins.values()),
        "word64 preparation omitted its original owner receipt, request or streams")
    refusals = report.get("refusals")
    expected = {name: "E_HIA_INSTALLED_WORD64" for name in
        ("object", "shared", "missing-core-receipt", "non-workspace-format")}
    expected.update({"unissued-backend": "E_HIA_PROFILE", "stale-backend": "E_HIA_PROFILE_STALE"})
    expected.update({name: "E_HIA_WORD64_WORKSPACE_PROFILE" for name in (
        "encoding_check", "lowering_refinement", "behavior_equivalence", "base-program", "machine-plan",
        "target-execution", "hia_slot_status", "hia_rollback", "hia_adopt")})
    base.require(type(refusals) is dict and set(refusals) == set(expected)
        and all(type(refusals[name]) is dict and refusals[name].get("status") == "rejected"
            and refusals[name].get("error", {}).get("code") == code for name, code in expected.items()),
        "word64 original positive gate omitted a required actual refusal")

    operations, subject = report.get("operations"), report.get("subject")
    base.require(type(operations) is dict and set(operations) == {"candidate", "verification", "emission"}
        and type(subject) is dict and digest(subject.get("canonical_core_sha256"))
        and integer(subject.get("canonical_core_bytes"), 1, 8 << 20)
        and digest(subject.get("workspace_sha256")) and digest(subject.get("elf_sha256"))
        and integer(subject.get("elf_bytes"), 1, 8 << 20) and digest(subject.get("descriptor_sha256"))
        and type(subject.get("generated_target_invocations")) is int and subject["generated_target_invocations"] == 0
        and subject.get("original_core_bytes_retained") is True and subject.get("machine_refinement_proved") is False,
        "word64 report lacks its actual complete source, Core and unexecuted linked ELF")
    for label, row in operations.items():
        expected_operation = "full_compile" if label == "emission" else "graph_admit"
        expected_roles = (["graph", "frontend", "object", "frontend", "object", "linker"]
                          if label == "emission" else ["graph"])
        base.require(type(row) is dict and row.get("operation") == expected_operation
            and row.get("roles") == expected_roles
            and type(row.get("completed_native_calls")) is int and row["completed_native_calls"] == len(expected_roles)
            and row.get("canonical_core_sha256") == subject["canonical_core_sha256"]
            and same(row.get("canonical_core_bytes"), subject["canonical_core_bytes"])
            and row.get("workspace_sha256") == subject["workspace_sha256"] and row.get("entry") == "entry"
            and row.get("actual_owner_join_pending") is False
            and row.get("actual_owner_join", {}).get("terminal_publication_confirmed") is True
            and row["actual_owner_join"].get("actual_entry_pid") == row["worker"]["pid"]
            and row["actual_owner_join"].get("stdin_sha256") == row.get("worker_stdin_sha256")
            and digest(row.get("worker_stdin_sha256"))
            and type(row.get("generated_target_invocations")) is int and row["generated_target_invocations"] == 0
            and row.get("original_terminal_and_ECHILD_verified") is True
            and all(row.get(name) is False for name in (
                "reconstructed_bytes_used_as_original", "historical_inode_custody_restored", "machine_refinement_proved"))
            and same(row.get("product_policy_recheck"), {
                "original_source_product_policy_rechecked": True, "native_calls": len(expected_roles),
                "generated_target_invocations": 0, "historical_inode_custody_restored": False,
                "independent_machine_refinement_proved": False})
            and type(row.get("chunk_bytes")) is int and row["chunk_bytes"] == 1 << 20
            and type(row.get("original_file_pins")) is dict
            and set(row["original_file_pins"]) == expected_original_names(expected_operation),
            "word64 report lacks its own original complete invocation and actual Worker custody")
        base.require(all(type(pin) is dict and set(pin) == {"bytes", "sha256"}
            and integer(pin["bytes"], maximum=64 << 20) and digest(pin["sha256"])
            for pin in row["original_file_pins"].values())
            and type(row.get("original_retained_bytes")) is int
            and row["original_retained_bytes"] == sum(pin["bytes"] for pin in row["original_file_pins"].values())
            <= 64 << 20 and digest(row.get("outer_request_sha256")) and digest(row.get("inner_request_sha256")),
            "word64 report widened its original aggregate or omitted exact original file pins")
        files = row["original_file_pins"]
        base.require(same(files["native/complete-core.json"],
            {"bytes": subject["canonical_core_bytes"], "sha256": subject["canonical_core_sha256"]})
            and same(files["workspace.json"], files["native/workspace.json"])
            and files["workspace.json"]["sha256"] == subject["workspace_sha256"]
            and integer(files["workspace.json"]["bytes"], 1, 8 << 20)
            and files["worker-request.original.json"]["sha256"] == row["worker_stdin_sha256"]
            and files["controller-request.json"]["sha256"] == row["outer_request_sha256"]
            and files["native/request.json"]["sha256"] == row["inner_request_sha256"],
            "word64 operation lost its actual complete workspace or canonical Core byte pins")
        if label == "emission":
            base.require(same(files["native/compiled.elf"],
                {"bytes": subject["elf_bytes"], "sha256": subject["elf_sha256"]})
                and files["native/compiled.abi"]["sha256"] == subject["descriptor_sha256"]
                and integer(files["native/compiled.abi"]["bytes"], 1, 8 << 20)
                and same(files["expected-core.json"], files["native/complete-core.json"])
                and same(files["native/expected-core.json"], files["native/complete-core.json"]),
                "word64 full-compile report omitted original ELF, descriptor or issued-Core equality")
    base.require(len({row["outer_request_sha256"] for row in operations.values()}) == 3
        and len({row["inner_request_sha256"] for row in operations.values()}) == 3,
        "word64 report reused one candidate, verification or emission invocation")

    for name in ("original_controller_epoch", "fresh_controller_epoch"):
        epoch = report.get(name)
        base.require(type(epoch) is dict and integer(epoch.get("worker_count"), 1)
            and type(epoch.get("workers")) is list and len(epoch["workers"]) == epoch["worker_count"]
            and epoch.get("all_loaded_hepta_origins_inside_installation") is True
            and epoch.get("original_stdin_preserved_without_reencoding") is True
            and epoch.get("old_qualification_inherited") is False,
            "word64 report omitted actual original Worker streams or origin custody")
    for name in ("controller_restart", "fresh_worker"):
        replay = report.get(name)
        base.require(type(replay) is dict and replay.get("new_codegen_claimed") is False
            and type(replay.get("new_native_invocations")) is int and replay["new_native_invocations"] == 0
            and replay.get("original_native_directory_snapshot_equal") is True
            and set(replay.get("owners", {})) == {"emission", "verification"}
            and all(row.get("exact_worker_receipt_equal") is True and row.get("exact_response_equal") is True
                    for row in replay["owners"].values()),
            "word64 replay did not preserve both original receipts without new compilation")
        for row in replay["owners"].values():
            base.require(type(row.get("owner_id")) is str and bool(row["owner_id"])
                and type(row.get("original_owner_id")) is str and bool(row["original_owner_id"])
                and ((row["owner_id"] != row["original_owner_id"]) if name == "fresh_worker"
                     else (row["owner_id"] == row["original_owner_id"])),
                "word64 replay borrowed the wrong original or fresh Worker owner")
    base.require(report.get("full_protocol_values_retained_separately") is True
        and type(report.get("calls")) is list and bool(report["calls"])
        and type(report.get("original_tool_client_records")) is list
        and bool(report["original_tool_client_records"])
        and type(report.get("transport_sessions")) is list and bool(report["transport_sessions"])
        and all(row.get("returncode") == 0 and type(row.get("returncode")) is int
            and row.get("complete_original_values_retained") is True
            and type(row.get("protocol_record_count")) is int
            and row["protocol_record_count"] == len(row.get("protocol_records", []))
            and row["protocol_record_count"] > 0 for row in report["transport_sessions"]),
        "word64 report omitted complete original protocol records or an actual controller exit")
    return {"installed_word64_MCP_verified": True, "profile": PROFILE,
        "previous_qualification_inherited": False, "qualification_artifact_only": True,
        "generated_target_executed": False, "independent_machine_refinement_proved": False,
        "production_activated": False}


def retain_report_files(report, output):
    """Read complete referenced evidence; a compact report does not drop values."""
    output = Path(output)
    references = [*report["calls"], *report["original_tool_client_records"]]
    for session in report["transport_sessions"]:
        references.extend(session["protocol_records"])
    names = set()
    for reference in references:
        base.require(type(reference) is dict and set(reference) == {"path", "identity"}
            and reference["path"] not in names,
            "original protocol evidence reference is missing or duplicated")
        names.add(reference["path"])
        path = output / base.relative(reference["path"])
        raw, pin = base.capture(path, maximum=8 << 20)
        base.require(same(pin, reference["identity"]), "original full protocol record bytes changed")
        base.document(raw)
    prepared = report["preparation"]
    for name, expected in prepared["metadata_owner_originals"].items():
        raw, pin = base.capture(output / "composition" / base.relative(name), maximum=4 << 20)
        base.require(same(pin, expected), "original preparation owner evidence changed")
    observation = prepared["metadata_observation"]
    observation_path = Path(observation["path"])
    base.require(observation_path.is_absolute()
        and observation_path.resolve(strict=True) == observation_path
        and observation_path.is_relative_to(output / "composition" / "metadata-observations"),
        "original preparation observation escaped its actual evidence directory")
    base.require(same(base.capture(observation_path, maximum=8 << 20)[1], observation["identity"])
        and base.sha256(base.capture(output / "composition/wrapper.stdout.json", maximum=8 << 20)[0])
            == prepared["metadata_original_stdout_sha256"]
        and base.capture(output / "composition/wrapper.stderr.log", maximum=8 << 20)[0] == b"",
        "original preparation result or actual child observation changed")
    for name, size, digest_field in (
        ("canonical-core.json", "canonical_core_bytes", "canonical_core_sha256"),
        ("compiled.unexecuted.elf", "elf_bytes", "elf_sha256"),
    ):
        raw = base.capture(output / name, maximum=8 << 20)[0]
        base.require(len(raw) == report["subject"][size]
            and base.sha256(raw) == report["subject"][digest_field],
            "original complete public Core or linked ELF changed")
    issued = base.document(base.capture(output / "examples.original.json", maximum=8 << 20)[0])
    base.require(base.sha256(base.canonical(complete_workspace(issued))) == report["subject"]["workspace_sha256"],
        "original issued complete workspace changed")
    for row in report["operations"].values():
        folder = output / base.relative(row["retained_directory"])
        for name, expected in row["original_file_pins"].items():
            raw, pin = base.capture(folder / base.relative(name), maximum=64 << 20)
            base.require(pin["mode"] == "0400" and len(raw) == expected["bytes"]
                and base.sha256(raw) == expected["sha256"],
                "original retained native/controller file bytes changed")
        for name, field in (("observation.original.json", "original_observation_sha256"),
                            ("inventory.original.json", "original_inventory_sha256")):
            raw = base.capture(folder / name, maximum=8 << 20)[0]
            base.require(base.sha256(raw) == row[field], "original issued observation or inventory changed")
    return {"complete_protocol_records": len(names), "original_native_operations": 3,
        "original_bytes_rechecked": True, "historical_inode_custody_restored": False}


def stage_outcomes(steps, path, runtime_sha, hepta_sha):
    adapter = pair.load_module("installed_word64_original_stage_adapter",
        Path(__file__).resolve().parents[1] / "scripts/hia_generation_core_ci.py")
    base.require(adapter.STAGES[-1] == "generation_core_mcp",
        "original M3 stage roster changed before independent word64 admission")
    stages = (*adapter.STAGES[:-1], "python_prefix", "installed_source_controls",
              "installed_environment", "installed_m3_mcp", "installed_word64_mcp")
    required = {name: steps.get(name, {}).get("outcome", "missing") for name in stages}
    raw, error, admission, evidence = None, None, None, None
    try:
        raw = base.capture(path, maximum=64 << 20)[0]
        value = base.document(raw)
        admission = admit_completed(value)
        base.require(value["sources"]["runtime"]["commit"] == runtime_sha
            and value["sources"]["hepta"]["commit"] == hepta_sha,
            "independent word64 report belongs to another exact source pair")
        evidence = retain_report_files(value, Path(path).parent)
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    passed = (error is None and all(result == "success" for result in required.values())
        and source_identity({"commit": runtime_sha, "tree": hepta_sha}))
    return {"schema": "hepta.runtime.installed-word64-stage-outcomes.v1",
        "status": "PASS" if passed else "HOLD", "profile": PROFILE,
        "required_stage_outcomes": required, "installed_word64_MCP_qualified": bool(passed),
        "report_sha256": base.sha256(raw) if raw is not None else None,
        "report_read_or_admission_error": error, "metadata_admission": admission,
        "retained_file_readback": evidence, "qualification_inherited": False,
        "original_four_profiles_replaced": False, "original_M3_qualification_transferred": False,
        "original_component_budgets_changed": False, "production_activated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("qualify", help="run the independent original installed word64 gate")
    for name in ("runtime", "runtime-source", "hepta", "cold-report", "installed-root",
                 "installation-report", "module-manifest", "module-worker-root", "helper-manifests", "output"):
        run.add_argument("--" + name, type=Path, required=True)
    run.add_argument("--expected-runtime-source", required=True)
    run.add_argument("--module-manifest-sha256", required=True)
    run.add_argument("--profile", choices=(PROFILE,), required=True)
    run.add_argument("--allow-disposable-sshd", action="store_true")
    run.add_argument("--environment-profile",
        choices=(installed.GITHUB_ENVIRONMENT, installed.PRIVATE_LOCAL_ENVIRONMENT),
        default=installed.GITHUB_ENVIRONMENT)
    run.add_argument("--allow-private-local-sshd", action="store_true")
    run.add_argument("--private-local-root", type=Path)
    outcome = commands.add_parser("outcomes", help="read exact original steps, report and evidence without product calls")
    outcome.add_argument("--mcp-report", type=Path, required=True)
    outcome.add_argument("--runtime-sha", required=True)
    outcome.add_argument("--hepta-sha", required=True)
    outcome.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "qualify":
        report = qualify(args)
    else:
        error = None
        try:
            steps = base.document(os.environ["HIA_CI_STEPS_JSON"].encode())
            base.require(type(steps) is dict, "CI stage outcomes must be an object")
        except (KeyError, ValueError) as exc:
            steps, error = {}, {"type": type(exc).__name__, "message": str(exc)}
        report = stage_outcomes(steps, args.mcp_report, args.runtime_sha, args.hepta_sha)
        report["stage_input_error"] = error
        base.write_json(args.output, report)
    print(json.dumps({"schema": report["schema"], "status": report["status"],
        "profile": PROFILE, "output": str(args.output)}, sort_keys=True, allow_nan=False))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

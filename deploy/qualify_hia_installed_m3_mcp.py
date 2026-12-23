#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Separate installed M3 qualification boundaries.

Source controls in this module do not grant installed MCP qualification. The
new profile uses the original Worker argv and component budgets, without an
external helper scope or a primitive-v8 qualification transfer.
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
import prepare_hia_installed_m3_compiler as preparation

PROFILE = "installed-module-m3-native-core-object-v1"
SCHEMA = "hepta.runtime.installed-m3-native-core-mcp.v1"
HEPTA_SOURCE = "823b0f321f96c0184660c089de4192302cf7736c"
HEPTA_TREE = "15b2f8e311382d257421e27857c2705eb8f012d2"
WORKER_SECONDS = 120
TRANSPORT_SECONDS = 180
RESPONSE_SECONDS = 30
CONTEXT_WALL_MS = 600000
COMPLETE_CORE_BYTES = 1170914
COMPLETE_CORE_SHA256 = "9f64aa36469582c5dd8671c5f54d63aee9cd5ce52025a2577914eeeef7b5539e"
COMPLETE_EXPORTS = ("f32", "f66", "f67", "f92", "f96", "f97", "f98", "f99")
COMPILER_FIELDS = ("compiler_manifest_sha256", "compiler_executable_sha256",
                   "compiler_source_sha256", "compiler_cold_report_sha256", "compiler_provenance")
CHECKS = frozenset({
    "same_job_source_cold_M3_Core_and_fresh_wheel_bound",
    "actual_twelve_tools_and_separate_installed_profile",
    "native_v2_canonical_core_and_complete_original_positions",
    "native_renderer_example_roundtrip",
    "word_complete_Core_object_encoding_and_original_stdin",
    "complete_complete_Core_object_encoding_and_original_stdin",
    "word_actual_HIA_Core_verification_emission_encoding",
    "complete_actual_HIA_Core_verification_emission_encoding",
    "shared_unissued_stale_backend_plan_and_execution_refused",
    "adoption_rollback_and_slot_access_refused_before_effects",
    "complete_f0_resource_export_refused_by_original_Core",
    "both_complete_original_subjects_use_path_capture",
    "word_controller_restart_original_receipt", "complete_controller_restart_original_receipt",
    "word_fresh_worker_original_receipt", "complete_fresh_worker_original_receipt",
    "public_caller_cannot_select_installed_profile",
    "wrong_compiler_pin_unknown_preserves_original_owner",
    "all_original_worker_streams_origins_and_terminal_owners",
    "all_compiler_stdin_owners_join_actual_installed_worker",
    "full_source_installed_native_and_binary_unchanged",
})


def same(left, right):
    return preparation.same(left, right)


def digest(value):
    return (type(value) is str and len(value) == 64
            and all(letter in "0123456789abcdef" for letter in value))


def exact_source_pair():
    base.require(pair.HEPTA_SOURCE == HEPTA_SOURCE and pair.HEPTA_TREE == HEPTA_TREE,
                 "installed M3 source pair has not been synchronized to its explicit new source")


def source_identity(value):
    return (type(value) is dict and set(value) == {"commit", "tree"}
            and all(type(pin) is str and len(pin) == 40
                    and all(letter in "0123456789abcdef" for letter in pin)
                    for pin in value.values()))


def worker_argv(profile):
    """Reconstruct only the exact admitted installed object Worker command."""
    fields = {"host", "python_executable", "working_directory", "state_root", "artifact_roots",
              "worker_sha256", "backend_sha256", "catalog_sha256", "timeout_seconds",
              "memory_max_bytes", "selfhost_compiler_manifest", "selfhost_compiler_sha256",
              "selfhost_module_profile", "selfhost_module_native_helpers_sha256"}
    base.require(type(profile) is dict and set(profile) == fields
        and profile["host"] == "loopback" and profile["selfhost_module_profile"] == PROFILE
        and type(profile["timeout_seconds"]) is int and profile["timeout_seconds"] == WORKER_SECONDS
        and type(profile["memory_max_bytes"]) is int and profile["memory_max_bytes"] == 1073741824,
        "installed M3 changed its explicit profile, authority or original Worker bounds")
    base.require(type(profile["artifact_roots"]) is list and len(profile["artifact_roots"]) == 1,
                 "installed M3 qualification requires its one original artifact root")
    for name in ("worker_sha256", "backend_sha256", "catalog_sha256",
                 "selfhost_compiler_sha256", "selfhost_module_native_helpers_sha256"):
        base.require(digest(profile[name]), "installed M3 profile has an invalid original identity")
    for value in (profile["python_executable"], profile["working_directory"], profile["state_root"],
                  profile["artifact_roots"][0], profile["selfhost_compiler_manifest"]):
        base.require(type(value) is str and "\0" not in value and "\\" not in value
            and Path(value).is_absolute() and ".." not in Path(value).parts
            and Path(value).as_posix() == value,
            "installed M3 profile requires canonical absolute local paths")
    args = [profile["python_executable"], *entry.WORKER_PREFIX,
            "--state-root", profile["state_root"],
            "--expected-worker-sha256", profile["worker_sha256"],
            "--expected-backend-sha256", profile["backend_sha256"],
            "--expected-catalog-sha256", profile["catalog_sha256"],
            "--artifact-root", profile["artifact_roots"][0],
            "--selfhost-compiler-manifest", profile["selfhost_compiler_manifest"],
            "--selfhost-compiler-sha256", profile["selfhost_compiler_sha256"],
            "--selfhost-module-profile", PROFILE, "--request-json-stdin"]
    entry.check_installed_m3_arguments(args[6:],
        manifest_path=profile["selfhost_compiler_manifest"], state_root=profile["state_root"],
        artifact_root=profile["artifact_roots"][0])
    return args


def discovery_argv(launcher):
    config = launcher["configuration"]
    selected = config["object_compiler"]
    base.require(config["mode"] == "worker" and selected["profile"] == PROFILE
        and digest(selected["manifest_identity"]["sha256"]),
        "installed M3 discovery needs its separate prepared Worker selection")
    args = [launcher["path"], *entry.WORKER_PREFIX, "--installation-manifest",
            "--selfhost-compiler-manifest", selected["manifest_path"],
            "--selfhost-compiler-sha256", selected["manifest_identity"]["sha256"],
            "--selfhost-module-profile", PROFILE]
    entry.check_installed_m3_arguments(args[6:], manifest_path=selected["manifest_path"],
        state_root=config["state_root"], artifact_root=config["artifact_root"])
    return args


def bind_support_processes(observations, launchers, output, helper):
    """Bind the actual installed discovery; no consumer or lease is selected."""
    base.require(set(launchers) == {"worker"}
        and all(row["mode"] == "worker" for _, row, _ in observations),
        "installed M3 object qualification cannot acquire a consumer")
    rows = [(row, streams) for _, row, streams in observations
            if "--installation-manifest" in row["argv"]]
    base.require(len(rows) == 1, "one original installed M3 discovery is required")
    row, streams = rows[0]
    base.require(type(row["returncode"]) is int and row["returncode"] == 0
        and row["argv"] == discovery_argv(launchers["worker"])
        and streams["stdin"] == b""
        and streams["stdout"] == base.capture(Path(output) / "installation.stdout.json")[0],
        "installed M3 discovery lost its original exit, argv or raw output")
    return {"discovery_processes": 1, "consumer_processes": 0, "consumer_protocol_messages": 0}


def operator_pins(pins, binding):
    fields = {"worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
    base.require(type(pins) is dict and set(pins) == fields and all(digest(v) for v in pins.values())
        and pins["native_helpers_sha256"] == binding["native_helpers_identity"]["sha256"],
        "installed M3 discovery did not return its exact internal four-helper identity")
    return {name: pins[name] for name in ("worker_sha256", "backend_sha256", "catalog_sha256")} | {
        "selfhost_module_native_helpers_sha256": pins["native_helpers_sha256"]}


def selected_profile(session, binding, contract, compiler_manifest):
    """Project issued discovery; two compatibility members must be one identity."""
    manifest = session.manifest
    compiler = session.read_json(manifest["profile_manifests"]["compiler"])
    backend = session.read_json(manifest["profile_manifests"]["backend"])
    registry = session.read_json(manifest["resources"]["language_registry"])
    identity, producer = binding["installed_identity"], compiler.get("producer")
    schemas = ["hepta.hia.program.v8", "hepta.hia.program.v9"]
    base.require(type(identity) is dict and identity.get("schema") == preparation.MANIFEST_SCHEMA
        and identity.get("profile") == PROFILE and same(identity.get("scope"), contract["scope"])
        and identity.get("manifest_sha256") == binding["manifest_identity"]["sha256"]
        and same(identity.get("source"), binding["source"])
        and type(producer) is dict and compiler.get("backend") == "hia-selfhost"
        and same(producer, backend.get("producer"))
        and same(producer.get("installed_m3_native_core"), identity)
        and same(producer.get("native_core_installation"), identity)
        and "module_installation" not in producer,
        "issued M3 producer changed its separate installed identity or inherited an old source profile")
    expected_compiler = {
        "compiler_manifest_sha256": binding["compiler_manifest_identity"]["sha256"],
        "compiler_executable_sha256": compiler_manifest["executable_sha256"],
        "compiler_source_sha256": compiler_manifest["source_sha256"],
        "compiler_cold_report_sha256": compiler_manifest["cold_report_sha256"],
        "compiler_provenance": {name: compiler_manifest[name]
            for name in ("compiler_sha256", "frontend_sha256", "packer_sha256")},
    }
    base.require(all(same(producer.get(key), value) for key, value in expected_compiler.items())
        and producer.get("whole_worker_self_hosted") is False
        and producer.get("compiler_cold_report_sha256") is None
        and backend.get("output_kinds") == ["object"] and backend.get("codegen_kinds") == ["canonical"]
        and backend.get("core_schemas") == schemas and backend.get("native_core_admission") is True
        and backend.get("primitive_core_declaration_and_body_policy_owner") == "HIA"
        and backend.get("hosted_primitive_core_declaration_and_body_policy") is False
        and same(backend.get("hosted_boundaries"), contract["scope"]["hosted_boundaries"])
        and all(backend.get(name) is False for name in ("evaluate_supported", "adopt_supported",
            "rollback_supported", "slot_status_supported", "slot_invocation_supported")),
        "installed M3 discovery changed its actual compiler, Core owner, or object-only boundary")
    selected = manifest.get("selected_capabilities")
    base.require(type(selected) is dict and selected.get("schema") == registry["capability_layers"]["schema"]
        and selected.get("registry_sha256") == registry["registry_sha256"],
        "installed M3 capabilities lost the source-owned registry")
    domains = identity["domains"]
    frontend, target, produced = selected["frontend"], selected["backend"], selected["compiler"]
    base.require(frontend.get("source_formats") == domains["source_formats"]
        and frontend.get("core_schemas") == schemas and frontend.get("assembly_core_schemas") == schemas
        and frontend.get("native_assembly_core_selected") is True
        and frontend.get("native_assembly_renderer_selected") is True
        and frontend.get("assembly_parser_owner") == frontend.get("assembly_renderer_owner") == "hia-native"
        and produced.get("backend") == "hia-selfhost" and produced.get("core_schemas") == schemas
        and same(produced.get("producer"), producer)
        and target.get("target") == compiler_manifest["target"]
        and target.get("core_schemas") == schemas and target.get("output_kinds") == ["object"]
        and target.get("machine_plan_schemas") == [] and target.get("machine_plan_target") is None
        and target.get("universal_refinement_proved") is False,
        "installed M3 projected a different frontend, compiler or machine-plan domain")
    execution, proof = selected["execution"], selected["proof"]
    base.require(execution.get("selected_profile_permits_target_execution") is False
        and execution.get("execution_authority_granted") is False
        and execution.get("whole_native_delivery_qualified") is False
        and produced.get("whole_worker_self_hosted") is False
        and proof["validation"]["declaration"]["canonical_core_to_machine_refinement"] == "unsupported"
        and proof["validation"]["declaration"]["independent_native_refinement"].get("available") is False
        and proof["validation"]["declaration"]["sample_tests_are_proofs"] is False,
        "installed M3 discovery changed its proof or execution qualification")
    return {"compiler": compiler, "backend": backend, "producer": producer,
            "capabilities": copy.deepcopy(selected), "domains": copy.deepcopy(domains)}


def compiler_stdin_originals(session, receipt, checked, pins, original_call, output, label):
    """Read the issued pre-launch originals before comparing any derived wire."""
    capture = receipt.get("capture")
    base.require(type(capture) is dict and type(capture.get("stdin_original")) is dict,
                 "actual compiler capture omitted its pre-launch stdin original")
    record_raw = session.read(capture["stdin_original"])
    record = base.document(record_raw)
    fields = {"schema", "invocation", "request_id", "tool", "owner", "installation",
              "core_sha256", "input_sha256", *COMPILER_FIELDS, "stdin_bytes", "stdin_sha256",
              "retained_before_launch", "execution_observed", "request", "stdin"}
    base.require(type(record) is dict and set(record) == fields
        and record["schema"] == "hepta.hia.compiler-stdin-custody.v1"
        and record["retained_before_launch"] is True and record["execution_observed"] is False
        and same(record["installation"], pins)
        and record["core_sha256"] == checked.sha256 and record["input_sha256"] == checked.input_sha256
        and all(same(record[name], receipt.get(name)) for name in COMPILER_FIELDS),
        "compiler stdin original lost its source, subject or installation binding")
    raw, request_raw = session.read(record["stdin"]), session.read(record["request"])
    request = base.document(request_raw)
    expected_request = {"tool": original_call["tool"], "arguments": original_call["arguments"],
                        "current_v9_module_backend": pins["backend_sha256"]}
    from hepta.hia_agent_store import wire
    base.require(same(request, expected_request) and request_raw == wire(expected_request)
        and record["request_id"] == "r-" + base.sha256(request_raw)
        and record["tool"] == original_call["tool"] in {"hia_emit", "hia_verify"}
        and (record["tool"] != "hia_verify" or "encoding_check" in request["arguments"].get("claims", [])),
        "compiler stdin belongs to another actual emit or encoding-check request")
    base.require(type(record["stdin_bytes"]) is int and 0 < record["stdin_bytes"] == len(raw) <= 8 << 20
        and type(capture.get("stdin_bytes")) is int and capture["stdin_bytes"] == len(raw)
        and type(capture.get("stdin_written_bytes")) is int and capture["stdin_written_bytes"] == len(raw)
        and record["stdin_sha256"] == capture.get("stdin_sha256")
            == receipt.get("compiler_wire_sha256") == base.sha256(raw),
        "retained original stdin differs from the actual compiler write")
    owner, observed = record["owner"], capture.get("stdin_owner")
    base.require(type(owner) is dict and set(owner) == {"pid", "parent_pid", "thread_id", "created_ns"}
        and all(type(value) is int and value >= 0 for value in owner.values())
        and owner["pid"] > 0 and owner["thread_id"] > 0
        and type(record["invocation"]) is str and len(record["invocation"]) == 32
        and all(c in "0123456789abcdef" for c in record["invocation"])
        and type(observed) is dict and set(observed) == {"compiler_pid", "parent_pid", "invocation"}
        and type(observed["compiler_pid"]) is int and observed["compiler_pid"] > 0
        and type(observed["parent_pid"]) is int and observed["parent_pid"] == owner["pid"]
        and observed["invocation"] == record["invocation"],
        "compiler stdin original lost its actual parent/child ownership")
    # This comparison is an independent expected value, never a replacement for
    # the three original artifacts read above.
    document = checked.as_dict()
    exports = document.get("exports", sorted(checked.scalar_entrypoints))
    expected_wire = wire({**document, "exports": exports})
    base.require(raw == expected_wire, "actual compiler stdin differs from the complete selected Core")
    folder = Path(output) / (label + "-compiler-stdin")
    folder.mkdir(mode=0o700)
    for name, contents in (("custody.original.json", record_raw), ("stdin.original.bin", raw),
                           ("request.original.json", request_raw)):
        base.write_new(folder / name, contents)
    return {"record_reference": capture["stdin_original"], "record": record,
            "stdin_reference": record["stdin"], "request_reference": record["request"],
            "original_files": {name: preparation.capture_copy(folder / name)[1] for name in
                ("custody.original.json", "stdin.original.bin", "request.original.json")},
            "original_call": copy.deepcopy(original_call), "actual_owner_join_pending": True,
            "reconstructed_bytes_used_as_original": False}


def native_core_observations(session, admitted, built, encoded, checked, identity):
    from hepta.hia_module_core_observation import matches_core_observation
    evidence_raw = session.read(admitted["checks"][0]["evidence_artifact"])
    evidence = base.document(evidence_raw)
    base.require(evidence.get("core_admission_owner") == "HIA"
        and evidence.get("core_sha256") == checked.sha256
        and evidence.get("input_sha256") == checked.input_sha256
        and evidence.get("canonical_bytes") == str(len(checked.canonical_bytes)),
        "installed MCP verification lacks its actual complete primitive Core")
    values = [evidence.get("module_native_core_admission")]
    for record in (built["native_build"]["producer_receipt"], encoded["native_build"]["producer_receipt"]):
        base.require(same(record.get("installed_m3_native_core"), identity),
                     "native compilation belongs to another installed M3 selection")
        values.append(record.get("native_core_admission"))
    base.require(all(matches_core_observation(value, checked, identity) for value in values),
                 "installed M3 Core observation is missing, stale or outside its actual subject")
    base.require((values[1]["observation_scope"], values[1]["invocation"])
        != (values[2]["observation_scope"], values[2]["invocation"]),
        "encoding rederivation reused an old native Core observation")
    return {"verification_evidence": evidence, "emission": values[1], "encoding": values[2],
            "retained_replay_is_new_native_execution": False}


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
        "installed M3 original owner lacks full durable untruncated terminal logs")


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
        selection = row.get("installed_m3_selection")
        base.require(type(selection) is dict
            and same(selection.get("identity"), launchers["worker"]["configuration"]["object_compiler"]["installed_identity"])
            and selection.get("selector_admitted_before_worker") is True
            and selection.get("selector_rechecked_after_worker") is True
            and selection.get("original_source_records_rewritten") is False
            and selection.get("original_physical_custody_restored") is False,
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
            and worker.get("native_helpers_sha256") == profile["selfhost_module_native_helpers_sha256"]
            and streams["stderr"] == b"",
            "installed M3 stdout changed JSON literal types or its four-helper pin")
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


def join_compiler_owners(subjects, epochs):
    """Connect compiler-parent observations to original installed Worker PIDs."""
    workers = [row for epoch in epochs for row in epoch["workers"]]
    for subject in subjects.values():
        for label in ("emission_stdin", "encoding_stdin"):
            retained = subject[label]
            record, call = retained["record"], retained["original_call"]
            matching = [row for row in workers if row["epoch"] == "original"
                and row["request"]["tool"] == call["tool"]
                and same(row["request"]["arguments"], call["arguments"])
                and row["actual_entry_pid"] == record["owner"]["pid"]]
            base.require(len(matching) == 1,
                         "compiler stdin parent cannot be joined to one actual installed Worker")
            owner = matching[0]
            retained.update(actual_owner_join_pending=False, actual_owner_join={
                "job_id": owner["owner"]["id"], "epoch": owner["epoch"],
                "entry_pid": owner["actual_entry_pid"],
                "worker_request_sha256": owner["request_sha256"],
                "terminal_publication_confirmed": owner["terminal"]["terminal_publication_confirmed"],
                "original_process_request_sha256":
                    owner["originals"]["process-request.original.json"]["sha256"]})


class Qualification:
    def __init__(self, args):
        base.require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True
            and not sys.flags.optimize, "installed M3 controller requires unoptimized Python -I -B")
        base.require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and args.profile == PROFILE, "explicit Linux x86_64 installed M3 profile required")
        self.args = args
        self.runtime, self.runtime_source, self.hepta = (
            path.resolve(strict=True) for path in (args.runtime, args.runtime_source, args.hepta))
        base.require(Path(__file__).resolve(strict=True)
            == self.runtime_source / "deploy/qualify_hia_installed_m3_mcp.py",
            "installed M3 qualifier must be the exact selected Runtime source")
        self.helper = pair.load_module("installed_m3_original_runtime_helper",
            self.runtime_source / "tests/hia_native_helper_mcp_integration.py")
        workspace, self.args = installed.qualification_workspace(args, os.environ, self.helper)
        self.output = args.output.absolute()
        base.require(self.output.is_relative_to(workspace) and self.output.resolve() == self.output,
                     "installed M3 evidence needs a fresh canonical selected workspace")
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
            "checks": {}, "subjects": {}, "transport_sessions": [], "owner_observations": {},
            "environment_profile": args.environment_profile,
            "environment_observation": {key: os.environ.get(key) for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")},
            "scope": {"selected_profile": PROFILE, "qualification_inherited": False,
                "old_four_profile_union_extended": False, "primitive_v8_qualification_inherited": False,
                "installed_M3_MCP_verified": False, "generated_object_invocations": 0,
                "fresh_replay_is_new_codegen": False, "fresh_replay_repeats_solver": False,
                "original_source_records_rewritten": False, "original_physical_custody_restored": False,
                "installed_cold_rebuild_verified": False, "compiler_f0_external_ABI_qualified": False,
                "whole_worker_native": False, "universal_machine_refinement_proved": False,
                "default_selected": False, "production_activated": False},
            "budgets": {"worker_seconds": WORKER_SECONDS, "worker_memory_bytes": 1073741824,
                "transport_seconds": TRANSPORT_SECONDS, "response_seconds": RESPONSE_SECONDS,
                "per_context_wall_ms": CONTEXT_WALL_MS, "per_context_native_wall_ms": 10000,
                "per_context_memory_bytes": 536870912, "portable_prepare_seconds": 120}}
        self.journal = (self.output / "calls.jsonl").open("xb")
        self.environment = self.helper.clean_environment()
        self.environment["PYTHONDONTWRITEBYTECODE"] = "1"
        self.ssh = self.transport = self.client = self.active_config = None
        self.calls, self.epochs, self.cleanup_errors = [], [], []
        self.complete, self.seen_observations = False, set()
        self.save()

    def save(self):
        self.report["elapsed_ns"] = str(time.monotonic_ns() - self.started)
        self.report["calls"] = self.calls
        if self.client is not None:
            self.report["original_tool_client_records"] = self.client.records
        # Keep every value and each original durable snapshot. Only JSON
        # whitespace changes; the whole-report capture bound is unchanged.
        with (self.output / "report.json").open("w", encoding="utf-8") as stream:
            json.dump(self.report, stream, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

    def check_sources(self):
        base.require(same([self.helper.source_import_inventory(root)
                          for root in (self.hepta, self.runtime_source)], self.report["controller_source_imports"]),
                     "installed M3 controller source oracle changed")

    def open(self, config, filename):
        self.check_sources()
        base.require(self.transport is None, "an installed M3 controller is already active")
        path = self.output / filename
        base.write_json(path, config)
        worker_argv(config["hia_worker"])
        self.active_config = copy.deepcopy(config)
        from tools.hia_agent_native_transport import MCPStdio
        self.transport = MCPStdio(
            [str(self.runtime), "mcp", "--path", str(self.output), "--runtime-config", str(path)],
            cwd=self.cwd, env=self.ssh.env, timeout=TRANSPORT_SECONDS)

    def close(self):
        if self.transport is None:
            return
        active = self.transport
        row = {"initialize": active.initialized, "protocol": active.protocol_records,
               "stderr": active.stderr(), "pid": active.process.pid,
               "controller_state": self.active_config["state_dir"]}
        self.report["transport_sessions"].append(row)
        try:
            active.close()
        finally:
            row["returncode"] = active.process.poll()
            self.transport = None
            self.save()
        base.require(row["returncode"] == 0, "actual installed M3 controller did not exit normally")

    def call(self, tool, arguments):
        self.check_sources()
        original = copy.deepcopy(arguments)
        profile = copy.deepcopy(self.active_config["hia_worker"])
        response = self.transport.call(tool, arguments)
        self.check_sources()
        self.calls.append({"tool": tool, "arguments": original, "response": copy.deepcopy(response),
            "profile": profile, "profile_sha256": base.sha256(self.helper.encoded(profile)),
            "controller_state": self.active_config["state_dir"]})
        self.save()
        return response

    def keep(self, label, call):
        retained = self.helper.retain_selected_worker_report(self.transport, self.active_config, call,
            self.pins, self.output, self.journal, directory_name="owner-" + label)
        self.report["owner_observations"][label] = retained
        self.save()
        return retained

    def capture_source(self, session, label, raw):
        base.require(type(raw) is bytes and 0 < len(raw) <= 8 << 20,
                     "complete Core capture exceeds its unchanged path-artifact bound")
        path = self.inputs / (label + ".json")
        base.write_new(path, raw)
        base.require(base.capture(path, maximum=8 << 20)[0] == raw, "original Core input changed")
        reference = self.client.result("hia_artifact", session.arguments(context=False,
            artifact_profile=session.profiles["artifact"], source={"kind": "path", "path": str(path),
                "expected_sha256": base.sha256(raw), "max_bytes": 8 << 20}))["artifact"]
        self.keep(label + "-source-capture", copy.deepcopy(self.client.records[-1]))
        base.require(reference["sha256"] == base.sha256(raw)
            and base.capture(path, maximum=8 << 20)[0] == raw,
            "original path capture lost complete Core bytes")
        return reference


    def admit_sources(self):
        exact_source_pair()
        self.source_before = {
            "runtime": base.source_snapshot(self.runtime_source, self.args.expected_runtime_source),
            "hepta": base.source_snapshot(self.hepta, pair.HEPTA_SOURCE)}
        base.require(self.source_before["hepta"]["tree"] == pair.HEPTA_TREE,
                     "installed M3 source must be the exact current tracked release pair")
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
        module_ci = pair.load_module("installed_m3_same_job_module_consumer",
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
        self.prepared = preparation.prepare(self.hepta, self.output / "composition",
            sources=self.source_before["hepta"], installed_files=self.installed_files,
            module_manifest=self.module_manifest, module_manifest_sha256=self.args.module_manifest_sha256,
            helper_manifests=self.helpers, compiler=self.compiler, cold_report=self.cold_path,
            deadline=time.monotonic() + 120)
        self.report["preparation"] = self.prepared
        self.binding = self.prepared["object_compiler"]
        self.native_root = Path(self.prepared["native_root"])
        self.native_files = self.prepared["native_files"]
        self.compiler_manifest = base.document(base.capture(Path(self.binding["compiler_manifest_path"]))[0])
        self.portable_manifest = base.document(base.capture(Path(self.binding["manifest_path"]))[0])
        self.contract = preparation.source_api(self.hepta, self.source_before["hepta"])[1]
        self.components = {}
        for role, component in self.portable_manifest["components"].items():
            raw = base.capture(self.native_root / component["manifest_path"])[0]
            value = base.document(raw)
            self.components[role] = {**value, "manifest_sha256": base.sha256(raw)}
        self.state_root = self.private / "worker-state"
        config = {"schema": entry.SCHEMA, "mode": "worker", "installed_root": str(self.installed_root),
            "native_root": str(self.native_root), "cwd": str(self.cwd), "observation_root": str(self.observations),
            "installed_files": self.installed_files, "native_files": self.native_files,
            "forbidden_source_roots": [str(self.hepta), str(self.runtime_source),
                str(self.args.installation_report.parent / "source-export"),
                str(self.args.installation_report.parent / "sdist-export")],
            "bundle": self.binding["native_helpers_path"],
            "bundle_sha256": self.binding["native_helpers_identity"]["sha256"],
            "state_root": str(self.state_root), "artifact_root": str(self.inputs),
            "object_compiler": self.binding}
        self.launchers = {"worker": installed.make_launcher(
            self.private / "installed-m3-worker", config, sys.executable)}
        self.report["launchers"] = self.launchers
        observed = subprocess.run(discovery_argv(self.launchers["worker"]), cwd=self.cwd,
            env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=RESPONSE_SECONDS)
        base.write_new(self.output / "installation.stdout.json", observed.stdout)
        base.write_new(self.output / "installation.stderr.log", observed.stderr)
        base.require(type(observed.returncode) is int and observed.returncode == 0 and observed.stderr == b"",
                     "actual installed M3 discovery failed")
        self.pins = base.document(observed.stdout)
        self.operator_pins = operator_pins(self.pins, self.binding)
        base.require(all(self.pins[name] == self.wheel["discovery"]["installation"][name]
                         for name in ("worker_sha256", "catalog_sha256"))
            and self.pins["catalog_sha256"] == pair.CATALOG_SHA256
            and self.pins["backend_sha256"] != self.wheel["discovery"]["installation"]["backend_sha256"],
            "new installed producer lost source agreement or its separate backend identity")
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
        catalog = pair.load_module("installed_m3_original_catalog", self.runtime_source / "deploy/hia_mcp_catalog.py")
        catalog.verify_native(listing)
        base.require(same(base.document(base.capture(
            self.runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json")[0]), catalog.freeze())
            and len(catalog.TOOL_NAMES) == 12, "unchanged original HIA twelve-tool contract differs")
        from tools.hia_agent_native_qualification import ToolClient, Session
        self.Session = Session
        self.client = ToolClient(self.call, catalog_path=self.hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            journal=lambda event: self.helper.record(self.journal, event))
        session = self.Session(self.client, prefix="installed-m3-discovery/" + self.args.expected_runtime_source[:12])
        base.require(same(session.manifest["installation"], self.pins),
                     "ordinary MCP discovery changed the actual installed identity")
        self.selected = selected_profile(session, self.binding, self.contract, self.compiler_manifest)
        self.report["selected_profile"] = self.selected
        self.helper.validate_native_assembly_discovery(session.manifest,
            self.components["assembly-core"], self.components["assembly-renderer"])
        self.report["checks"]["actual_twelve_tools_and_separate_installed_profile"] = True
        self.save()

    def frontend_scene(self):
        from tools.hia_agent_native_qualification import exhaustive_u8_workload, add_assembly_v2
        from hepta.hia_agent_assembly import assemble_program_with_map, render_assembly
        from hepta.hia_program import verify_program
        base.require(all(name not in os.environ for name in (
            self.helper.NATIVE_ASSEMBLY_SELECTOR, self.helper.NATIVE_ASSEMBLY_RENDERER_SELECTOR)),
            "independent controller syntax oracle cannot select installed native images")
        session = self.Session(self.client, prefix="installed-m3-native-v2/" + pair.HEPTA_SOURCE[:12])
        session.freeze(exhaustive_u8_workload())
        source = add_assembly_v2(optimized=True)
        reference = session.artifact(source)
        checked, mapping = assemble_program_with_map(source, source_name=reference["uri"])
        result = self.client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "hia-asm.v2", "source": reference}))
        core = session.read(result["candidate"])
        base.require(core == checked.canonical_bytes and result.get("core_admitted") is True
            and result.get("adopted") is False, "installed native v2 changed complete canonical Core")
        details = session.read_json(result["diagnostics"])
        index = session.read_json(details["source_map"])
        mapped = self.helper.validate_native_assembly_positions(index,
            [session.read_json(item) for item in index["pages"]], mapping)
        base.write_new(self.output / "native-v2-input.hia", source.encode())
        base.write_new(self.output / "native-v2-canonical-core.json", core)
        self.report["native_assembly"] = {"source": reference, "candidate": result["candidate"],
            "source_map": details["source_map"], "positions": mapped, "core_sha256": base.sha256(core)}
        self.report["checks"]["native_v2_canonical_core_and_complete_original_positions"] = True
        described = self.client.result("hia_describe", {"section": "examples"})
        examples = [(ref, session.read_json(ref)) for ref in described["resources"]]
        examples = [(ref, value) for ref, value in examples
                    if type(value) is dict and value.get("schema") == "hepta.hia.agent.examples.v1"]
        base.require(len(examples) == 1, "installed native renderer omitted its original example")
        reference, document = examples[0]
        program = verify_program(document["core"])
        self.report["native_renderer_example"] = {"resource": reference,
            **self.helper.validate_native_assembly_rendered_example(document,
                expected_core=program.canonical_bytes, expected_text=render_assembly(program))}
        self.report["checks"]["native_renderer_example_roundtrip"] = True
        self.save()


    def emit_subject(self, label, checked, workload, source_observation):
        session = self.Session(self.client, prefix="installed-m3/" + label + "/" + pair.HEPTA_SOURCE[:12])
        base.require(same(session.manifest["installation"], self.pins)
            and same(selected_profile(session, self.binding, self.contract, self.compiler_manifest), self.selected),
            "complete subject changed installed M3 discovery")
        document = checked.as_dict()
        base.require(document["schema"] == "hepta.hia.program.v9" and checked.structured_bytes is None,
                     "actual installed subject must retain complete primitive v9 Core")
        core = checked.canonical_bytes
        exports = document.get("exports", sorted(checked.scalar_entrypoints))
        observed = {"source": source_observation, "canonical_core_sha256": checked.sha256,
            "canonical_core_bytes": len(core), "exports": exports,
            "explicit_exports_in_original_input": "exports" in document,
            "expected_object": self.expected_objects[label], "generated_object_invocations": 0}
        self.report["subjects"][label] = observed
        session.freeze(workload)
        source = self.capture_source(session, label, core)
        imported = self.client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": source}))
        self.keep(label + "-import", copy.deepcopy(self.client.records[-1]))
        candidate = imported["candidate"]
        base.require(imported.get("core_admitted") is True and imported.get("adopted") is False
            and candidate["sha256"] == checked.sha256,
            "installed Worker did not admit and retain the complete original Core")
        admitted = session.verify(candidate)
        base.require(len(admitted["checks"]) == 1 and admitted["checks"][0]["claim"] == "core_admission"
            and admitted["checks"][0]["status"] == "proved", "actual whole Core admission did not complete")
        self.keep(label + "-core-admission", copy.deepcopy(self.client.records[-1]))
        arguments = session.arguments(candidate=candidate, backend_profile=session.backend,
            output_kind="object", codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
            verification_receipts=[admitted["verification_receipt"]])
        response = self.client.call("hia_emit", arguments)
        emission_call = copy.deepcopy(self.client.records[-1])
        emitted = response["result"]
        first_owner = self.keep(label + "-emission-original", emission_call)
        encoded = session.encoding(candidate, emitted)
        encoding_call = copy.deepcopy(self.client.records[-1])
        self.keep(label + "-encoding", encoding_call)
        base.require(len(encoded["checks"]) == 1 and encoded["checks"][0]["claim"] == "encoding_check"
            and encoded["checks"][0]["status"] == "proved", "complete installed encoding rederivation failed")
        # Retain both original calls before any later read changes client.records.
        # These are pending custody inputs, never completed qualification flags.
        return {"session": session, "checked": checked, "core_bytes": core, "candidate": candidate,
            "artifact": source, "admitted": admitted, "arguments": arguments, "response": response,
            "emitted": emitted, "first_owner": first_owner, "encoded": encoded,
            "_pending_custody": {"imported": imported, "emission_call": emission_call,
                                 "encoding_call": encoding_call}}

    def retain_subject(self, label, subject):
        """Read every original after this same context's semantic controls.

        No context is renewed. The original public page reads, all per-call
        source checks, both compiler stdin originals and every comparison remain.
        The subject is not custody-complete until this entire method returns.
        """
        session, checked = subject["session"], subject["checked"]
        core, candidate, source = subject["core_bytes"], subject["candidate"], subject["artifact"]
        admitted, emitted = subject["admitted"], subject["emitted"]
        encoded, first_owner = subject["encoded"], subject["first_owner"]
        pending = subject["_pending_custody"]
        imported = pending["imported"]
        emission_call, encoding_call = pending["emission_call"], pending["encoding_call"]
        document = checked.as_dict()
        exports = document.get("exports", sorted(checked.scalar_entrypoints))
        observed = self.report["subjects"][label]
        base.require(imported.get("core_admitted") is True and imported.get("adopted") is False
            and candidate["sha256"] == checked.sha256 and session.read(candidate) == core,
            "installed Worker did not admit and retain the complete original Core")
        build_raw, data = session.read(emitted["build_receipt"]), session.read(emitted["native_artifact"])
        built = base.document(build_raw)
        receipt = built["native_build"]["producer_receipt"]
        expected = self.expected_objects[label]
        base.require(built.get("output_kind") == "object" and emitted.get("codegen_backend") == "hia-selfhost"
            and all(emitted.get(name) is False for name in
                ("llvm_codegen_used", "external_assembler_used", "linker_used", "native_execution_observed", "adopted"))
            and same(built.get("candidate"), candidate)
            and built.get("core_sha256") == built["native_build"]["core_sha256"] == receipt["core_sha256"]
                == checked.sha256 == base.sha256(core)
            and same(receipt.get("exports"), exports)
            and same(receipt.get("installed_m3_native_core"), self.binding["installed_identity"])
            and receipt["capture"].get("execution") == "sealed-memfd-exec"
            and receipt["capture"].get("leader_reaped") is True
            and type(receipt["capture"].get("returncode")) is int and receipt["capture"]["returncode"] == 0
            and type(receipt.get("artifact_bytes")) is int and len(data) == receipt["artifact_bytes"] == expected["bytes"]
            and base.sha256(data) == emitted["native_artifact"]["sha256"] == receipt["artifact_sha256"]
                == expected["sha256"],
            "installed complete subject lacks its actual sealed M3 object and original source-bound receipt")
        base.require(session.read(built["object_artifact"]) == data,
                     "retained original build object differs from the public emitted object")
        base.write_new(self.output / (label + ".o"), data, 0o400)
        base.write_new(self.output / (label + "-build-receipt.original.json"), build_raw)
        observed.update(candidate=candidate, source_artifact=source, original_core_bytes_retained=True,
            admission=admitted, emission=emitted, build_receipt=built, original_owner_id=first_owner["owner"]["id"],
            object_bytes=len(data), object_sha256=base.sha256(data))
        observed["emission_stdin"] = compiler_stdin_originals(session, receipt, checked, self.pins,
            emission_call, self.output, label + "-emission")
        evidence_raw = session.read(encoded["checks"][0]["evidence_artifact"])
        evidence = base.document(evidence_raw)
        repeated = evidence["native_build"]["producer_receipt"]
        base.require(evidence.get("method") == "complete_native_rederivation"
            and evidence.get("bytes_equal") is True and evidence.get("object_identity_equal") is True
            and repeated.get("core_sha256") == checked.sha256
            and repeated.get("artifact_sha256") == expected["sha256"]
            and same(repeated.get("installed_m3_native_core"), self.binding["installed_identity"]),
            "encoding did not rederive the entire original installed object")
        base.write_new(self.output / (label + "-encoding-evidence.original.json"), evidence_raw)
        observed["encoding_stdin"] = compiler_stdin_originals(session, repeated, checked, self.pins,
            encoding_call, self.output, label + "-encoding")
        base.require(observed["emission_stdin"]["record"]["invocation"]
                     != observed["encoding_stdin"]["record"]["invocation"],
                     "encoding reused the original compiler invocation")
        observed["encoding"] = {"result": encoded, "evidence": evidence}
        observed["native_core_observations"] = native_core_observations(
            session, admitted, built, evidence, checked, self.binding["installed_identity"])
        self.report["checks"][label + "_complete_Core_object_encoding_and_original_stdin"] = True
        self.report["checks"][label + "_actual_HIA_Core_verification_emission_encoding"] = True
        self.save()
        subject.update(build_raw=build_raw, built=built, object_bytes=data)
        del subject["_pending_custody"]


    def refuse_word(self, word):
        session, arguments = word["session"], word["arguments"]
        rejected = {}
        def reject(label, tool, request, code):
            response = self.client.call(tool, request, expected_status="rejected")
            base.require(response.get("error", {}).get("code") == code,
                         "installed object refusal changed its actual boundary: " + label)
            self.keep(label + "-refusal", copy.deepcopy(self.client.records[-1]))
            rejected[label] = response
            return response
        request = copy.deepcopy(arguments)
        request.update(request_key=session.key("shared-refusal"), output_kind="shared")
        reject("shared", "hia_emit", request, "E_HIA_SELFHOST_PROFILE")
        reject("unissued-backend", "hia_describe",
               {"section": "backend", "backend_profile": "hia.unissued-installed-m3-backend.v1"}, "E_HIA_PROFILE")
        request = copy.deepcopy(arguments)
        request["request_key"], request["backend_profile"]["sha256"] = session.key("stale-backend"), "0" * 64
        reject("stale-backend", "hia_emit", request, "E_HIA_PROFILE_STALE")
        plan = session.artifact({"schema": "hepta.hia.agent.machine-plan.v1",
                                "core_sha256": word["candidate"]["sha256"], "block_order": {}})
        reject("machine-plan", "hia_verify", session.arguments(candidate=word["candidate"],
            base_program=None, validation_profile=session.profiles["validation"],
            subject={"kind": "agent_machine_plan", "backend_profile": session.profiles["backend"],
                     "plan_profile": session.profiles["plan"], "plan": plan},
            claims=["lowering_refinement"]), "E_HIA_SELFHOST_PROFILE")
        reject("object-execution", "hia_evaluate", session.arguments(
            baseline_artifact=word["emitted"]["native_artifact"],
            candidate_artifact=word["emitted"]["native_artifact"],
            build_receipt=word["emitted"]["build_receipt"],
            verification_receipts=[word["admitted"]["verification_receipt"], word["encoded"]["verification_receipt"]]),
            "E_HIA_MODULE_V9_PROFILE")
        controls = {
            "hia_slot_status": session.arguments(context=False, target_slot="installed-m3-object-only"),
            "hia_rollback": session.arguments(target_slot="installed-m3-object-only",
                expected_current={"generation": "0", "epoch": "0"}, retained_generation="0", reason="object-only control"),
            "hia_adopt": session.arguments(target_slot="installed-m3-object-only",
                expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=word["emitted"]["native_artifact"],
                evaluation_receipt=word["admitted"]["verification_receipt"],
                verification_receipts=[word["admitted"]["verification_receipt"]]),
        }
        for tool, request in controls.items():
            reject(tool + "-object-only", tool, request, "E_HIA_MODULE_V9_PROFILE")
        self.report["refusals"] = rejected
        self.report["checks"]["shared_unissued_stale_backend_plan_and_execution_refused"] = True
        self.report["checks"]["adoption_rollback_and_slot_access_refused_before_effects"] = True
        self.save()

    def subjects_scene(self):
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program import execute_program, verify_program
        from hepta.hia_agent_store import wire
        from tools.hia_word_memory_cases import owned_program, expected
        word = verify_program(owned_program())
        workload = {"schema": "hepta.hia.agent.workload.v1", "warmup_iterations": 0,
            "repetitions": 1, "cases": [{"function": mode + "_" + order,
                "arguments": [17, 1, 0x12345678, 8],
                "expected": {"status": "returned", "values": [expected(mode, order, 17, 1, 0x12345678, 8)]}}
                for mode in ("load", "store") for order in ("le", "be")]}
        self.subjects = {"word": self.emit_subject("word", word, workload, {
            "kind": "complete_owned_word_program", "author": "tools/hia_word_memory_cases.py",
            "author_sha256": self.source_before["hepta"]["files"]["tools/hia_word_memory_cases.py"]["sha256"],
            "operations": ["buffer.load.u64.le", "buffer.load.u64.be", "buffer.store.u64.le", "buffer.store.u64.be"],
            "workload_is_context_only": True, "generated_object_invocations": 0})}
        self.refuse_word(self.subjects["word"])
        self.retain_subject("word", self.subjects["word"])
        path = self.hepta / "examples/hia_bootstrap/selfhost.hepta"
        source = base.capture(path, maximum=8 << 20)[0]
        base.require(base.sha256(source)
                     == self.source_before["hepta"]["files"]["examples/hia_bootstrap/selfhost.hepta"]["sha256"],
                     "complete compiler source differs from this exact current Git tree")
        checked = assemble_program(source)
        document = checked.as_dict()
        counts = (len(document["functions"]),
            sum(len(fn["blocks"]) for fn in document["functions"]),
            sum(len(block["ops"]) for fn in document["functions"] for block in fn["blocks"]))
        base.require(counts == (126, 1520, 8057) and "exports" not in document
            and len(checked.canonical_bytes) == COMPLETE_CORE_BYTES and checked.sha256 == COMPLETE_CORE_SHA256
            and tuple(sorted(checked.scalar_entrypoints)) == COMPLETE_EXPORTS,
            "complete original compiler bodies, bytes or implicit scalar exports changed")
        context = execute_program(checked, "f66", [0])
        base.require(context.get("status") == "returned" and same(context.get("values"), [0])
            and type(context.get("steps")) is int and context["steps"] == 10,
            "complete compiler context-only VM oracle changed")
        workload = {"schema": "hepta.hia.agent.workload.v1", "warmup_iterations": 0,
            "repetitions": 1, "cases": [{"function": "f66", "arguments": [0],
                "expected": {"status": "returned", "values": context["values"]}}]}
        self.subjects["complete"] = self.emit_subject("complete", checked, workload, {
            "kind": "complete_original_selfhost_Core", "path": "examples/hia_bootstrap/selfhost.hepta",
            "source_sha256": base.sha256(source), "source_bytes": len(source),
            "functions": counts[0], "blocks": counts[1], "operations": counts[2],
            "all_original_function_bodies_retained": True, "context_helper": "f66",
            "context_helper_arguments": [0], "context_helper_VM_values": context["values"],
            "context_helper_VM_steps": context["steps"], "workload_is_context_only": True,
            "compiler_entry_f0_exported": False, "full_compiler_target_execution_claimed": False,
            "generated_object_invocations": 0})
        subject = self.subjects["complete"]
        session = subject["session"]
        borrowed = copy.deepcopy(document)
        borrowed["exports"] = ["f0"]
        base.require(same(borrowed["functions"], document["functions"]), "borrowed control changed a function body")
        raw = wire(borrowed)
        reference = self.capture_source(session, "complete-borrowed-export", raw)
        refused = self.client.call("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": reference}), expected_status="rejected")
        base.require(refused.get("error", {}).get("code") == "E_HIA_TYPE"
            and refused["error"].get("phase") == "core_verification"
            and refused["error"].get("message") == "E_HIA_TYPE: public exports cannot carry resource descriptors"
            and "result" not in refused, "complete f0 was not refused at the original Core import boundary")
        self.keep("complete-borrowed-export-refusal", copy.deepcopy(self.client.records[-1]))
        self.report["subjects"]["complete"]["borrowed_export_control"] = {
            "source_artifact": reference, "source_sha256": base.sha256(raw),
            "all_original_function_bodies_retained": True, "candidate_created": False,
            "core_admitted": False, "emit_attempted": False, "refusal": refused,
            "compiler_entry_f0_external_ABI_qualified": False}
        self.report["checks"]["complete_f0_resource_export_refused_by_original_Core"] = True
        self.retain_subject("complete", subject)
        self.report["checks"]["both_complete_original_subjects_use_path_capture"] = True
        self.save()


    def replay_subjects(self, original_ids, *, fresh):
        phase = "fresh-worker" if fresh else "controller-restart"
        for label, subject in self.subjects.items():
            response = self.client.call("hia_emit", subject["arguments"])
            call = copy.deepcopy(self.client.records[-1])
            base.require(same(response, subject["response"]), "installed replay changed original response: " + label)
            if not fresh:
                base.require(self.helper.job_ids(self.transport, self.journal) == original_ids,
                             "controller restart launched another original Worker")
            retained = self.keep(label + "-emission-" + phase, call)
            first = subject["first_owner"]
            base.require(same(retained["worker"], first["worker"])
                and retained["worker"]["request_sha256"] == first["worker"]["request_sha256"],
                "replay changed the complete original Worker report")
            base.require((retained["owner"]["id"] != first["owner"]["id"]) if fresh
                         else (retained["owner"]["id"] == first["owner"]["id"]),
                         "replay changed its required original/fresh owner relation")
            self.report["subjects"][label][phase.replace("-", "_")] = {
                "owner_id": retained["owner"]["id"], "original_owner_id": first["owner"]["id"],
                "exact_worker_receipt_equal": True, "exact_response_equal": True,
                "new_codegen_claimed": False}
            self.report["checks"][label + "_" + phase.replace("-", "_") + "_original_receipt"] = True
        if fresh:
            for label, subject in self.subjects.items():
                base.require(subject["session"].read(subject["emitted"]["build_receipt"]) == subject["build_raw"],
                             "fresh Worker changed original retained build receipt bytes")
                self.report["subjects"][label]["fresh_worker"]["retained_build_receipt_bytes_equal"] = True
        self.save()

    def wrong_pin_control(self):
        self.close()
        wrong = copy.deepcopy(self.config)
        correct = self.binding["manifest_identity"]["sha256"]
        wrong["hia_worker"]["selfhost_compiler_sha256"] = "0" * 64 if correct != "0" * 64 else "1" * 64
        self.open(wrong, "wrong-compiler-pin-config.json")
        request = {"section": "manifest"}
        response = self.call("hia_describe", request)
        base.require(response.get("status") == "unknown"
            and response.get("error", {}).get("retry_action") == "observe_original"
            and type(response.get("operation", {}).get("job_id")) is str,
            "wrong portable pin did not preserve the original UNKNOWN owner")
        ids = self.helper.job_ids(self.transport, self.journal)
        repeated = self.call("hia_describe", request)
        base.require(same(repeated.get("operation"), response["operation"])
            and repeated.get("status") == "unknown" and self.helper.job_ids(self.transport, self.journal) == ids,
            "wrong portable pin retry replaced the original owner")
        self.close()
        self.open(wrong, "wrong-compiler-pin-config-restarted.json")
        restarted = self.call("hia_describe", request)
        base.require(same(restarted.get("operation"), response["operation"])
            and restarted.get("status") == "unknown" and self.helper.job_ids(self.transport, self.journal) == ids,
            "wrong portable pin restart replaced the original owner")
        job = response["operation"]["job_id"]
        terminal = self.helper.generic_call(self.transport, "process_status",
            {"host": "loopback", "job_id": job}, self.journal)
        base.require(terminal.get("job_id") == job and terminal.get("state") == "failed"
            and type(terminal.get("exit_code")) is int and terminal["exit_code"] == 2
            and terminal.get("terminal_publication_confirmed") is True,
            "wrong portable pin lacks original failed terminal publication")
        retained = self.helper.retain_failed_worker_output(self.transport, job, self.output, self.journal,
            directory_name="wrong-portable-pin-original-worker")
        folder = self.output / "wrong-portable-pin-original-worker"
        stdout = base.capture(folder / retained["streams"]["stdout"]["path"])[0]
        stderr = base.capture(folder / retained["streams"]["stderr"]["path"])[0]
        base.require(retained.get("status") == "COMPLETE" and stdout == b""
            and b"installed M3 manifest differs from operator pin" in stderr,
            "wrong portable pin did not stop at the actual installed selection")
        self.report["wrong_portable_pin"] = {"response": response, "repeated": repeated,
            "after_restart": restarted, "owner_status": terminal, "capture": retained}
        self.report["checks"]["wrong_compiler_pin_unknown_preserves_original_owner"] = True
        self.close()
        self.open(self.config, "runtime-config-after-pin-control.json")
        self.save()

    def lifecycle_scene(self):
        original_ids = self.helper.job_ids(self.transport, self.journal)
        self.close()
        self.open(self.config, "runtime-config-restart.json")
        self.replay_subjects(original_ids, fresh=False)
        injected = copy.deepcopy(self.subjects["word"]["arguments"])
        injected["request_key"] = self.subjects["word"]["session"].key("public-profile-injection")
        injected["selfhost_module_profile"] = PROFILE
        self.check_sources()
        try:
            response = self.transport.rpc("tools/call", {"name": "hia_emit", "arguments": injected})
        except Exception as exc:
            records = self.transport.protocol_records
            base.require(records and same(records[-1]["request"]["params"],
                {"name": "hia_emit", "arguments": injected})
                and type(records[-1]["response"].get("error")) is dict,
                "public selection injection lacks an explicit original MCP error")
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
        # Each original owner has a full durable terminal above. Only now select
        # an independent controller/owner state; the actual Worker service stays.
        self.close()
        fresh = copy.deepcopy(self.config)
        fresh["state_dir"] = str(self.private / "fresh-controller-state")
        fresh["hosts"]["loopback"]["remote_state_dir"] = str(self.private / "fresh-owner-state")
        base.require(same(fresh["hia_worker"], self.config["hia_worker"]), "fresh replay changed Worker authority")
        self.open(fresh, "runtime-config-fresh-worker.json")
        self.replay_subjects(original_ids, fresh=True)
        fresh_calls = [call for call in self.calls if call["controller_state"] == fresh["state_dir"]]
        epoch, self.seen_observations = retain_epoch_origins(
            self.helper, self.custody, self.transport, fresh, self.output, self.journal,
            self.launchers, fresh_calls, epoch="fresh", excluded=self.seen_observations, discovery=False)
        self.epochs.append(epoch)
        self.report["fresh_controller_epoch"] = epoch
        join_compiler_owners(self.report["subjects"], self.epochs)
        self.report["checks"]["all_original_worker_streams_origins_and_terminal_owners"] = True
        self.report["checks"]["all_compiler_stdin_owners_join_actual_installed_worker"] = True
        self.save()


    def final_source_checks(self):
        after = {"runtime": base.source_snapshot(self.runtime_source, self.args.expected_runtime_source),
                 "hepta": base.source_snapshot(self.hepta, pair.HEPTA_SOURCE)}
        base.require(same(after, self.source_before), "installed M3 qualification changed its complete source pair")
        base.write_json(self.output / "sources-after.json", after)
        self.report["sources_after"] = {name: {key: value[key] for key in ("commit", "tree")}
                                        for name, value in after.items()}
        base.require(same(base.capture(self.runtime)[1], self.report["runtime_binary"])
            and same(entry.inventory(self.installed_root), self.installed_files)
            and same(entry.inventory(self.native_root), self.native_files)
            and base.capture(self.args.installation_report, maximum=16 << 20)[0] == self.wheel_raw
            and base.capture(self.module_manifest, maximum=1 << 20)[0] == self.module_raw
            and base.capture(self.args.helper_manifests, maximum=65536)[0] == self.helper_input_raw,
            "installed M3 source, binary, payload or original preparation input changed")
        compiler, cold, binding = self.helper.admit_cold_compiler(self.hepta, self.cold_path)
        base.require(compiler == self.compiler and cold == self.cold_raw and same(binding, self.cold_binding),
                     "same-job original cold report, compiler or source binding changed")
        reference_consumer = pair.load_module("installed_m3_final_reference_consumer",
            self.runtime_source / "scripts/hia_current_module_core_ci.py")
        base.require(same(reference_consumer.select_objects(
            "generation_core", self.module_manifest, self.module_worker_root), self.reference),
            "same-job original reference objects or reports changed")
        for launcher in self.launchers.values():
            base.require(same(base.capture(Path(launcher["path"]))[1], launcher["identity"]),
                         "installed M3 launcher changed")
        base.require({path.name for path in self.observations.glob("*.json")} == self.seen_observations,
                     "an unaccounted installed Worker appeared after original retention")
        self.report["checks"]["full_source_installed_native_and_binary_unchanged"] = True
        base.require(set(self.report["checks"]) == CHECKS
            and all(value is True for value in self.report["checks"].values()),
            "installed M3 gate omitted a required original positive, refusal, owner or replay")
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
        self.report["scope"]["installed_M3_MCP_verified"] = self.report["status"] == "PASS"
        if self.report["status"] == "PASS":
            try:
                self.report["admission"] = admit_completed(self.report)
            except BaseException as exc:
                self.report["status"] = "HOLD"
                self.report["scope"]["installed_M3_MCP_verified"] = False
                self.report["error"] = {"type": type(exc).__name__, "message": str(exc),
                                        "traceback": traceback.format_exc()}
        self.save()
        self.journal.close()

    def run(self):
        try:
            self.admit_sources()
            self.prepare_installation()
            self.start_mcp()
            self.frontend_scene()
            self.subjects_scene()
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
                "schema": "hepta.runtime.installed-m3-profile-candidate.v1", "profile": PROFILE,
                "status": "EXPLICIT_HOST_BINDING_REQUIRED", "default_selected": False, "available": True,
                "availability_scope": "same actual paths, exact binary and completed new qualification only",
                "qualification_sha256": base.capture(self.output / "report.json", maximum=64 << 20)[1]["sha256"],
                "hia_worker": profile, "capabilities": self.selected["capabilities"],
                "domains": self.selected["domains"], "host_authority_included": False,
                "production_activated": False, "previous_qualification_inherited": False})
        return self.report


def admit_completed(report):
    base.require(type(report) is dict and report.get("schema") == SCHEMA and report.get("status") == "PASS"
        and report.get("profile") == PROFILE and report.get("cleanup_errors") == []
        and type(report.get("checks")) is dict and set(report["checks"]) == CHECKS
        and all(value is True for value in report["checks"].values())
        and same(report.get("sources"), report.get("sources_after")),
        "new installed M3 qualification is partial, failed or source-inconsistent")
    sources = report.get("sources")
    base.require(type(sources) is dict and set(sources) == {"runtime", "hepta"}
        and all(source_identity(source) for source in sources.values())
        and sources["hepta"] == {"commit": HEPTA_SOURCE, "tree": HEPTA_TREE}
        and digest(report.get("runtime_binary_sha256"))
        and type(report.get("runtime_binary")) is dict
        and report["runtime_binary"].get("sha256") == report["runtime_binary_sha256"]
        and digest(report.get("client_sha256"))
        and report.get("source_reference_is_installed_qualification") is False,
        "installed M3 report omitted its exact source pair or actual binary and observer identities")
    original_inputs = report.get("original_inputs")
    base.require(type(original_inputs) is dict and all(digest(original_inputs.get(name))
        for name in ("cold_sha256", "module_manifest_sha256",
                     "wheel_installation_report_sha256", "helper_manifests_input_sha256"))
        and type(original_inputs.get("cold_binding")) is dict
        and bool(original_inputs["cold_binding"])
        and type(report.get("installation")) is dict
        and set(report["installation"]) == {
            "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
        and all(digest(pin) for pin in report["installation"].values()),
        "installed M3 report lost its same-job input or actual installed Worker bindings")
    scope = report.get("scope")
    base.require(type(scope) is dict and scope.get("selected_profile") == PROFILE
        and scope.get("installed_M3_MCP_verified") is True
        and type(scope.get("generated_object_invocations")) is int and scope["generated_object_invocations"] == 0
        and all(scope.get(name) is False for name in (
            "qualification_inherited", "old_four_profile_union_extended", "primitive_v8_qualification_inherited",
            "fresh_replay_is_new_codegen", "fresh_replay_repeats_solver", "original_source_records_rewritten",
            "original_physical_custody_restored", "installed_cold_rebuild_verified",
            "compiler_f0_external_ABI_qualified", "whole_worker_native", "universal_machine_refinement_proved",
            "default_selected", "production_activated")),
        "installed M3 result inherited another profile or widened execution/proof authority")
    base.require(same(report.get("budgets"), {"worker_seconds": WORKER_SECONDS, "worker_memory_bytes": 1073741824,
        "transport_seconds": TRANSPORT_SECONDS, "response_seconds": RESPONSE_SECONDS,
        "per_context_wall_ms": CONTEXT_WALL_MS, "per_context_native_wall_ms": 10000,
        "per_context_memory_bytes": 536870912, "portable_prepare_seconds": 120}),
        "installed M3 result changed an original component or context budget")
    base.require(type(report.get("subjects")) is dict and set(report["subjects"]) == {"word", "complete"},
                 "installed M3 result omitted a complete original subject")
    for subject in report["subjects"].values():
        base.require(type(subject) is dict and type(subject.get("generated_object_invocations")) is int
            and subject["generated_object_invocations"] == 0
            and type(subject.get("object_bytes")) is int and subject["object_bytes"] > 0
            and digest(subject.get("object_sha256"))
            and type(subject.get("canonical_core_bytes")) is int and subject["canonical_core_bytes"] > 0
            and digest(subject.get("canonical_core_sha256"))
            and subject.get("original_core_bytes_retained") is True
            and all(type(subject.get(name)) is dict
                    and subject[name].get("actual_owner_join_pending") is False
                    and subject[name].get("reconstructed_bytes_used_as_original") is False
                    and subject[name].get("actual_owner_join", {}).get("terminal_publication_confirmed") is True
                    for name in ("emission_stdin", "encoding_stdin")),
            "installed M3 subject lacks its original compiler stdin and actual installed owner")
    for name in ("original_controller_epoch", "fresh_controller_epoch"):
        value = report.get(name)
        base.require(type(value) is dict and type(value.get("worker_count")) is int
            and value["worker_count"] > 0 and type(value.get("workers")) is list
            and len(value["workers"]) == value["worker_count"]
            and value.get("all_loaded_hepta_origins_inside_installation") is True
            and value.get("original_stdin_preserved_without_reencoding") is True
            and value.get("old_qualification_inherited") is False,
            "installed M3 controller epoch lacks complete original Worker custody")
    return {"installed_M3_MCP_verified": True, "profile": PROFILE,
            "previous_qualification_inherited": False, "qualification_artifact_only": True,
            "generated_object_executed": False, "production_activated": False}


def qualify(args):
    return Qualification(args).run()


def completed_process(process, *, seconds):
    base.require(type(process) is dict and process.get("status") == "OWNED_PROCESS_COMPLETED"
        and type(process.get("qualification_seconds")) in (int, float)
        and process["qualification_seconds"] == seconds
        and type(process.get("cleanup_seconds")) in (int, float) and process["cleanup_seconds"] == 3
        and process.get("exit_observed_before_deadline") is True and process.get("timed_out") is False
        and type(process.get("returncode")) is int and process["returncode"] == 0
        and process.get("cleanup", {}).get("complete") is True,
        "original bounded " + str(seconds) + "+3 process did not complete")


def prepare_environment(args):
    """Fresh same-job B3 helpers and original 60+3 wheel chain, without MCP."""
    base.require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True
        and not sys.flags.optimize and sys.platform == "linux" and os.uname().machine == "x86_64",
        "fresh installed M3 environment requires unoptimized isolated Linux x86_64")
    exact_source_pair()
    runtime_source, hepta, cold = (path.resolve(strict=True)
        for path in (args.runtime_source, args.hepta, args.cold_report))
    output = args.output.absolute()
    base.require(output.resolve() == output and not output.exists()
        and not output.is_relative_to(runtime_source) and not output.is_relative_to(hepta),
        "same-job helper and wheel output must be a new independent directory")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.installed-m3-environment.v1", "status": "STARTED",
        "profile": PROFILE, "installed_MCP_verified": False, "qualification_inherited": False,
        "production_activated": False, "processes": {}, "budgets": {
            "helper_outer_seconds": 60, "wheel_seconds": 60, "cleanup_seconds": 3,
            "inner_native_budgets_changed": False}}
    started = time.monotonic_ns()
    try:
        sources = {"runtime": base.source_snapshot(runtime_source, args.expected_runtime_source),
                   "hepta": base.source_snapshot(hepta, pair.HEPTA_SOURCE)}
        base.require(sources["hepta"]["tree"] == pair.HEPTA_TREE, "fresh install differs from fixed source pair")
        base.write_json(output / "source-before.json", sources)
        base.write_json(output / "hepta-source-before.json", sources["hepta"])
        helper = pair.load_module("installed_m3_prepare_original_helper",
            runtime_source / "tests/hia_native_helper_mcp_integration.py")
        compiler, cold_raw, cold_binding = helper.admit_cold_compiler(hepta, cold)
        owner = pair.load_module("installed_m3_prepare_original_owner", hepta / "tools/hia_selfhost_process_owner.py")
        home, temporary = output / "home", output / "tmp"
        home.mkdir(mode=0o700)
        temporary.mkdir(mode=0o700)
        environment = pair.wheel_environment(sys.executable, home, temporary)
        jobs = (
            ("identity", "tools/build_hia_agent_identity.py", "HEPTA_HIA_AGENT_IDENTITY_MANIFEST"),
            ("assembly-core", "tools/build_hia_assembly_core_frontend.py", "HEPTA_HIA_ASSEMBLY_CORE_MANIFEST"),
            ("assembly-renderer", "tools/build_hia_assembly_renderer.py", "HEPTA_HIA_ASSEMBLY_RENDERER_MANIFEST"),
        )
        manifests, bundle_entries = {}, []
        for role, driver, selector in jobs:
            directory = output / "helpers" / role
            directory.parent.mkdir(mode=0o700, exist_ok=True)
            process = owner.run_owned(
                [sys.executable, "-I", "-B", str(hepta / driver), "--output", str(directory),
                 "--compiler", str(compiler), "--cold-report", str(cold)],
                cwd=hepta, env=environment,
                stdout_path=output / (role + ".stdout"), stderr_path=output / (role + ".stderr"),
                receipt_path=output / (role + ".process-owner.json"), qualification_seconds=60, cleanup_seconds=3)
            report["processes"][role] = process
            base.write_json(output / (role + ".process-summary.json"), process)
            completed_process(process, seconds=60)
            path = directory / "manifest.json"
            raw = base.capture(path, maximum=1 << 20)[0]
            manifests[role] = str(path)
            bundle_entries.append({"selector": selector, "manifest_path": str(path), "manifest_sha256": base.sha256(raw)})
        # The source-owned portable preparation later admits the full original
        # helper records and cold binding, not this path table as authority.
        base.write_json(output / "helper-manifests.json", manifests)
        bundle = output / "three-original-helpers.json"
        base.write_json(bundle, {"schema": "hepta.hia.native-helpers.v1", "target": "linux-x86_64-lp64",
            "abi": "hia-byte-six-argument-v1", "helpers": bundle_entries})
        bundle_sha = base.capture(bundle)[1]["sha256"]
        wheel = output / "wheel-installation"
        wheel.mkdir(mode=0o700)
        wheel_home, wheel_tmp = wheel / "home", wheel / "tmp"
        wheel_home.mkdir(mode=0o700)
        wheel_tmp.mkdir(mode=0o700)
        command = [sys.executable, "-I", "-B", str(runtime_source / "deploy/package_hia_release_pair.py"),
            "wheel-child", "--hepta", str(hepta), "--source-snapshot", str(output / "hepta-source-before.json"),
            "--output", str(wheel), "--bundle", str(bundle), "--bundle-sha256", bundle_sha,
            "--solver-wheel", str(args.solver_wheel.resolve(strict=True))]
        process = owner.run_owned(command, cwd=wheel,
            env=pair.wheel_environment(sys.executable, wheel_home, wheel_tmp),
            stdout_path=wheel / "package.stdout", stderr_path=wheel / "package.stderr",
            receipt_path=wheel / "package-process-owner.json", qualification_seconds=60, cleanup_seconds=3)
        report["processes"]["fresh-wheel"] = process
        completed_process(process, seconds=60)
        wheel_raw = base.capture(wheel / "wheel-installation.json", maximum=16 << 20)[0]
        observation = base.document(wheel_raw)
        base.require(observation.get("status") == "PASS"
            and observation.get("source_commit") == pair.HEPTA_SOURCE and observation.get("source_tree") == pair.HEPTA_TREE
            and observation.get("installed_MCP_verified") is False,
            "fresh same-job wheel preparation changed source or qualification scope")
        compiler_after, cold_after, binding_after = helper.admit_cold_compiler(hepta, cold)
        after = {"runtime": base.source_snapshot(runtime_source, args.expected_runtime_source),
                 "hepta": base.source_snapshot(hepta, pair.HEPTA_SOURCE)}
        base.require(same(after, sources) and compiler_after == compiler
            and cold_after == cold_raw and same(binding_after, cold_binding),
            "same-job environment preparation changed complete source or cold inputs")
        base.write_json(output / "source-after.json", after)
        report.update(status="PREPARED_NOT_QUALIFIED",
            sources={name: {key: value[key] for key in ("commit", "tree")} for name, value in sources.items()},
            installed_root=str(wheel / "installed"), installation_report=str(wheel / "wheel-installation.json"),
            installation_report_sha256=base.sha256(wheel_raw),
            helper_manifests=str(output / "helper-manifests.json"),
            helper_manifests_sha256=base.capture(output / "helper-manifests.json")[1]["sha256"],
            cold_sha256=base.sha256(cold_raw), cold_binding=cold_binding)
    except BaseException as exc:
        report.update(status="HOLD", error={"type": type(exc).__name__, "message": str(exc),
                                           "traceback": traceback.format_exc()})
    finally:
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        base.write_json(output / "environment-report.json", report)
    return report


def stage_outcomes(steps, path, runtime_sha, hepta_sha):
    adapter = pair.load_module("installed_m3_original_stage_adapter",
        Path(__file__).resolve().parents[1] / "scripts/hia_generation_core_ci.py")
    base.require(adapter.STAGES[-1] == "generation_core_mcp",
                 "source-owned M3 stage roster changed before independent installed admission")
    stages = (*adapter.STAGES[:-1], "python_prefix", "installed_source_controls",
              "installed_environment", "installed_m3_mcp")
    required = {name: steps.get(name, {}).get("outcome", "missing") for name in stages}
    value, raw, error, admission = None, None, None, None
    try:
        raw = base.capture(path, maximum=64 << 20)[0]
        value = base.document(raw)
        admission = admit_completed(value)
        base.require(value["sources"]["runtime"]["commit"] == runtime_sha
            and value["sources"]["hepta"]["commit"] == hepta_sha,
            "independent installed M3 report belongs to another exact source pair")
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    passed = (error is None and all(result == "success" for result in required.values())
              and all(type(pin) is str and len(pin) == 40
                      and all(letter in "0123456789abcdef" for letter in pin) for pin in (runtime_sha, hepta_sha)))
    return {"schema": "hepta.runtime.installed-m3-stage-outcomes.v1",
        "status": "PASS" if passed else "HOLD", "profile": PROFILE,
        "required_stage_outcomes": required, "installed_M3_MCP_qualified": bool(passed),
        "report_sha256": base.sha256(raw) if raw is not None else None,
        "report_read_or_admission_error": error, "metadata_admission": admission,
        "qualification_inherited": False, "original_four_profiles_replaced": False,
        "original_component_budgets_changed": False, "production_activated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare-environment",
        help="fresh same-job helpers and wheel; this is not installed M3 qualification")
    for name in ("runtime-source", "hepta", "cold-report", "solver-wheel", "output"):
        prepare.add_argument("--" + name, type=Path, required=True)
    prepare.add_argument("--expected-runtime-source", required=True)
    run = commands.add_parser("qualify", help="execute the separate installed M3 original gate")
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
    outcome = commands.add_parser("outcomes", help="read original steps and report without product calls")
    outcome.add_argument("--mcp-report", type=Path, required=True)
    outcome.add_argument("--runtime-sha", required=True)
    outcome.add_argument("--hepta-sha", required=True)
    outcome.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "prepare-environment":
        report = prepare_environment(args)
    elif args.command == "qualify":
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
    return 0 if report["status"] in ("PASS", "PREPARED_NOT_QUALIFIED") else 1


if __name__ == "__main__":
    raise SystemExit(main())













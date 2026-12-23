#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Independently qualify an explicit installed primitive-v8 object composition.

The already qualified source pair and original installed helper gate remain
separate inputs. This gate grants no target execution, lease, adoption, M3,
complete-pipeline, or whole-Worker self-hosting qualification.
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
import prepare_hia_installed_object_compiler as preparation

SCHEMA = "hepta.runtime.installed-primitive-v8-object-mcp.v1"
CHECKS = frozenset({
    "same_source_binary_cold_and_original_installed_gate",
    "installed_compiler_and_three_helpers_bound",
    "actual_twelve_tools_and_selected_capabilities",
    "native_v2_canonical_core_and_complete_original_positions",
    "native_renderer_example_roundtrip",
    "actual_native_canonical_object_and_same_producer_encoding",
    "shared_v9_plan_and_execution_refused",
    "original_request_exact_replay_after_controller_restart",
    "wrong_compiler_pin_unknown_preserves_original_owner",
    "all_original_worker_streams_origins_and_terminal_owners",
    "full_source_installed_native_and_binary_unchanged"})


def worker_argv(profile):
    reduced = copy.deepcopy(profile)
    manifest = reduced.pop("selfhost_compiler_manifest")
    digest = reduced.pop("selfhost_compiler_sha256")
    args = installed.worker_argv(reduced)
    return [*args[:-1], "--selfhost-compiler-manifest", manifest,
            "--selfhost-compiler-sha256", digest, args[-1]]


def discovery_argv(launcher):
    config = launcher["configuration"]
    compiler = config["object_compiler"]
    return [launcher["path"], *entry.WORKER_PREFIX, "--installation-manifest",
            "--native-helpers-manifest", config["bundle"],
            "--expected-native-helpers-sha256", config["bundle_sha256"],
            "--selfhost-compiler-manifest", compiler["manifest_path"],
            "--selfhost-compiler-sha256", compiler["manifest_identity"]["sha256"]]


def bind_support_processes(observations, launchers, output, helper):
    base.require(set(launchers) == {"worker"} and all(row["mode"] == "worker"
        for _, row, _ in observations), "object-only qualification cannot acquire a consumer")
    discoveries = [(row, streams) for _, row, streams in observations
                   if "--installation-manifest" in row["argv"]]
    base.require(len(discoveries) == 1, "one actual installed object discovery is required")
    row, streams = discoveries[0]
    base.require(row["returncode"] == 0 and row["argv"] == discovery_argv(launchers["worker"])
        and streams["stdin"] == b""
        and streams["stdout"] == base.capture(output / "installation.stdout.json")[0],
        "installed object discovery lost its exact original argv or raw stdout")
    return {"discovery_processes": 1, "consumer_processes": 0, "consumer_protocol_messages": 0}


def admit_prior(report, *, source_before, binary, wheel, wheel_raw, source_mcp_raw,
                cold_raw, native_files, environment_profile, fixture_sha256=None):
    extra = {} if environment_profile == installed.GITHUB_ENVIRONMENT else {
        "private_fixture_sha256": fixture_sha256,
        "operator_controller": installed.controller_inventory()}
    return installed.admit_report(report, sources=source_before, binary=binary,
        client_sha256=source_before["runtime"]["files"]["deploy/qualify_hia_installed_mcp.py"]["sha256"],
        wheel=wheel, wheel_raw=wheel_raw, source_mcp_raw=source_mcp_raw,
        cold_raw=cold_raw, native_files=native_files,
        environment_profile=environment_profile, **extra)


def admit_completed(report):
    base.require(report.get("schema") == SCHEMA and report.get("status") == "PASS"
        and report.get("profile") == preparation.PROFILE and report.get("cleanup_errors") == []
        and set(report.get("checks", {})) == CHECKS
        and all(value is True for value in report["checks"].values()),
        "installed object qualification is incomplete")
    base.require(base.canonical(report.get("budgets")) == base.canonical(
        {"worker_seconds": 120, "transport_seconds": 180, "response_seconds": 30}),
        "installed object qualification changed original operation budgets")
    scope = report.get("scope", {})
    base.require(scope.get("installed_native_frontend_and_object_compiler_verified") is True
        and all(scope.get(name) is False for name in (
            "generated_object_executed", "lease_or_adopt_authority", "complete_pipeline_or_M3_verified",
            "whole_worker_native", "universal_machine_refinement_proved",
            "fresh_model_learning_test", "production_activated")),
        "installed object qualification widened its finite scope")
    origins = report.get("installed_execution_origins", {})
    base.require(type(origins.get("worker_count")) is int and origins["worker_count"] > 0
        and type(origins.get("workers")) is list and len(origins["workers"]) == origins["worker_count"]
        and type(origins.get("discovery_processes")) is int and origins["discovery_processes"] == 1
        and type(origins.get("consumer_processes")) is int and origins["consumer_processes"] == 0
        and type(origins.get("consumer_protocol_messages")) is int and origins["consumer_protocol_messages"] == 0
        and type(origins.get("source_checkout_imports")) is int and origins["source_checkout_imports"] == 0
        and origins.get("all_loaded_hepta_origins_inside_installation") is True
        and origins.get("original_stdin_preserved_without_reencoding") is True,
        "installed object qualification lost its complete original Worker custody")
    return {"profile": preparation.PROFILE, "checks": len(CHECKS),
            "installed_MCP_verified": True, "target_execution_verified": False}


def qualify(args):
    base.require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
                 "installed object controller requires Python -I -B")
    base.require(sys.platform == "linux" and os.uname().machine == "x86_64"
        and args.profile == preparation.PROFILE, "explicit Linux x86_64 object profile required")
    runtime, runtime_source, hepta, installed_root, native_root, common, cold_path = (
        path.resolve(strict=True) for path in (args.runtime, args.runtime_source, args.hepta,
            args.installed_root, args.native_root, args.common, args.cold_report))
    helper = pair.load_module("release_installed_object_original_common_gate",
                              runtime_source / "tests/hia_native_helper_mcp_integration.py")
    workspace, args = installed.qualification_workspace(args, os.environ, helper)
    output = args.output.absolute()
    base.require(output.is_relative_to(workspace) and output.resolve() == output,
                 "installed object evidence requires a fresh canonical selected workspace")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    cwd, observations, inputs = private / "empty-cwd", output / "entry-observations", output / "inputs"
    for directory in (cwd, observations, inputs):
        directory.mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "STARTED", "profile": preparation.PROFILE,
        "checks": {}, "transport_sessions": [],
        "environment_profile": args.environment_profile,
        "environment_observation": {key: os.environ.get(key) for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")},
        "scope": {"controller": "fixed source oracle; original public qualification helpers",
            "worker": "wheel-installed public Worker; three native helpers and original SelfhostProducer",
            "installed_native_frontend_and_object_compiler_verified": False,
            "generated_object_executed": False, "lease_or_adopt_authority": False,
            "complete_pipeline_or_M3_verified": False, "whole_worker_native": False,
            "universal_machine_refinement_proved": False,
            "fresh_model_learning_test": False, "production_activated": False},
        "budgets": {"worker_seconds": 120, "transport_seconds": 180, "response_seconds": 30}}
    journal = (output / "calls.jsonl").open("xb")
    ssh = transport = client = None
    active_profile = None
    calls, cleanup_errors = [], []
    started, scenario_complete = time.monotonic_ns(), False
    environment = helper.clean_environment()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        report["calls"] = calls
        if client is not None:
            report["original_tool_client_records"] = client.records
        helper.write_json(output / "report.json", report)

    def check_import_sources():
        base.require([helper.source_import_inventory(root) for root in (hepta, runtime_source)]
            == report["controller_source_imports"], "controller source oracle changed")

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({"initialize": transport.initialized,
                "protocol": transport.protocol_records, "stderr": transport.stderr()})
            transport.close()
            transport = None
            save()

    def open_transport(path):
        nonlocal active_profile
        check_import_sources()
        from tools.hia_agent_native_transport import MCPStdio
        active_profile = base.document(base.capture(path)[0])["hia_worker"]
        worker_argv(active_profile)
        return MCPStdio([str(runtime), "mcp", "--path", str(output), "--runtime-config", str(path)],
                        cwd=cwd, env=ssh.env, timeout=180)

    def checked_call(tool, arguments):
        check_import_sources()
        frozen = copy.deepcopy(arguments)
        response = transport.call(tool, arguments)
        check_import_sources()
        calls.append({"tool": tool, "arguments": frozen, "response": copy.deepcopy(response),
            "profile": copy.deepcopy(active_profile), "profile_sha256": base.sha256(helper.encoded(active_profile))})
        save()
        return response

    try:
        save()
        source_before = {"runtime": base.source_snapshot(runtime_source, args.expected_runtime_source),
                         "hepta": base.source_snapshot(hepta, pair.HEPTA_SOURCE)}
        base.require(source_before["hepta"]["tree"] == pair.HEPTA_TREE, "installed object source pair tree changed")
        report["sources"] = {name: {key: value[key] for key in ("commit", "tree")}
                             for name, value in source_before.items()}
        base.write_json(output / "sources-before.json", source_before)
        report["runtime_binary"] = base.capture(runtime)[1]
        report["runtime_binary_sha256"] = report["runtime_binary"]["sha256"]
        report["client_sha256"] = base.capture(Path(__file__))[1]["sha256"]
        report["python"] = {"path": str(Path(sys.executable).resolve(strict=True)), "version": sys.version}
        report["controller_source_imports"] = helper.prepare_source_imports(
            [hepta, runtime_source], private / "controller-import-cache")
        sys.path.insert(0, str(hepta))
        compiler, cold_raw, cold_binding = helper.admit_cold_compiler(hepta, cold_path)
        source_report_raw = base.capture(common / "report.json", maximum=64 << 20)[0]
        source_report = base.document(source_report_raw)
        fixture_sha256 = (source_before["runtime"]["files"][helper.PRIVATE_LOCAL_FIXTURE]["sha256"]
                         if args.environment_profile == installed.PRIVATE_LOCAL_ENVIRONMENT else None)
        admission = (pair.admit_mcp if args.environment_profile == installed.GITHUB_ENVIRONMENT
                     else installed.admit_private_source_mcp)
        environment_binding = {} if fixture_sha256 is None else {"fixture_sha256": fixture_sha256}
        admission(source_report, **environment_binding, runtime_identity=source_before["runtime"],
            hepta_identity=source_before["hepta"], binary_sha256=report["runtime_binary_sha256"],
            client_sha256=source_before["runtime"]["files"]["tests/hia_native_helper_mcp_integration.py"]["sha256"],
            cold_sha256=base.sha256(cold_raw), catalog_sha256=pair.CATALOG_SHA256)
        base.require(base.canonical(source_report["cold_source_binding"]) == base.canonical(cold_binding),
                     "original source MCP cold binding changed")
        wheel_raw = base.capture(args.installation_report, maximum=16 << 20)[0]
        wheel = base.document(wheel_raw)
        base.require(wheel.get("schema") == "hepta.runtime.private-wheel-installation.v1"
            and wheel.get("status") == "PASS" and wheel.get("source_commit") == pair.HEPTA_SOURCE
            and wheel.get("source_tree") == pair.HEPTA_TREE and wheel.get("installed_payload_preserved") is True
            and wheel.get("source_owned_installed_files_equal_wheel") is True
            and wheel.get("installed_MCP_verified") is False and wheel.get("installed_cold_rebuild_verified") is False,
            "original wheel installation report is incomplete or widens its scope")
        installed_files, native_files = entry.inventory(installed_root), entry.inventory(native_root)
        base.require(installed_files == wheel["installed_files"], "installed payload differs from the original wheel")
        pair.verify_installed_files(wheel["wheel"], installed_files)
        prior_raw = base.capture(args.installed_mcp_report, maximum=64 << 20)[0]
        report["prior_installed_gate_admission"] = admit_prior(base.document(prior_raw),
            source_before=source_before, binary=report["runtime_binary"], wheel=wheel, wheel_raw=wheel_raw,
            source_mcp_raw=source_report_raw, cold_raw=cold_raw, native_files=native_files,
            environment_profile=args.environment_profile, fixture_sha256=fixture_sha256)
        report["original_inputs"] = {"source_mcp_report_sha256": base.sha256(source_report_raw),
            "cold_report_sha256": base.sha256(cold_raw), "cold_source_binding": cold_binding,
            "wheel_installation_report_sha256": base.sha256(wheel_raw),
            "installed_mcp_report_sha256": base.sha256(prior_raw)}
        report["checks"]["same_source_binary_cold_and_original_installed_gate"] = True

        from tools.build_hia_core_json_cli import build as build_selfhost_compiler
        build_started = time.monotonic_ns()
        executable = build_selfhost_compiler(output / "original-native-compiler-build",
            compiler, cold_path, output_profile="elf")
        built = executable.parent
        compiler_original_files = entry.inventory(built)
        report["compiler_build"] = {"public_api": "tools.build_hia_core_json_cli.build",
            "elapsed_ns": str(time.monotonic_ns() - build_started), "executable": str(executable),
            "original_build_sha256": base.capture(built / "build.json")[1]["sha256"],
            "original_files": compiler_original_files}
        prepared = preparation.prepare(native_root, built, output / "composition",
            source_report=source_report, wheel=wheel, sources=source_before["hepta"],
            installed_files=installed_files, cold_binding=cold_binding, cold_raw=cold_raw,
            declaration=preparation.compiler_declaration())
        report["preparation"] = prepared
        base.require(entry.inventory(built) == compiler_original_files, "original compiler build changed")
        new_native = Path(prepared["native_root"])
        new_native_files = prepared["native_files"]
        binding = prepared["object_compiler"]
        manifest = base.document(base.capture(Path(binding["manifest_path"]))[0])
        bundle, components = installed.relocated_components(new_native, source_report, wheel)
        bundle_sha = base.capture(bundle)[1]["sha256"]
        state_root = private / "worker-state"
        configuration = {"schema": entry.SCHEMA, "installed_root": str(installed_root),
            "native_root": str(new_native), "cwd": str(cwd), "observation_root": str(observations),
            "installed_files": installed_files, "native_files": new_native_files,
            "forbidden_source_roots": [str(hepta), str(runtime_source),
                str(args.installation_report.parent / "source-export"),
                str(args.installation_report.parent / "sdist-export")],
            "bundle": str(bundle), "bundle_sha256": bundle_sha,
            "state_root": str(state_root), "artifact_root": str(inputs),
            "object_compiler": binding}
        launchers = {"worker": installed.make_launcher(private / "installed-object-worker",
            {**configuration, "mode": "worker"}, sys.executable)}
        report["launchers"] = launchers
        discovery = subprocess.run(discovery_argv(launchers["worker"]), cwd=cwd, env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        base.write_new(output / "installation.stdout.json", discovery.stdout)
        base.write_new(output / "installation.stderr.log", discovery.stderr)
        base.require(discovery.returncode == 0 and not discovery.stderr,
                     "actual installed object entry discovery failed")
        pins = base.document(discovery.stdout)
        base.require(set(pins) == set(wheel["discovery"]["installation"])
            and all(pins[name] == wheel["discovery"]["installation"][name]
                for name in ("worker_sha256", "catalog_sha256", "native_helpers_sha256"))
            and pins["backend_sha256"] != wheel["discovery"]["installation"]["backend_sha256"]
            and pins["native_helpers_sha256"] == bundle_sha and pins["catalog_sha256"] == pair.CATALOG_SHA256,
            "installed object discovery lost its common source or separate producer identity")
        report["installation"] = pins
        report["checks"]["installed_compiler_and_three_helpers_bound"] = True
        ssh = helper.environment_ssh(args, runtime_source=runtime_source,
                                     private=private, output=output, environment=environment)
        if fixture_sha256 is not None:
            base.require(ssh.source_sha256 == fixture_sha256, "operator SSH fixture differs from selected source")
            report["private_local_ssh_fixture_sha256"] = fixture_sha256
        ssh.start()
        config = {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
            "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": ssh.target, "platform": "linux",
                "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
                "allow_job_network": True, "allow_detached_fallback": False,
                "allowed_read_path_prefixes": [str(installed_root), str(new_native), str(output), str(private),
                    str(Path(sys.executable).resolve(strict=True).parent), "/usr/bin"],
                "allowed_write_path_prefixes": [str(private), str(output)]}},
            "hia_worker": {"host": "loopback", "python_executable": launchers["worker"]["path"],
                "working_directory": str(cwd), "state_root": str(state_root), "artifact_roots": [str(inputs)],
                **pins, "native_helpers_manifest": str(bundle), "timeout_seconds": 120, "memory_max_bytes": 1073741824,
                "selfhost_compiler_manifest": binding["manifest_path"],
                "selfhost_compiler_sha256": binding["manifest_identity"]["sha256"]}}
        if fixture_sha256 is not None:
            config["hosts"]["loopback"]["ssh_config_file"] = str(ssh.ssh_config_file)
        worker_argv(config["hia_worker"])
        config_path = output / "runtime-config.json"
        base.write_json(config_path, config)
        transport = open_transport(config_path)
        listing = transport.list_tools()
        report["tools_list"] = listing
        catalog = pair.load_module("release_installed_object_catalog", runtime_source / "deploy/hia_mcp_catalog.py")
        catalog.verify_native(listing)
        base.require(base.document(base.capture(runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json")[0])
            == catalog.freeze() and len(catalog.TOOL_NAMES) == 12, "original twelve-tool family differs")
        from tools.hia_agent_native_qualification import ToolClient, Session, exhaustive_u8_workload, add_assembly_v2
        from hepta.hia_agent_assembly import assemble_program_with_map, render_assembly
        from hepta.hia_program import verify_program
        base.require(all(name not in os.environ for name in (
            helper.NATIVE_ASSEMBLY_SELECTOR, helper.NATIVE_ASSEMBLY_RENDERER_SELECTOR)),
            "independent controller syntax oracle cannot select installed native helpers")
        client = ToolClient(checked_call, catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            journal=lambda event: helper.record(journal, event))
        session = Session(client, prefix="installed-object-" + args.expected_runtime_source[:12])
        base.require(session.manifest["installation"] == pins, "issued manifest lost installed selection")
        registry = session.read_json(session.manifest["resources"]["language_registry"])
        selected = preparation.project_selected_capabilities(session.manifest, compiler=binding,
            registry=registry, target=manifest["target"])
        helper.validate_native_assembly_discovery(session.manifest,
            components["assembly-core"], components["assembly-renderer"])
        report["selected_capabilities"] = selected
        report["checks"]["actual_twelve_tools_and_selected_capabilities"] = True
        session.freeze(exhaustive_u8_workload())
        source = add_assembly_v2(optimized=True)
        source_ref = session.artifact(source)
        expected, mapping = assemble_program_with_map(source, source_name=source_ref["uri"])
        arguments = session.arguments(change={"kind": "import", "format": "hia-asm.v2", "source": source_ref})
        candidate_result = client.result("hia_candidate", arguments)
        candidate = candidate_result["candidate"]
        core = session.read(candidate)
        base.require(core == expected.canonical_bytes and candidate_result.get("core_admitted") is True
            and candidate_result.get("adopted") is False, "installed native v2 canonical Core changed")
        details = session.read_json(candidate_result["diagnostics"])
        index = session.read_json(details["source_map"])
        actual_map = helper.validate_native_assembly_positions(index,
            [session.read_json(reference) for reference in index["pages"]], mapping)
        base.write_new(output / "input.hia", source.encode())
        base.write_new(output / "canonical-core.json", core)
        report["native_assembly"] = {"source": source_ref, "candidate": candidate,
            "source_map": details["source_map"], "positions": actual_map, "core_sha256": base.sha256(core)}
        report["checks"]["native_v2_canonical_core_and_complete_original_positions"] = True
        admitted = session.verify(candidate)
        base.require(len(admitted["checks"]) == 1 and admitted["checks"][0]["claim"] == "core_admission"
            and admitted["checks"][0]["status"] == "proved", "original Core admission did not complete")
        emitted = session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
        emit_record = copy.deepcopy(client.records[-1])
        encoding = session.encoding(candidate, emitted)

        def refuse(tool, request, code):
            response = client.call(tool, request, expected_status="rejected")
            base.require(response.get("error", {}).get("code") == code,
                         "installed object profile changed its explicit refusal: " + tool)
            return {"arguments": request, "response": response}

        refusals = {}
        refusals["shared"] = refuse("hia_emit", session.arguments(candidate=candidate,
            backend_profile=session.backend, output_kind="shared",
            codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
            verification_receipts=[admitted["verification_receipt"]]), "E_HIA_SELFHOST_PROFILE")
        v9 = base.document(core)
        v9["schema"] = "hepta.hia.program.v9"
        v9_candidate = session.import_program(v9)
        v9_admitted = session.verify(v9_candidate)
        refusals["v9"] = refuse("hia_emit", session.arguments(candidate=v9_candidate,
            backend_profile=session.backend, output_kind="object",
            codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
            verification_receipts=[v9_admitted["verification_receipt"]]), "E_HIA_SELFHOST_PROFILE")
        plan = session.artifact({"schema": "hepta.hia.agent.machine-plan.v1",
                                 "core_sha256": candidate["sha256"], "block_order": {}})
        refusals["machine_plan"] = refuse("hia_verify", session.arguments(candidate=candidate,
            base_program=None, validation_profile=session.profiles["validation"],
            subject={"kind": "agent_machine_plan", "backend_profile": session.backend,
                     "plan_profile": session.profiles["plan"], "plan": plan},
            claims=["lowering_refinement"]), "E_HIA_SELFHOST_PROFILE")
        refusals["execution"] = refuse("hia_evaluate", session.arguments(
            baseline_artifact=emitted["native_artifact"], candidate_artifact=emitted["native_artifact"],
            build_receipt=emitted["build_receipt"], verification_receipts=[admitted["verification_receipt"]]),
            "E_HIA_EXECUTION_PROFILE")
        report["refusals"] = refusals
        report["checks"]["shared_v9_plan_and_execution_refused"] = True
        receipt = session.read_json(emitted["build_receipt"])
        data = session.read(emitted["native_artifact"])
        backend = session.read_json(session.manifest["profile_manifests"]["backend"])
        helper.validate_selfhost_object_capture(emitted, receipt, encoding, data,
            pins=pins, producer=backend["producer"], manifest=manifest,
            manifest_sha256=binding["manifest_identity"]["sha256"], cold_report_sha256=base.sha256(cold_raw))
        base.require(session.read(receipt["object_artifact"]) == data, "retained object differs from emitted object")
        base.write_new(output / "canonical-object.o", data, 0o400)
        report["native_object"] = {"emission": emitted, "encoding": encoding, "build_receipt": receipt,
            "object_sha256": base.sha256(data), "object_bytes": len(data), "executed": False}
        report["checks"]["actual_native_canonical_object_and_same_producer_encoding"] = True
        described = client.result("hia_describe", {"section": "examples"})
        examples = [(reference, session.read_json(reference)) for reference in described["resources"]]
        examples = [(reference, value) for reference, value in examples
                    if type(value) is dict and value.get("schema") == "hepta.hia.agent.examples.v1"]
        base.require(len(examples) == 1, "one original installed renderer example required")
        reference, example = examples[0]
        rendered_core = verify_program(example["core"])
        report["native_renderer_example"] = {"resource": reference,
            **helper.validate_native_assembly_rendered_example(example,
                expected_core=rendered_core.canonical_bytes, expected_text=render_assembly(rendered_core))}
        report["checks"]["native_renderer_example_roundtrip"] = True

        retained = helper.retain_selected_worker_report(transport, config, emit_record, pins, output, journal,
                                                        directory_name="original-object-worker")
        report["original_object_worker"] = retained
        before_ids = helper.job_ids(transport, journal)
        close_transport()
        transport = open_transport(config_path)
        replay = checked_call(emit_record["tool"], emit_record["arguments"])
        base.require(replay == emit_record["response"] and helper.job_ids(transport, journal) == before_ids,
                     "installed object restart changed original response or launched another Worker")
        report["replayed_original_object"] = replay
        report["checks"]["original_request_exact_replay_after_controller_restart"] = True
        close_transport()
        wrong = copy.deepcopy(config)
        wrong["hia_worker"]["selfhost_compiler_sha256"] = (
            "0" * 64 if binding["manifest_identity"]["sha256"] != "0" * 64 else "1" * 64)
        wrong_path = output / "wrong-compiler-pin-config.json"
        base.write_json(wrong_path, wrong)
        transport = open_transport(wrong_path)
        wrong_arguments = {"section": "manifest"}
        unknown = checked_call("hia_describe", wrong_arguments)
        base.require(unknown.get("status") == "unknown"
            and unknown.get("error", {}).get("retry_action") == "observe_original"
            and type(unknown.get("operation", {}).get("job_id")) is str,
            "wrong compiler pin did not retain its original UNKNOWN operation")
        unknown_ids = helper.job_ids(transport, journal)
        repeated = checked_call("hia_describe", wrong_arguments)
        base.require(repeated.get("operation") == unknown["operation"] and repeated.get("status") == "unknown"
            and helper.job_ids(transport, journal) == unknown_ids, "wrong compiler pin retry replaced its owner")
        close_transport()
        transport = open_transport(wrong_path)
        restarted = checked_call("hia_describe", wrong_arguments)
        base.require(restarted.get("operation") == unknown["operation"] and restarted.get("status") == "unknown"
            and helper.job_ids(transport, journal) == unknown_ids, "wrong compiler pin restart replaced its owner")
        status = helper.generic_call(transport, "process_status",
            {"host": "loopback", "job_id": unknown["operation"]["job_id"]}, journal)
        base.require(status.get("job_id") == unknown["operation"]["job_id"] and status.get("state") == "failed"
            and type(status.get("exit_code")) is int and status["exit_code"] == 2
            and status.get("terminal_publication_confirmed") is True,
            "wrong compiler pin lacks its original failed terminal Worker")
        captured = helper.retain_failed_worker_output(transport, unknown["operation"]["job_id"], output, journal,
                                                      directory_name="wrong-compiler-pin-original-worker")
        diagnostic = base.capture(output / "wrong-compiler-pin-original-worker" / captured["streams"]["stderr"]["path"])[0]
        failed_stdout = base.capture(output / "wrong-compiler-pin-original-worker" / captured["streams"]["stdout"]["path"])[0]
        base.require(captured.get("status") == "COMPLETE" and failed_stdout == b""
            and b"compiler manifest differs from the operator pin" in diagnostic,
            "wrong compiler selection did not refuse before hosted fallback")
        report["wrong_compiler_pin"] = {"response": unknown, "repeat": repeated, "after_restart": restarted,
                                       "owner_status": status, "capture": captured}
        report["checks"]["wrong_compiler_pin_unknown_preserves_original_owner"] = True
        close_transport()
        transport = open_transport(config_path)
        report["installed_execution_origins"] = installed.bind_all_worker_origins(
            helper, transport, config, output, journal, launchers, calls,
            worker_arguments=worker_argv, support_validator=bind_support_processes)
        report["checks"]["all_original_worker_streams_origins_and_terminal_owners"] = True
        after = {"runtime": base.source_snapshot(runtime_source, args.expected_runtime_source),
                 "hepta": base.source_snapshot(hepta, pair.HEPTA_SOURCE)}
        base.require(base.canonical(after) == base.canonical(source_before), "complete source pair changed")
        base.write_json(output / "sources-after.json", after)
        report["sources_after"] = {name: {key: value[key] for key in ("commit", "tree")}
                                   for name, value in after.items()}
        base.require(base.capture(runtime)[1] == report["runtime_binary"]
            and entry.inventory(installed_root) == installed_files
            and entry.inventory(native_root) == native_files and entry.inventory(new_native) == new_native_files
            and entry.inventory(built) == compiler_original_files,
            "installed object qualification changed source, binary, compiler or installed payload")
        compiler_after, cold_after, binding_after = helper.admit_cold_compiler(hepta, cold_path)
        base.require(compiler_after == compiler and cold_after == cold_raw and binding_after == cold_binding,
                     "original cold export, source or compiler changed")
        for launcher in launchers.values():
            base.require(base.capture(Path(launcher["path"]))[1] == launcher["identity"], "installed launcher changed")
        base.require(base.capture(args.installation_report, maximum=16 << 20)[0] == wheel_raw
            and base.capture(common / "report.json", maximum=64 << 20)[0] == source_report_raw
            and base.capture(args.installed_mcp_report, maximum=64 << 20)[0] == prior_raw,
            "an original qualification receipt changed")
        report["checks"]["full_source_installed_native_and_binary_unchanged"] = True
        base.require(set(report["checks"]) == CHECKS and all(value is True for value in report["checks"].values()),
                     "installed object gate omitted an original positive or refusal")
        scenario_complete = True
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if not scenario_complete and transport is not None:
            try:
                jobs = helper.job_ids(transport, journal)
                for job_id in jobs:
                    status = helper.generic_call(transport, "process_status", {"host": "loopback", "job_id": job_id}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        helper.generic_call(transport, "process_cancel", {"host": "loopback", "job_id": job_id}, journal)
                        terminal = helper.generic_call(transport, "process_wait",
                            {"host": "loopback", "job_id": job_id, "timeout_seconds": 30}, journal)
                        if terminal.get("terminal_publication_confirmed") is not True:
                            cleanup_errors.append("original job termination unconfirmed: " + job_id)
                report["cleanup_original_job_ids"] = jobs
                failed = {call["response"]["operation"]["job_id"] for call in calls
                    if call.get("response", {}).get("status") == "unknown"
                    and call["response"].get("operation", {}).get("host") == "loopback"
                    and type(call["response"]["operation"].get("job_id")) is str}
                report["failed_worker_outputs"] = []
                for job_id in sorted(failed):
                    base.require(job_id in jobs, "failed response named a foreign owner")
                    report["failed_worker_outputs"].append(helper.retain_failed_worker_output(
                        transport, job_id, output, journal, directory_name="hold-original-" + job_id))
            except Exception as exc:
                cleanup_errors.append("original job reconciliation: " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP: " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except Exception as exc:
                cleanup_errors.append("SSH: " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        report["status"] = "PASS" if scenario_complete and not cleanup_errors else "HOLD"
        report["scope"]["installed_native_frontend_and_object_compiler_verified"] = report["status"] == "PASS"
        if report["status"] == "PASS":
            try:
                report["admission"] = admit_completed(report)
            except BaseException as exc:
                report["status"] = "HOLD"
                report["scope"]["installed_native_frontend_and_object_compiler_verified"] = False
                report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
        save()
        journal.close()
    if report["status"] == "PASS":
        base.write_json(output / "inactive-profile-candidate.json",
            preparation.inactive_candidate(config["hia_worker"], report["selected_capabilities"],
                qualification_sha256=base.capture(output / "report.json", maximum=64 << 20)[1]["sha256"]))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "runtime-source", "hepta", "installed-root", "native-root", "common",
                 "cold-report", "installation-report", "installed-mcp-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--profile", choices=(preparation.PROFILE,), required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--environment-profile",
        choices=(installed.GITHUB_ENVIRONMENT, installed.PRIVATE_LOCAL_ENVIRONMENT),
        default=installed.GITHUB_ENVIRONMENT)
    parser.add_argument("--allow-private-local-sshd", action="store_true")
    parser.add_argument("--private-local-root", type=Path)
    args = parser.parse_args(argv)
    report = qualify(args)
    print(json.dumps({"schema": report["schema"], "status": report["status"],
        "checks": report["checks"], "output": str(args.output / "report.json")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

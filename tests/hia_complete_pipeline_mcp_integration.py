#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual source-pipeline object delivery through Runtime's ordinary MCP owner.

This additional qualification requires matching-source cold originals, real
pipeline construction, MCP/SSH completion, complete readback and original-owner
replay. The default stops at object delivery; --execute-reviewed-object adds a
separate finite native consumer. Neither route qualifies production deployment
or a whole native Worker. An explicitly authorized private-local-ssh-v1
run uses only the reviewed temporary loopback fixture and its private config.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time
import traceback


PROFILE = "hepta.hia.agent.complete-pipeline-source-object.v1"
SOURCE_SCOPE = "operator-pinned-source-export-complete-pipeline-object.v1"
TARGET = "x86_64-unknown-linux-gnu"
FIELDS = (
    "complete_pipeline_source_profile", "complete_pipeline_source_root",
    "complete_pipeline_source_manifest", "complete_pipeline_source_manifest_sha256",
    "complete_pipeline_source_cold_report", "complete_pipeline_source_cold_report_sha256",
)
ORIGINAL_NAMES = frozenset({"operator-build.json", "cold-report.json", "hia-workspace-compile",
    "source-manifest.json", "workspace.json", "source-context.json", "source-binding.json"})
# The existing direct-worker native scenario's limits, without CLI overrides.
CONTEXT_WALL_MS = 600000
NATIVE_WALL_MS = 20000
WORKER_WALL_SECONDS = 120
GITHUB_ENVIRONMENT = "github-disposable-ssh-v1"
EXISTING_DEV_ENVIRONMENT = "existing-dev-ssh-v1"
PRIVATE_LOCAL_ENVIRONMENT = "private-local-ssh-v1"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def source_wire(value):
    # The source producer's bounded_json_wire uses ASCII escapes. Runtime's
    # request/profile serialization above uses UTF-8; preserve both originals.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


def decode_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "retained original JSON contains a duplicate key")
            value[key] = item
        return value

    def constant(_value):
        raise RuntimeError("retained original JSON contains a nonfinite number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def write_json(path, value):
    with Path(path).open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def preserved_environment(environment):
    # The source producer refuses presence, including an empty selector. Clearing
    # a selector here would bypass that precondition. Preserve every supplied key.
    require(not any(key.startswith("HEPTA_HIA_") and key.endswith("_MANIFEST")
                    for key in environment), "source pipeline cannot inherit a producer manifest")
    return dict(environment)


def environment_workspace(args, environment, support=None):
    if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
        require(support is not None, "private local SSH requires the admitted Runtime support")
        return support.private_local_workspace(args, environment)
    # Also used by older reviewed drivers without private SSH selection fields.
    require(not getattr(args, "allow_private_local_sshd", False)
            and getattr(args, "private_local_root", None) is None,
            "private local fields require their explicit environment profile")
    if args.environment_profile == GITHUB_ENVIRONMENT:
        require(args.existing_dev_root is None and args.existing_dev_ssh_target is None,
                "existing dev fields require their explicit environment profile")
        require(args.allow_disposable_sshd and environment.get("GITHUB_ACTIONS") == "true"
                and environment.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "explicit disposable GitHub-hosted SSH authorization required")
        return Path(environment["RUNNER_TEMP"]).resolve()
    require(args.environment_profile == EXISTING_DEV_ENVIRONMENT
            and not args.allow_disposable_sshd and args.existing_dev_root is not None
            and type(args.existing_dev_ssh_target) is str,
            "existing dev profile requires its own root and SSH target without disposable setup")
    root = args.existing_dev_root
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            "existing dev root must be an existing canonical directory")
    observed = root.stat()
    require(os.getuid() != 0 and observed.st_uid == os.getuid()
            and stat.S_IMODE(observed.st_mode) & 0o022 == 0,
            "existing dev root must belong to the current non-root user without other writers")
    return root


def selection_fields(hepta, manifest, cold_report):
    paths = (hepta, manifest, cold_report, manifest.parent / "hia-workspace-compile")
    require(all(path.is_absolute() and path.resolve(strict=True) == path for path in paths),
            "pipeline operator paths must be original canonical nonsymlink paths")
    require(manifest != cold_report, "pipeline and cold originals must be distinct")
    return dict(zip(FIELDS, (PROFILE, str(hepta), str(manifest), digest(manifest.read_bytes()),
        str(cold_report), digest(cold_report.read_bytes()))))


def installation_command(python, hepta, selection):
    require(set(selection) == set(FIELDS) and selection[FIELDS[0]] == PROFILE
            and selection[FIELDS[1]] == str(hepta), "all six explicit source fields are required")
    return [str(python), "-I", "-B", str(hepta / "tools/run_hia_complete_pipeline_source_worker.py"),
            *[part for field in FIELDS for part in ("--" + field.replace("_", "-"), selection[field])],
            "--installation-manifest"]


def load_reviewed_support(runtime_source, expected, *, include_object_consumer=False,
                          include_prepared_context=False):
    require(re.fullmatch("[0-9a-f]{40}", expected) is not None, "complete Runtime commit required")
    actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
        "rev-parse", "HEAD"], text=True, timeout=10).strip()
    require(actual == expected, "Runtime source differs from the frozen commit")
    driver = Path(__file__).resolve()
    require(driver == runtime_source / "tests/hia_complete_pipeline_mcp_integration.py",
            "qualification driver must be the selected Runtime source file")
    support = driver.with_name("hia_native_helper_mcp_integration.py")
    admitted = {}
    consumer = driver.with_name("hia_complete_pipeline_object_consumer.py")
    prepared = driver.with_name("hia_complete_pipeline_prepared_context.py")
    require(type(include_object_consumer) is bool and type(include_prepared_context) is bool,
            "explicit consumer and continuation selection required")
    for path in ((driver, support) + ((consumer,) if include_object_consumer else ())
                 + ((prepared,) if include_prepared_context else ())):
        require(not path.is_symlink(), "qualification code cannot be a symlink")
        name = path.relative_to(runtime_source).as_posix()
        tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
            "ls-tree", "-z", "HEAD", "--", name], timeout=10)
        raw = path.read_bytes()
        blob = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        require(tree in {(mode + " blob " + blob + "\t" + name + "\0").encode()
                         for mode in ("100644", "100755")}, "qualification code differs from Git: " + name)
        admitted[path] = raw
    spec = importlib.util.spec_from_file_location("hia_joint_source_support", support)
    module = importlib.util.module_from_spec(spec)
    # -B suppresses cache writes but does not disable reads. This module loads
    # before prepare_source_imports creates its private cache prefix, so compile
    # precisely the admitted bytes without entering SourceFileLoader's cache.
    exec(compile(admitted[support], str(support), "exec"), module.__dict__)
    if include_object_consumer:
        module.reviewed_object_consumer_source = admitted[consumer]
    if include_prepared_context:
        spec = importlib.util.spec_from_file_location("hia_pipeline_prepared_context", prepared)
        module.prepared_context = importlib.util.module_from_spec(spec)
        exec(compile(admitted[prepared], str(prepared), "exec"), module.prepared_context.__dict__)
    return module


def validate_discovery(backend, *, selection, originals, sources, pins):
    producer = backend.get("producer", {})
    binding = producer.get("source_binding", {})
    manifest = decode_json(originals["operator-build.json"])
    require(backend.get("profile") == PROFILE and backend.get("target") == TARGET
            and backend.get("source_scope") == SOURCE_SCOPE and backend.get("source_export_required") is True
            and backend.get("output_kinds") == ["object"] and backend.get("object_format") == "elf"
            and backend.get("candidate_import_format") == "core-json"
            and backend.get("core_schemas") == ["hepta.hia.program.v8"]
            and backend.get("workspace_modules") == 1 and backend.get("imports") == []
            and backend.get("codegen_kinds") == ["canonical"]
            and all(backend.get(field) is False for field in (
                "installed_worker_alias", "machine_plans", "evaluate_supported", "adopt_supported",
                "rollback_supported", "slot_invocation_supported", "target_execution_enabled",
                "whole_worker_self_hosted", "whole_native_delivery_qualified",
                "universal_backend_refinement_proved")), "discovery changed the finite source-object scope")
    require(producer.get("schema") == "hepta.hia.agent.complete-pipeline-producer.v1"
            and producer.get("profile") == PROFILE and producer.get("source_scope") == SOURCE_SCOPE
            and producer.get("codegen_backend") == "hia-native-complete-pipeline-source"
            and producer.get("administrator_selected") is True and producer.get("compile_only") is True
            and all(producer.get(field) is False for field in (
                "installed_worker_alias", "target_executed", "machine_refinement_proved",
                "whole_native_delivery_qualified", "default_backend_changed",
                "MCP_transport_qualification_claimed"))
            and digest(source_wire({"producer": producer, "worker_source_sha256": pins["worker_sha256"]}))
                == pins["backend_sha256"], "discovery lost its exact source producer identity")
    require(binding.get("schema") == "hepta.hia.agent.complete-pipeline-source-binding.v1"
            and binding.get("profile") == PROFILE and binding.get("source_scope") == SOURCE_SCOPE
            and binding.get("source_root") == selection[FIELDS[1]]
            and binding.get("source_manifest") == sources
            and binding.get("source_manifest_sha256") == digest(source_wire(sources))
            and binding.get("manifest_sha256") == selection[FIELDS[3]] == digest(originals["operator-build.json"])
            and binding.get("cold_report_sha256") == selection[FIELDS[5]] == digest(originals["cold-report.json"])
            and binding.get("executable_sha256") == manifest["executable_sha256"]
                == digest(originals["hia-workspace-compile"])
            and binding.get("image_sha256") == manifest["image_sha256"]
            and all(binding.get(field) is False for field in (
                "selection_implies_native_entry", "compiler_correctness_proved", "target_executed")),
            "discovery changed original source, manifest, cold or compiler bytes")
    return binding


def validate_originals(binding, observations, *, originals, source_binding, pins,
                       context, source, candidate, raw_core, canonical):
    require(set(observations) == set(binding.get("observations", {})) == ORIGINAL_NAMES
            and all(type(raw) is bytes for raw in observations.values()),
            "complete seven-original candidate inventory required")
    require(binding.get("schema") == "hepta.hia.agent.complete-pipeline-candidate-binding.v1"
            and binding.get("context") == context and binding.get("source") == source
            and binding.get("source_sha256") == source["sha256"] == digest(raw_core)
            and binding.get("canonical_core_sha256") == candidate["sha256"] == digest(canonical)
            and binding.get("installation") == pins and binding.get("profile") == PROFILE
            and binding.get("source_scope") == SOURCE_SCOPE
            and binding.get("target_executed") is False and binding.get("machine_refinement_proved") is False,
            "candidate originals lost their issued input, context or source scope")
    for name, raw in observations.items():
        require(binding["observations"][name]["sha256"] == digest(raw),
                "candidate original digest differs: " + name)
    require(all(observations[name] == raw for name, raw in originals.items())
            and decode_json(observations["source-binding.json"]) == source_binding,
            "candidate changed a complete operator original")
    framed = decode_json(observations["source-context.json"])
    require(framed.get("canonical_core_sha256") == candidate["sha256"]
            and framed.get("canonical_core_bytes") == len(canonical)
            and framed.get("workspace_sha256") == digest(observations["workspace.json"])
            and framed.get("workspace_bytes") == len(observations["workspace.json"])
            and framed.get("source_root") == source_binding["source_root"],
            "candidate source context differs from its complete original workspace")


def validate_delivery(emission, build, inventory, files, *, pins, context, candidate,
                      binding_ref, observations, verification):
    require(inventory.get("schema") == "hepta.hia.agent.complete-pipeline-build-files.v1"
            and inventory.get("installation") == pins and inventory.get("complete") is True
            and set(inventory.get("files", {})) == set(files) == {"core.o", "workspace.receipt.json"},
            "complete original object and producer receipt required")
    for name, raw in files.items():
        row = inventory["files"][name]
        require(type(raw) is bytes and row.get("byte_length") == str(len(raw))
                and row.get("sha256") == row.get("artifact", {}).get("sha256") == digest(raw),
                "raw pipeline file differs from its retained bytes: " + name)
    data = files["core.o"]
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HH", data, 16) == (1, 62), "delivery is not an x86-64 ELF object")
    flags = ("llvm_codegen_used", "external_assembler_used", "linker_used",
             "native_execution_observed", "adopted")
    require(emission.get("candidate") == candidate
            and emission.get("native_artifact", {}).get("sha256") == digest(data)
            and emission.get("codegen_backend") == "hia-native-complete-pipeline-source"
            and emission.get("complete_pipeline_source_profile") == PROFILE
            and emission.get("target_triple") == TARGET and emission.get("object_format") == "elf"
            and all(emission.get(field) is False for field in flags), "emission changed its unexecuted source scope")
    inner = decode_json(files["workspace.receipt.json"])
    require(build.get("schema") == "hepta.hia.agent.complete-pipeline-build.v1"
            and build.get("installation") == pins and build.get("context") == context
            and build.get("candidate") == candidate and build.get("core_sha256") == candidate["sha256"]
            and build.get("complete_pipeline_binding") == binding_ref
            and build.get("native_artifact") == emission["native_artifact"]
            and build.get("backend_profile") == emission["backend_profile"]
            and build.get("target_profile") == emission["target_profile"]
            and build.get("complete_pipeline_source_profile") == PROFILE
            and build.get("target_triple") == TARGET and build.get("object_format") == "elf"
            and build.get("codegen_backend") == "hia-native-complete-pipeline-source"
            and build.get("source_scope") == SOURCE_SCOPE and build.get("output_kind") == "object"
            and build.get("codegen", {}).get("kind") == "canonical"
            and build.get("verification_receipts") == [verification]
            and build.get("producer_receipt") == inner
            and build.get("producer_receipt_artifact") == inventory["files"]["workspace.receipt.json"]["artifact"]
            and all(build.get(field) is False for field in (*flags, "target_executed",
                "machine_refinement_proved", "inner_stream_bodies_retained"))
            and build.get("inner_stream_evidence") ==
                "original pipeline capture metadata only; no invented stderr body",
            "outer receipt changed its original proof, bytes, subject or limitations")
    manifest = decode_json(observations["operator-build.json"])
    source = inner.get("source_export", {})
    require(inner.get("schema") == "hepta.hia.core-workspace-pipeline-compilation.v1"
            and inner.get("status") == "NATIVE_LINKED_CORE_COMPILED"
            and inner.get("workspace_sha256") == digest(observations["workspace.json"])
            and inner.get("output_sha256") == digest(data)
            and inner.get("operator_manifest") == manifest
            and inner.get("manifest_sha256") == digest(observations["operator-build.json"])
            and inner.get("executable_sha256") == manifest["executable_sha256"]
            and all(inner.get(field) is True for field in (
                "mandatory_native_semantic_compiler", "sealed_code_descriptor",
                "mandatory_complete_primitive_Core_admission", "host_filesystem_build_install_custody"))
            and all(inner.get(field) is False for field in (
                "host_payload_decoder_materializer_renderer_and_semantic_checker",
                "whole_native_delivery_qualified", "production_activated"))
            and source.get("context") == decode_json(observations["source-context.json"])
            and all(source.get(field) is True for field in (
                "hosted_Core_admission_and_workspace_framing", "inner_native_payload_scope_only",
                "source_export_only", "object_only"))
            and all(source.get(field) is False for field in (
                "generated_object_executed", "operator_pin_is_correctness_proof",
                "machine_refinement_proved", "installed_worker_qualified", "Agent_MCP_integrated")),
            "inner receipt changed its complete native source payload or original limitations")
    sources = decode_json(observations["source-manifest.json"])
    loaded = source.get("loaded_source_sha256")
    required = source["context"].get("loaded_source_paths")
    require(type(loaded) is dict and type(required) is list and bool(required)
            and set(required) <= loaded.keys()
            and all(name in sources and sources[name] == value for name, value in loaded.items()),
            "native receipt lost the complete original loaded source closure")
    capture = inner.get("capture", {})
    wire = observations["workspace.json"]
    expected = {"execution": "sealed-memfd-exec", "runtime_executable_dependencies": [],
        "returncode": 0, "stdin_bytes": len(wire), "stdin_written_bytes": len(wire),
        "stdin_sha256": digest(wire), "stdout_bytes": len(data), "stdout_sha256": digest(data),
        "stderr_bytes": 0, "stderr_sha256": digest(b""), "stdout_complete": True,
        "stderr_complete": True, "leader_reaped": True}
    require(all(type(capture.get(key)) is type(value) and capture.get(key) == value
                for key, value in expected.items())
            and "source_control_observation" not in capture
            and type(capture.get("wall_seconds")) in (int, float)
            and math.isfinite(capture["wall_seconds"]) and 0 <= capture["wall_seconds"] <= 20,
            "delivery lacks the original completed native compiler capture")
    return inner


class ToolReadback:
    """Retain exact complete MCP bytes, including every page and issued digest."""
    def __init__(self, session, output, prepared_context=None):
        self.session, self.output, self.rows, self.total = session, output, [], 0
        self.prepared_context = prepared_context

    def read(self, ref, label):
        require(re.fullmatch("[a-z0-9_.-]+", label) is not None, "invalid retained artifact label")
        retained = (self.prepared_context.read(ref, label)
                    if self.prepared_context is not None else None)
        raw = retained[0] if retained is not None else self.session.read(ref, max_bytes=65536)
        self.total += len(raw)
        require(len(raw) <= 8 << 20 and self.total <= 64 << 20, "complete readback exceeds original bounds")
        require(digest(raw) == ref["sha256"], "complete tool readback digest differs")
        name = "read-%03d-%s.bin" % (len(self.rows) + 1, label)
        with (self.output / name).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        row = {"artifact": ref, "path": name, "bytes": len(raw), "sha256": digest(raw)}
        if retained is not None:
            row["retained_origin"] = retained[1]
        self.rows.append(row)
        write_json(self.output / "readback.json", self.rows)
        return raw

    def json(self, ref, label):
        return decode_json(self.read(ref, label))


def scene_inputs(examples, object_consumer=None):
    """Keep the compile-only workload entry bound to the selected Core."""
    if object_consumer is None:
        return encoded(examples["core"]), examples["workload"]
    core = object_consumer.fixture()
    workload = {**examples["workload"], "entry": core["exports"][0]}
    return encoded(core), workload


def run_scene(session, *, selection, originals, sources, pins, output, jobs, object_consumer=None,
              prepared_context=None):
    client, readback = session.client, ToolReadback(session, output, prepared_context)
    manifest = readback.json(session.discovery["manifest"], "manifest")
    require(manifest == session.manifest and manifest["installation"] == pins,
            "MCP discovery changed installation identity")
    backend = readback.json(manifest["profile_manifests"]["backend"], "backend")
    source_binding = validate_discovery(backend, selection=selection,
        originals=originals, sources=sources, pins=pins)
    catalog = readback.read(manifest["resources"]["tool_catalog"], "catalog")
    require(digest(catalog) == pins["catalog_sha256"] and len(decode_json(catalog)["tools"]) == 12,
            "MCP discovery changed the complete twelve-tool catalog")
    examples = readback.json(manifest["resources"]["examples"], "examples")
    require(examples.get("candidate_import_format") == "core-json"
            and examples["core"]["schema"] == "hepta.hia.program.v8"
            and examples["workload"]["schema"] == "hepta.hia.agent.compile-only-workload.v1"
            and examples["objective"]["required_claims"] == ["core_admission"]
            and examples["objective"]["require_net_benefit"] is False
            and examples.get("target_executed") is False, "issued example differs from source-object scope")
    # Upload inputs before starting the fixed context clock. Bulk readback is
    # after context-bound calls; no deadline is edited, suspended or replenished.
    raw_core, workload = scene_inputs(examples, object_consumer)
    source = session.artifact(raw_core.decode("utf-8"))
    context_result = session.freeze(workload, objective=examples["objective"],
        budget={"max_candidates": 16, "max_model_tokens": 0,
                "max_total_wall_ms": CONTEXT_WALL_MS, "max_native_wall_ms": NATIVE_WALL_MS,
                "max_memory_bytes": str(256 << 20)})
    candidate_args = session.arguments(change={"kind": "import", "format": "core-json", "source": source})
    candidate_response = client.call("hia_candidate", candidate_args)
    admitted, candidate = candidate_response["result"], candidate_response["result"]["candidate"]
    require(admitted.get("core_admitted") is True and admitted.get("behavior_equivalence_proved") is False
            and admitted.get("adopted") is False, "candidate overstated its Core admission")
    verify_args = session.arguments(candidate=candidate, base_program=None,
        validation_profile=session.profiles["validation"], subject={"kind": "core"}, claims=["core_admission"])
    verified_response = client.call("hia_verify", verify_args)
    verified = verified_response["result"]
    checks = verified.get("checks")
    require(type(checks) is list and len(checks) == 1 and checks[0].get("claim") == "core_admission"
            and checks[0].get("status") == "proved" and checks[0].get("subject", {}).get("kind") == "core"
            and checks[0].get("checker", {}).get("method") == "core_admission"
            and checks[0].get("checker", {}).get("installation") == pins
            and verified.get("complete_pipeline_source_profile") == PROFILE,
            "MCP verification changed its sole Core-admission claim")
    verification = verified["verification_receipt"]
    emit_args = session.arguments(candidate=candidate, backend_profile=session.backend,
        output_kind="object", codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
        verification_receipts=[verification])
    emitted_response = client.call("hia_emit", emit_args)
    emitted = emitted_response["result"]
    original_calls = [{"tool": tool, "arguments": args, "response": response} for tool, args, response in (
        ("hia_candidate", candidate_args, candidate_response), ("hia_verify", verify_args, verified_response),
        ("hia_emit", emit_args, emitted_response))]
    # Closed-scope refusals must not enter a worker or substitute budget errors.
    before = jobs()
    refusals = []
    bad_emit = {**emit_args, "request_key": session.key("shared-refusal"), "output_kind": "shared"}
    no_receipt = {**emit_args, "request_key": session.key("receipt-refusal"), "verification_receipts": []}
    bad_claim = {**verify_args, "request_key": session.key("machine-refusal"), "claims": ["encoding_check"],
        "subject": {"kind": "native_artifact", "backend_profile": session.backend,
            "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}}
    emission_refusal = "HIA complete pipeline source request requires canonical object emission with verification receipts"
    for tool, arguments, message in (
            ("hia_emit", bad_emit, emission_refusal), ("hia_emit", no_receipt, emission_refusal),
            ("hia_verify", bad_claim, "HIA complete pipeline source request admits only Core admission without base or machine claims"),
            ("hia_slot_status", session.arguments(context=False, target_slot="complete-pipeline-unexecuted"),
             "HIA complete pipeline source request does not admit execution, activation or slots")):
        response = client.call(tool, arguments, expected_status="rejected")
        require(response.get("error", {}).get("code") == "E_HIA_COMPLETE_PIPELINE_PROFILE"
                and response["error"].get("phase") == "runtime_admission"
                and response["error"].get("message") == message
                and "result" not in response, "closed source scope returned a different refusal")
        refusals.append({"tool": tool, "arguments": arguments, "response": response})
    require(jobs() == before, "a closed-scope refusal created an owner operation")
    context = readback.json(context_result["manifest"], "context")
    require(context.get("installation") == pins and context.get("baseline_program") is None
            and context.get("compile_only") is True and context.get("execution_workload") is False
            and context.get("complete_pipeline_source_profile") == PROFILE
            and context.get("complete_pipeline_source_entry") == workload["entry"]
            and context.get("budget", {}).get("max_total_wall_ms") == CONTEXT_WALL_MS
            and context["budget"].get("max_native_wall_ms") == NATIVE_WALL_MS,
            "context changed the existing source/native budgets or acquired execution authority")
    canonical = readback.read(candidate, "canonical-core")
    require(readback.read(source, "original-core") == raw_core, "original Core input changed")
    diagnostic = readback.json(admitted["diagnostics"], "candidate-diagnostic")
    binding_ref = diagnostic["complete_pipeline_binding"]
    binding = readback.json(binding_ref, "candidate-binding")
    require(set(binding.get("observations", {})) == ORIGINAL_NAMES
            and binding.get("entry") == workload["entry"],
            "original observations or compile-only entry binding differ")
    observations = {name: readback.read(ref, "original-" + name)
                    for name, ref in sorted(binding["observations"].items())}
    validate_originals(binding, observations, originals=originals, source_binding=source_binding,
        pins=pins, context=session.context, source=source, candidate=candidate, raw_core=raw_core, canonical=canonical)
    proof = readback.json(verification, "core-verification")
    evidence = readback.json(checks[0]["evidence_artifact"], "core-evidence")
    admission = evidence.get("complete_pipeline_admission", {})
    require(proof.get("schema") == "hepta.hia.agent.verification.v1" and proof.get("installation") == pins
            and proof.get("context") == session.context and proof.get("candidate") == candidate
            and proof.get("candidate_core_sha256") == candidate["sha256"] and proof.get("base_program") is None
            and proof.get("subject") == {"kind": "core"} and proof.get("checks") == checks
            and admission.get("complete_pipeline_binding") == binding_ref
            and admission.get("observations") == binding["observations"] and admission.get("source") == source,
            "retained Core admission lost the original source and candidate binding")
    build = readback.json(emitted["build_receipt"], "build-receipt")
    inventory = readback.json(build["raw_build_files"], "raw-inventory")
    require(set(inventory.get("files", {})) == {"core.o", "workspace.receipt.json"},
            "complete object output inventory required")
    files = {name: readback.read(row["artifact"], "output-" + name)
             for name, row in sorted(inventory["files"].items())}
    inner = validate_delivery(emitted, build, inventory, files, pins=pins, context=session.context,
        candidate=candidate, binding_ref=binding_ref, observations=observations, verification=verification)
    require(readback.read(emitted["native_artifact"], "native-object") == files["core.o"],
            "native artifact differs from the original producer bytes")
    scene = {"original_calls": original_calls, "refusals": refusals, "readback": readback.rows,
        "source_binding": source_binding, "candidate_binding": binding, "inner_receipt": inner,
        "generated_object_executed": False, "inner_limitations_preserved": True}
    if object_consumer is not None:
        scene["external_object_consumer"] = object_consumer.consume(core=decode_json(canonical),
            files=files, candidate=candidate, installation=pins)
        scene["generated_object_executed"] = True
    return scene


def bind_private_ssh(ssh, private, host):
    """Bind the owned listener to its exact client configuration, including on restart."""
    ssh.check_selection()
    require(ssh.started is True and type(ssh.port) is int and 1024 <= ssh.port <= 65535
            and ssh.target == f"ssh://{ssh.user.pw_name}@127.0.0.1:{ssh.port}" == host["ssh_target"]
            and host["allow_detached_fallback"] is False, "private loopback owner selection changed")
    expected = private / "ssh" / "ssh_config"
    require(ssh.ssh_config_file == expected and expected.resolve(strict=True) == expected
            and expected.is_file(), "private SSH requires its own original client config")
    require(not any(key.startswith(("SSH_", "GIT_SSH")) for key in ssh.env),
            "private SSH cannot inherit authentication settings")
    host["ssh_config_file"] = str(expected)


class PrivateTransport:
    """Check the private selection around owner RPCs as well as HIA tool calls."""
    def __init__(self, transport, check):
        self.transport, self.check = transport, check

    def __getattr__(self, name):
        return getattr(self.transport, name)

    def _invoke(self, method, *args):
        self.check()
        result = method(*args)
        self.check()
        return result

    def rpc(self, method, arguments):
        return self._invoke(self.transport.rpc, method, arguments)

    def call(self, tool, arguments):
        return self._invoke(self.transport.call, tool, arguments)

    def list_tools(self):
        return self._invoke(self.transport.list_tools)


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--environment-profile", choices=(GITHUB_ENVIRONMENT, EXISTING_DEV_ENVIRONMENT,
                        PRIVATE_LOCAL_ENVIRONMENT),
                        default=GITHUB_ENVIRONMENT)
    parser.add_argument("--existing-dev-ssh-target")
    parser.add_argument("--existing-dev-root", type=Path)
    parser.add_argument("--allow-private-local-sshd", action="store_true")
    parser.add_argument("--private-local-root", type=Path)
    parser.add_argument("--execute-reviewed-object", action="store_true",
        help="separately consume the reviewed loop/call fixture with the same-source HIA linker")
    continuation = parser.add_mutually_exclusive_group()
    continuation.add_argument("--prepare-reviewed-continuation", action="store_true",
        help="seal the successful default scene's original producer bytes for a later reviewed scene")
    continuation.add_argument("--prepared-context", type=Path,
        help="reuse only the shared original producer bytes from a completed default MCP scene")
    parser.add_argument("--expected-prepared-context-sha256")
    return parser


def main(argv=None):
    args = argument_parser().parse_args(argv)
    require(not args.prepare_reviewed_continuation or not args.execute_reviewed_object,
            "prepared continuation must retain the default identity scene")
    require((args.prepared_context is not None) == (args.expected_prepared_context_sha256 is not None)
            and (args.prepared_context is None or args.execute_reviewed_object),
            "prepared continuation requires its original SHA256 and the reviewed object consumer")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "qualification requires Python -I -B")
    runtime, runtime_source, hepta = args.runtime.resolve(), args.runtime_source.resolve(), args.hepta.resolve()
    private_local = args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT

    def reviewed_support():
        return load_reviewed_support(runtime_source, args.expected_runtime_source,
            include_object_consumer=args.execute_reviewed_object,
            include_prepared_context=args.prepare_reviewed_continuation or args.prepared_context is not None)

    support = reviewed_support() if private_local else None
    workspace = environment_workspace(args, os.environ, support)
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 host required")
    environment = preserved_environment(os.environ)
    os.umask(0o077)
    output = args.output.resolve()
    require(output.is_relative_to(workspace), "output must be in the explicitly selected qualification workspace")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)
    ssh = transport = client = journal = object_consumer = prepared_context = None
    continuation_module = None
    report = {"schema": "hepta.runtime.complete-pipeline-source-mcp.v1", "status": "STARTED", "checks": {},
        "environment_profile": args.environment_profile,
        "environment_observation": {"GITHUB_ACTIONS": os.environ.get("GITHUB_ACTIONS"),
                                    "RUNNER_ENVIRONMENT": os.environ.get("RUNNER_ENVIRONMENT")},
        "transport_sessions": [], "scope": {"producer_profile": PROFILE,
            "transport": "actual_stdio_mcp_to_original_owner_over_loopback_openssh",
            "source_export_required": True, "worker_json_and_journal": "hosted_python",
            "production_deployed": False, "whole_worker_native": False,
            "generated_object_executed": False, "machine_refinement_proved": False,
            "fresh_model_learning_test": False, "net_optimization_benefit_proved": False}}
    started = time.monotonic_ns()
    cleanup_errors = []

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        if client is not None:
            report["calls"] = client.records
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({"initialize": transport.initialized,
                "protocol": transport.protocol_records, "stderr": transport.stderr()})
            active, transport = transport, None
            active.close()
            save()

    def check_sources():
        observed = [support.source_import_inventory(root) for root in (hepta, runtime_source)]
        require(observed == report["python_source_imports"], "importable source changed during MCP qualification")
        if args.environment_profile in (EXISTING_DEV_ENVIRONMENT, PRIVATE_LOCAL_ENVIRONMENT) and ssh is not None:
            ssh.check_selection()
        if private_local and "runtime_config_sha256" in report:
            require(config_path.resolve(strict=True) == config_path
                    and digest(config_path.read_bytes()) == report["runtime_config_sha256"],
                    "private Runtime configuration changed during qualification")

    def checked_call(tool, arguments):
        if private_local:
            return transport.call(tool, arguments)
        check_sources()
        response = transport.call(tool, arguments)
        check_sources()
        return response

    try:
        save()
        if support is None:
            support = reviewed_support()
        continuation_module = getattr(support, "prepared_context", None)
        journal = (output / "calls.jsonl").open("xb")
        report["sources"] = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                             "hepta": support.source_identity(hepta, args.expected_hepta_source)}
        report["runtime_binary_sha256"] = digest(runtime.read_bytes())
        report["python"] = {"executable": sys.executable, "version": sys.version}
        report["python_source_imports"] = support.prepare_source_imports(
            [hepta, runtime_source], private / "qualification-import-cache")
        sys.path.insert(0, str(hepta))
        if args.environment_profile == EXISTING_DEV_ENVIRONMENT:
            ssh = support.ExistingDevSSH(private, output, environment, target=args.existing_dev_ssh_target)
            ssh.start()
            report["checks"]["existing_same_host_SSH_and_user_resource_properties"] = True
            save()
        compiler, cold_raw, report["cold_source_binding"] = support.admit_cold_compiler(hepta, args.cold_report)
        from tools import build_hia_core_workspace_pipeline as builder
        from tools.hia_agent_native_qualification import ToolClient, Session
        from tools.hia_agent_native_transport import MCPStdio
        sources = builder.current_sources()
        current = {key: report[key] for key in ("sources", "runtime_binary_sha256",
            "python_source_imports", "cold_source_binding", "python", "environment_profile")}
        if args.prepared_context is not None:
            require(args.prepared_context.is_absolute() and args.prepared_context.is_relative_to(workspace)
                    and not args.prepared_context.is_relative_to(output),
                    "prepared context must be a distinct original in the selected workspace")
            prepared_context = continuation_module.PreparedContext(sys.modules[__name__], args.prepared_context,
                args.expected_prepared_context_sha256, current=current, sources=sources,
                cold_path=args.cold_report.resolve(), cold_raw=cold_raw)
            executable = prepared_context.root / "native-pipeline" / "hia-workspace-compile"
        else:
            executable = builder.build(output / "native-pipeline", compiler, args.cold_report.resolve())
        manifest = executable.parent / "build.json"
        selection = selection_fields(hepta, manifest, args.cold_report.resolve())
        if prepared_context is not None:
            require(selection == prepared_context.report["selection"],
                    "continued producer differs from its original source selection")
        originals = {"operator-build.json": manifest.read_bytes(), "cold-report.json": cold_raw,
                     "hia-workspace-compile": executable.read_bytes(), "source-manifest.json": source_wire(sources)}
        command = installation_command(sys.executable, hepta, selection)
        installed = support.retained_selfhost_command(command, directory=output, label="installation",
            environment=environment, timeout=30, stdout_limit=131072, working_directory=hepta)
        require(installed.returncode == 0 and installed.stderr == b"", "actual source worker installation failed")
        pins = decode_json(installed.stdout)
        require(set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                and all(re.fullmatch("[0-9a-f]{64}", value) is not None for value in pins.values())
                and pins["catalog_sha256"] == digest((hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes())
                    == digest((runtime_source / "src/mcp/hia_tool_catalog.json").read_bytes()),
                "actual source worker and Runtime do not share the complete catalog")
        if prepared_context is not None:
            require(pins == prepared_context.report["installation"],
                    "continued producer differs from its original actual installation")
            report["prepared_context"] = prepared_context.summary()
            report["checks"]["prepared_original_source_bytes_and_owner_custody_revalidated"] = True
        report.update(selection=selection, installation=pins)
        report["checks"]["actual_matching_cold_pipeline_and_worker_installation"] = True
        save()
        if args.execute_reviewed_object:
            consumer_path = runtime_source / "tests" / "hia_complete_pipeline_object_consumer.py"
            require(consumer_path.resolve() == consumer_path and consumer_path.is_file(),
                    "reviewed source consumer must be an original regular source path")
            consumer_spec = importlib.util.spec_from_file_location("hia_complete_pipeline_object_consumer", consumer_path)
            require(consumer_spec is not None and consumer_spec.loader is not None,
                    "reviewed source consumer is unavailable")
            consumer_module = importlib.util.module_from_spec(consumer_spec)
            exec(compile(support.reviewed_object_consumer_source, str(consumer_path), "exec"),
                 consumer_module.__dict__)
            object_consumer = consumer_module.PreparedConsumer(hepta=hepta, runtime_source=runtime_source,
                compiler=compiler, cold_report=args.cold_report.resolve(), output=output / "object-consumer",
                private=private, environment=environment, support=support,
                expected_runtime_source=args.expected_runtime_source)
            check_sources()
            report["checks"]["same_source_HIA_static_linker_and_independent_Core_controls"] = True
            save()
        if private_local:
            # Retain ownership before start so partial setup also reaches close().
            ssh = support.private_local_ssh_fixture(runtime_source, args.expected_runtime_source,
                                                    private, output, environment)
            report["private_local_ssh_fixture_sha256"] = ssh.source_sha256
            ssh.start()
        elif args.environment_profile == GITHUB_ENVIRONMENT:
            ssh = support.DisposableSSH(private, output, environment)
            ssh.start()
        config = {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
            "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": ssh.target, "platform": "linux",
                "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
                "allow_job_network": True, "allow_detached_fallback": False,
                "allowed_read_path_prefixes": [str(hepta), str(output), str(private),
                    str(args.cold_report.resolve().parent), str(Path(sys.executable).parent), "/usr/bin"]
                    + ([str(prepared_context.root)] if prepared_context is not None else []),
                "allowed_write_path_prefixes": [str(private), str(output)]}},
            "hia_worker": {"host": "loopback", "python_executable": sys.executable,
                "working_directory": str(hepta), "state_root": str(private / "worker-state"),
                "artifact_roots": [str(inputs)], **pins, **selection,
                "timeout_seconds": WORKER_WALL_SECONDS, "memory_max_bytes": 1073741824}}
        if private_local:
            bind_private_ssh(ssh, private, config["hosts"]["loopback"])
            report["checks"]["private_same_user_host_and_resource_properties_observed"] = True
        config_path = output / "runtime-config.json"
        write_json(config_path, config)
        if private_local:
            raw = config_path.read_bytes()
            require(decode_json(raw) == config, "private Runtime configuration differs from selection")
            report["runtime_config_sha256"] = digest(raw)
            save()

        def open_transport():
            check_sources()
            if private_local:
                require(digest(runtime.read_bytes()) == report["runtime_binary_sha256"],
                        "private Runtime binary changed before MCP launch")
            actual = MCPStdio([str(runtime), "mcp", "--path", str(output), "--runtime-config", str(config_path)],
                cwd=runtime_source, env=ssh.env, timeout=180)
            if not private_local:
                return actual
            try:
                check_sources()
            except BaseException:
                actual.close()
                raise
            return PrivateTransport(actual, check_sources)

        transport = open_transport()
        listing = transport.list_tools()
        sys.path.insert(0, str(runtime_source / "deploy"))
        from hia_mcp_catalog import freeze, verify_native
        verify_native(listing)
        require(decode_json((runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes()) == freeze(),
                "frozen registered HIA family contract differs")
        report["tools_list"] = listing
        report["checks"]["actual_tools_list_and_registered_family"] = True
        client = ToolClient(checked_call, catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            journal=lambda event: support.record(journal, event))
        session = Session(client, prefix="complete-pipeline-source")
        scene = run_scene(session, selection=selection, originals=originals, sources=sources,
            pins=pins, output=output, jobs=lambda: support.job_ids(transport, journal),
            object_consumer=object_consumer, prepared_context=prepared_context)
        report["scene"] = scene
        report["checks"]["actual_MCP_candidate_Core_proof_native_object_and_complete_originals"] = True
        if object_consumer is not None:
            report["checks"]["actual_MCP_object_HIA_linked_and_three_native_results"] = True
            report["scope"]["generated_object_executed"] = True
            report["scope"]["execution_authority"] = "separate_explicit_reviewed_fixture_consumer"
        captures = {row["tool"]: support.retain_selected_worker_report(transport, config, row, pins,
            output, journal, directory_name="worker-" + row["tool"]) for row in scene["original_calls"]}
        require(len({item["owner"]["id"] for item in captures.values()}) == 3,
                "candidate, Core proof and emission lost their three original owners")
        report["original_workers"] = captures
        if continuation_module is not None:
            for row in scene["original_calls"]:
                continuation_module.retain_worker(sys.modules[__name__], config, row, pins,
                    captures[row["tool"]], output)
        report["checks"]["complete_original_worker_reports_and_confirmed_terminals"] = True
        before = support.job_ids(transport, journal)
        for row in scene["original_calls"]:
            require(client.call(row["tool"], row["arguments"]) == row["response"], "completed MCP replay changed its original result")
        require(support.job_ids(transport, journal) == before, "completed replay created another worker")
        close_transport()
        transport = open_transport()
        for row in scene["original_calls"]:
            require(client.call(row["tool"], row["arguments"]) == row["response"], "restart replay changed its original result")
            owner = captures[row["tool"]]["owner"]["id"]
            status = support.generic_call(transport, "process_status", {"host": "loopback", "job_id": owner}, journal)
            require(status.get("job_id") == owner and status.get("state") == "succeeded"
                    and status.get("exit_code") == 0 and status.get("terminal_publication_confirmed") is True,
                    "restart lost the original confirmed terminal owner")
            if continuation_module is not None:
                process = decode_json(continuation_module.read_original(
                    output / ("worker-" + row["tool"]) / "process-request.json"))
                continuation_module.validate_terminal(status, owner, process["launch_nonce"])
                continuation_module.create(output / ("worker-" + row["tool"]) / "terminal-after-restart.json",
                    encoded(status) + b"\n")
        require(support.job_ids(transport, journal) == before, "restart replay launched a replacement worker")
        report["checks"]["same_key_and_restart_keep_original_jobs_results_and_terminals"] = True
        require(builder.current_sources() == sources and manifest.read_bytes() == originals["operator-build.json"]
                and executable.read_bytes() == originals["hia-workspace-compile"]
                and args.cold_report.read_bytes() == cold_raw, "original source-pipeline inputs changed")
        report["sources_after"] = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                                   "hepta": support.source_identity(hepta, args.expected_hepta_source)}
        require(report["sources_after"] == report["sources"], "qualification source identity changed")
        report["checks"]["fixed_sources_and_original_inputs_preserved"] = True
        if prepared_context is not None:
            prepared_context.check_preserved()
            require(digest(runtime.read_bytes()) == report["runtime_binary_sha256"],
                    "continued Runtime binary changed during qualification")
            report["prepared_context"] = prepared_context.summary()
        if private_local:
            check_sources()
            require(digest(runtime.read_bytes()) == report["runtime_binary_sha256"],
                    "private Runtime binary changed during qualification")
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if object_consumer is not None:
            consumer_report = output / "object-consumer" / "report.json"
            if consumer_report.is_file():
                try:
                    report["external_object_consumer"] = decode_json(consumer_report.read_bytes())
                    report["scope"]["generated_object_executed"] = (
                        report["external_object_consumer"].get("generated_object_executed") is True)
                except Exception as exc:
                    cleanup_errors.append("external consumer original report: " + str(exc))
        if report["status"] != "PASS" and transport is not None:
            try:
                ids = support.job_ids(transport, journal)
                report["cleanup_original_job_ids"] = ids
                report["failed_worker_outputs"] = []
                unknown = {row["response"]["operation"]["job_id"] for row in (client.records if client else [])
                    if row.get("response", {}).get("status") == "unknown"
                    and isinstance(row["response"].get("operation"), dict)
                    and row["response"]["operation"].get("host") == "loopback"
                    and isinstance(row["response"]["operation"].get("job_id"), str)}
                require(unknown <= set(ids), "unknown result named a foreign owner operation")
                for job_id in ids:
                    status = support.generic_call(transport, "process_status", {"host": "loopback", "job_id": job_id}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        support.generic_call(transport, "process_cancel", {"host": "loopback", "job_id": job_id}, journal)
                        status = support.generic_call(transport, "process_wait",
                            {"host": "loopback", "job_id": job_id, "timeout_seconds": 30}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        cleanup_errors.append("original job termination unconfirmed: " + job_id)
                    if status.get("state") != "succeeded" or job_id in unknown:
                        report["failed_worker_outputs"].append(support.retain_failed_worker_output(
                            transport, job_id, output, journal, directory_name="failed-" + job_id))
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
        if prepared_context is not None:
            try:
                prepared_context.check_preserved()
                report["prepared_context"] = prepared_context.summary()
            except Exception as exc:
                cleanup_errors.append("prepared original preservation: " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        save()
        if journal is not None:
            journal.close()
    prepared_publication = None
    if args.prepare_reviewed_continuation and report["status"] == "PASS":
        try:
            prepared_publication = continuation_module.publish(sys.modules[__name__], output,
                current=current, sources=sources, cold_path=args.cold_report.resolve(), cold_raw=cold_raw)
        except BaseException as exc:
            report["status"] = "HOLD"
            report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
            save()
    print(json.dumps({"status": report["status"], "output": str(output / "report.json"),
        "checks": report["checks"], "prepared_context": prepared_publication}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

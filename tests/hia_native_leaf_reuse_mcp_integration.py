#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the separate v3 ABI/reuse profile through ordinary Rust stdio MCP.

The original v1 consumer is unchanged. This gate observes the actual native
producer capture, ABI_REUSE supplied-byte proofs, and each fresh load/call.
The fixed lease consumer runs as a real Runtime process owner. Neither a
retained proof nor this qualification report grants future execution authority.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import traceback

DRIVER = "tests/hia_native_leaf_reuse_mcp_integration.py"
SUPPORT = "tests/hia_native_helper_mcp_integration.py"
COMMON = "tests/hia_complete_pipeline_mcp_integration.py"
DELIVERY = "selfhost-scalar-leaf-reuse-v3"
EXECUTION = "selfhost-scalar-leaf-reuse-execution-v3"
METHOD = "independent_selfhost_scalar_leaf_reuse_validation"
POLICY = "hia.safe-core.pure-u8-scalar-leaf.abi-reuse.v1"
ARTIFACT_PROFILE = "hia.safe-core.pure-u8-scalar-leaf.abi-reuse.supplied-elf.x86_64.v1"
LAYOUT = "hia.safe-core.pure-u8-scalar-leaf.elf.x86_64.v1"
SERVICE_PROFILE = "hia.agent.selfhost-pure-u8-scalar-leaf-reuse-shared.x86_64.v3"
PRODUCER_PROFILE = "hepta.hia.native-pure-u8-leaf-producer.x86_64.v3"
CATALOG_SHA256 = "0a5897f6b31fed8cb45fba045573061c74b1da3bc63ec40ac9eb0c60f0bfdb56"
CONTEXT_WALL_MS = 120000
NATIVE_WALL_MS = 10000
CHILD_MEMORY_BYTES = 536870912
WORKER_WALL_SECONDS = 120
WORKER_MEMORY_BYTES = 1073741824
GITHUB_ENVIRONMENT = "github-disposable-ssh-v1"
EXISTING_DEV_ENVIRONMENT = "existing-dev-ssh-v1"
SLOT = "runtime-native-leaf-reuse-v3"
CONSUMER_SCHEMA = "hepta.runtime.native-leaf-reuse-lease-consumer.v3"
CONSUMER_REQUEST = "hepta.runtime.native-leaf-reuse-lease-request.v3"
HIGH_WORDS = ["0", "256", "9223372036854775808", "18446744073709551360"]
OBLIGATIONS = (
    ("caller_contract_nonvacuous", "sat"),
    ("machine_memory_access_bounds", "unsat"),
    ("sysv_stack_alignment_and_preservation", "unsat"),
    ("all_inputs_reach_a_terminal_model_outcome", "unsat"),
    ("core_to_final_image_return_abort_and_caller_bytes", "unsat"),
)
PRODUCER_CLAIMS = {
    "native_frame_and_plan_admission": True, "native_abi_and_operand_reuse_admission": True,
    "native_instruction_and_elf_bytes": True, "python_emitter_used": False,
    "python_register_allocator_used": False, "external_assembler_used": False,
    "external_linker_used": False, "fallback_used": False, "compiler_executed": True,
    "generated_program_executed": False, "independent_final_byte_proof": False,
    "operator_pin_is_correctness_proof": False, "whole_language_soundness_proved": False,
    "production_mcp_activated": False,
}
LINKED_CLAIMS = {
    "native_compiler_executed": True, "python_emitter_used": False, "fallback_used": False,
    "external_assembler_used": False, "external_linker_used": True,
    "explicit_complete_register_plan": True, "explicit_abi_and_operand_reuse_plan": True,
    "python_register_allocator_used": False, "implicit_profitability_optimizer_used": False,
    "fresh_independent_actual_byte_validation": True, "generated_program_executed": False,
    "actual_loaded_bytes_observed": False, "serialized_receipt_authorizes_execution": False,
    "whole_worker_self_hosted": False, "whole_language_soundness_proved": False,
    "loaded_python_correspondence_proved": False, "mcp_profile_enabled": True,
    "production_activated": False,
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def identical(left, right):
    """JSON identities must not coerce booleans into integer evidence."""
    return encoded(left) == encoded(right)


def digest(raw):
    return sha256(raw).hexdigest()


def is_digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def decode_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key in original evidence")
            result[key] = value
        return result

    def constant(_value):
        raise RuntimeError("nonfinite JSON number in original evidence")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def write_json(path, value):
    with Path(path).open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def retain_bytes(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def reference(value):
    require(type(value) is dict and set(value) == {"id", "sha256", "uri"}
            and type(value["id"]) is str and bool(value["id"])
            and is_digest(value["sha256"])
            and value["uri"] == "hia://artifacts/" + value["id"],
            "artifact reference lost its original identity")
    return value


def load_reviewed_support(runtime_source, expected):
    """Import only exact tracked source, without accepting timestamp-valid pyc."""
    require(re.fullmatch("[0-9a-f]{40}", expected) is not None, "exact Runtime commit required")
    observed = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
        "rev-parse", "HEAD"], text=True, timeout=10).strip()
    require(observed == expected and Path(__file__).resolve() == runtime_source / DRIVER,
            "qualification driver is not the selected Runtime source")
    admitted = {}
    for name in (DRIVER, SUPPORT, COMMON):
        path = runtime_source / name
        require(path.is_file() and not path.is_symlink(), "qualification code must be an ordinary file")
        raw = path.read_bytes()
        blob = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        entry = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
            "ls-tree", "-z", "HEAD", "--", name], timeout=10)
        require(entry in {(mode + " blob " + blob + "\t" + name + "\0").encode()
                         for mode in ("100644", "100755")}, "qualification source changed: " + name)
        admitted[name] = raw
    modules = []
    for name, label in ((SUPPORT, "hia_reuse_transport_support"), (COMMON, "hia_reuse_environment_support")):
        module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(label, runtime_source / name))
        exec(compile(admitted[name], str(runtime_source / name), "exec"), module.__dict__)
        modules.append(module)
    return (*modules, {name: digest(raw) for name, raw in admitted.items()})


def validate_pair(runtime_source, hepta, expected_hepta, pins):
    selected = decode_json((runtime_source / "config/hia-source-pair.json").read_bytes())
    require(selected.get("hepta_source_sha") == expected_hepta,
            "Hepta commit differs from the selected published Runtime source pair")
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(is_digest(value) for value in pins.values()), "three exact installation pins required")
    left = (hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()
    right = (runtime_source / "src/mcp/hia_tool_catalog.json").read_bytes()
    require(left == right and digest(left) == pins["catalog_sha256"] == CATALOG_SHA256
            and len(decode_json(left)["tools"]) == 12, "the two sources do not share the v3 twelve-tool catalog")


def proof_scope():
    """Expected checker/solver identities come from the admitted current source."""
    import z3
    from hepta import hia_safe_core as core
    from hepta.hia_selfhost_leaf_reuse_proof import assumptions, claims
    return {"source_identity": core._checker_source_identity(), "solver": core._solver_identity(z3),
            "property": core.ARTIFACT_PROPERTY, "assumptions": assumptions(), "claims": claims(),
            "limits": core.LIMITS, "unproved_obligations": core.UNPROVED_OBLIGATIONS}


def validate_queries(validation, queries, query_data):
    rows = validation.get("obligations")
    require(type(rows) is list and len(rows) == len(OBLIGATIONS)
            and type(queries) is list and len(queries) == len(OBLIGATIONS),
            "v3 proof omitted its complete five-obligation inventory")
    for index, (row, query, (name, expected)) in enumerate(zip(rows, queries, OBLIGATIONS)):
        require(type(row) is dict and type(query) is dict
                and row.get("name") == name and row.get("expected") == row.get("result") == expected
                and row.get("query_file") == query.get("name") == f"{index:02d}-{name}.smt2"
                and is_digest(row.get("query_sha256"))
                and row["query_sha256"] == query.get("sha256") == reference(query.get("artifact"))["sha256"]
                and type(query_data.get(query["sha256"])) is bytes
                and digest(query_data[query["sha256"]]) == query["sha256"],
                "v3 proof query order, original bytes or result differs")


def validate_raw_proof(validation, subject, queries, query_data, *, scope, image_binding):
    require(type(validation) is dict and validation.get("schema") == "hepta.hia.safe-core-machine-validation.v1"
            and validation.get("profile") == validation.get("artifact_input_profile") == ARTIFACT_PROFILE
            and validation.get("validation_mode") == "independent_supplied_bytes"
            and identical(validation.get("subject"), subject)
            and subject.get("artifact_layout") == LAYOUT and subject.get("scalar_instruction_profile") == POLICY
            and subject.get("foreign_buffer_exports") == []
            and validation.get("core_schema") == "hepta.hia.program.v8"
            and validation.get("core_sha256") == subject["core_sha256"]
            and validation.get("input_sha256") == subject["input_sha256"]
            and validation.get("function") == subject["entry_symbol"] == "transform"
            and validation.get("foreign_buffer_exports") == []
            and validation.get("backend_implementation_sha256") is None
            and validation.get("ok") is True and validation.get("complete") is True
            and validation.get("status") == "smt_validated", "proof is not a complete exact ABI_REUSE subject")
    checker = {"name": "hepta.hia_safe_core.validate_safe_core_artifact",
        "source_identity": scope["source_identity"], "solver": scope["solver"], "producer_reemission_used": False}
    require(identical(validation.get("checker"), checker) and all(identical(validation.get(key), scope[key]) for key in (
        "source_identity", "solver", "property", "assumptions", "claims", "limits", "unproved_obligations")),
        "proof changed its checker, solver, assumptions or finite claim scope")
    require(identical(validation.get("image_binding"), image_binding)
            and image_binding.get("object_sha256") == subject["object_sha256"]
            and image_binding.get("final_image_sha256") == subject["final_image_sha256"]
            and image_binding.get("entry_symbol") == subject["entry_symbol"]
            and image_binding.get("layout") == LAYOUT
            and image_binding.get("dynamic_imports") == [] and image_binding.get("relocations") == [],
            "proof does not bind the actually retained object and final ELF")
    validate_queries(validation, queries, query_data)


def validate_capture(build, receipt, linked, proof, evidence, object_bytes, final_bytes,
                     query_data, *, pins, producer, manifest, manifest_sha, cold_sha,
                     plan, frame, scope, image_binding):
    """Consume v3 evidence independently; a v1 report cannot be relabelled."""
    require(type(frame) is bytes and 64 <= len(frame) <= 4352 and frame[:8] == b"HIALFV03",
            "native capture requires its actual v3 frame")
    header = struct.unpack_from("<8Q", frame)
    require(header[1] == 3 and header[6:] == (7, 0) and len(frame) == 64 + 64 * header[2] + header[4]
            and frame[-header[4]:] == b"transform", "v3 frame lost its explicit SysV ABI")
    require(set(plan) == {"schema", "profile", "core_sha256", "value_registers", "constant_forms",
                        "operation_forms", "operand_reuse", "abi_registers"}
            and plan["schema"] == "hepta.hia.scalar-leaf-plan.v3"
            and plan["profile"] == "hepta.hia.pure-u8-sysv-leaf.x86_64.v3"
            and plan["abi_registers"] == {"parameter": "rdi", "result": "rax"}
            and "reuse_dying_lhs" in plan["operand_reuse"].values(),
            "reviewed scene did not retain explicit v3 ABI and operand reuse")
    plan_sha, object_sha, final_sha = digest(encoded(plan)), digest(object_bytes), digest(final_bytes)
    selected = {"producer_manifest_sha256": manifest_sha,
        "producer_executable_sha256": manifest["executable_sha256"], "producer_image_sha256": manifest["image_sha256"],
        "producer_source_sha256": manifest["source_sha256"], "compiler_sha256": manifest["compiler_sha256"],
        "cold_report_sha256": cold_sha}
    require(manifest.get("schema") == "hepta.hia.native-scalar-leaf-producer.v3"
            and manifest.get("cold_report_sha256") == cold_sha
            and producer.get("schema") == "hepta.hia.agent.scalar-leaf-reuse-producer.v3"
            and producer.get("manifest_schema") == manifest["schema"] and producer.get("profile") == PRODUCER_PROFILE
            and producer.get("kind") == "selfhost" and producer.get("target") == "x86_64-unknown-linux-gnu"
            and producer.get("delivery_profile") == DELIVERY and producer.get("execution_profile") == EXECUTION
            and producer.get("scalar_instruction_profile") == POLICY and producer.get("whole_worker_self_hosted") is False
            and all(producer.get(key) == value for key, value in selected.items())
            and digest(encoded({"producer": producer, "worker_source_sha256": pins["worker_sha256"]})) == pins["backend_sha256"],
            "v3 producer is not the operator-selected cold/source identity")
    require(build.get("codegen_backend") == "hia-selfhost" and build.get("selfhost_delivery_profile") == DELIVERY
            and build.get("linker_used") is True and all(build.get(key) is False for key in (
                "llvm_codegen_used", "external_assembler_used", "native_execution_observed", "adopted")),
            "v3 publication changed its nonexecution scope")
    native, raw = receipt.get("native_build", {}), receipt.get("native_build", {}).get("producer_receipt", {})
    require(receipt.get("schema") == "hepta.hia.agent.build.v3" and receipt.get("installation") == pins
            and receipt.get("candidate") == build.get("candidate")
            and receipt.get("native_artifact") == build.get("native_artifact")
            and receipt.get("backend_profile") == build.get("backend_profile")
            and receipt.get("output_kind") == native.get("kind") == "shared"
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("delivery_profile") == native.get("delivery_profile") == DELIVERY
            and receipt.get("codegen", {}).get("kind") == "explicit_scalar_leaf"
            and reference(receipt["codegen"].get("plan"))["sha256"] == plan_sha
            and receipt.get("machine_plan") == plan
            and native.get("schema") == "hepta.hia.agent.selfhost-leaf-reuse-build.v3"
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and native.get("scalar_instruction_profile") == raw.get("scalar_instruction_profile") == POLICY
            and native.get("build_deadline_met") is True
            and native.get("core_sha256") == raw.get("core_sha256") == plan["core_sha256"]
            and native.get("input_sha256") == raw.get("input_sha256")
            and native.get("machine_plan_sha256") == raw.get("machine_plan_sha256") == plan_sha
            and receipt.get("object_artifact") == native.get("object_artifact")
            and reference(native.get("object_artifact"))["sha256"] == object_sha
            and native.get("object_sha256") == raw.get("object_sha256") == object_sha
            and native.get("artifact_sha256") == reference(build.get("native_artifact"))["sha256"] == final_sha
            and native.get("foreign_buffer_exports") == [], "v3 build lost its original Core/plan/object/final binding")
    require(raw.get("schema") == "hepta.hia.native-scalar-leaf-emission.v3"
            and raw.get("status") == "native_emitted_not_executed" and raw.get("profile") == PRODUCER_PROFILE
            and all(raw.get(key) == value for key, value in selected.items())
            and raw.get("frame_sha256") == digest(frame) and type(raw.get("object_bytes")) is int
            and raw["object_bytes"] == len(object_bytes)
            and type(raw.get("kernel_executable_seals")) is int and raw["kernel_executable_seals"] & 15 == 15
            and identical(raw.get("claims"), PRODUCER_CLAIMS), "v3 raw producer capture or claims differ")
    capture = raw.get("capture", {})
    require(capture.get("execution") == "sealed-memfd-exec" and type(capture.get("returncode")) is int
            and capture["returncode"] == 0 and all(capture.get(key) is True for key in (
                "leader_reaped", "stdout_complete", "stderr_complete"))
            and all(type(capture.get(key)) is int for key in ("stderr_bytes", "stdin_written_bytes", "stdout_bytes"))
            and capture.get("stderr_bytes") == 0 and capture.get("stdin_sha256") == digest(frame)
            and capture.get("stdin_written_bytes") == len(frame) and capture.get("stdout_sha256") == object_sha
            and capture.get("stdout_bytes") == len(object_bytes), "v3 native process did not capture the actual frame/object")
    require(linked.get("schema") == "hepta.hia.native-scalar-leaf-reuse-shared-build.v3"
            and linked.get("profile") == "hepta.hia.selfhost-pure-u8-scalar-leaf-reuse-shared.x86_64.v3"
            and linked.get("ok") is True and linked.get("kind") == "shared"
            and linked.get("status") == "independently_smt_validated_not_executed"
            and linked.get("artifact_layout") == LAYOUT and linked.get("scalar_instruction_profile") == POLICY
            and linked.get("core_sha256") == plan["core_sha256"]
            and linked.get("input_sha256") == native["input_sha256"] and linked.get("machine_plan_sha256") == plan_sha
            and linked.get("object_bytes_hex") == object_bytes.hex() and linked.get("object_sha256") == object_sha
            and type(linked.get("object_bytes")) is int and linked["object_bytes"] == len(object_bytes)
            and linked.get("artifact_sha256") == final_sha
            and type(linked.get("artifact_bytes")) is int and linked["artifact_bytes"] == len(final_bytes)
            and identical(linked.get("producer"), producer)
            and identical(linked.get("producer_receipt"), raw) and identical(linked.get("claims"), LINKED_CLAIMS),
            "v3 linked receipt changed the actual bytes or ABI/reuse scope")
    checks = proof.get("checks")
    require(type(checks) is list and len(checks) == 1, "v3 refinement requires exactly one requested check")
    check = checks[0]
    require(check.get("claim") == "lowering_refinement" and check.get("status") == "proved"
            and check.get("checker", {}).get("method") == METHOD and check["checker"].get("installation") == pins
            and check.get("subject", {}).get("native_artifact") == build["native_artifact"]
            and check["subject"].get("build_receipt") == build["build_receipt"]
            and check.get("global_safety_proved") is False and check.get("execution_authority_granted") is False,
            "v3 requested refinement lost its method, exact subject or finite authority")
    binding = evidence.get("artifact_binding", {})
    require(evidence.get("method") == METHOD and evidence.get("profile") == ARTIFACT_PROFILE
            and evidence.get("service_profile") == SERVICE_PROFILE and evidence.get("outcome") == "proved"
            and evidence.get("deadline_met") is True and evidence.get("delivery_profile") == DELIVERY
            and evidence.get("scalar_instruction_profile") == POLICY
            and evidence.get("source_identity") == scope["source_identity"]
            and evidence.get("checker_sha256") == digest(encoded(scope["source_identity"]))
            and evidence.get("solver") == scope["solver"]
            and binding.get("native_artifact") == build["native_artifact"]
            and binding.get("build_receipt") == build["build_receipt"]
            and binding.get("object_artifact") == native["object_artifact"]
            and binding.get("object_sha256") == object_sha and binding.get("final_image_sha256") == final_sha
            and binding.get("machine_plan_sha256") == plan_sha and binding.get("artifact_layout") == LAYOUT
            and binding.get("scalar_instruction_profile") == POLICY, "v3 proof evidence changed its original subject")
    subject = {"core_sha256": plan["core_sha256"], "input_sha256": native["input_sha256"],
        "object_sha256": object_sha, "final_image_sha256": final_sha, "entry_symbol": "transform",
        "foreign_buffer_exports": [], "artifact_layout": LAYOUT, "scalar_instruction_profile": POLICY}
    for validation, queries in ((linked.get("validation"), native.get("linked_validation_queries")),
                                (evidence.get("validation"), evidence.get("queries"))):
        validate_raw_proof(validation, subject, queries, query_data, scope=scope, image_binding=image_binding)
    return subject


def validate_execution_run(run, *, artifact, execution_subject, raw_subject, image_binding,
                           pins, cases, query_data, scope):
    require(run.get("status") == "returned" and run.get("termination_confirmed") is True
            and run.get("started") is True and type(run.get("returncode")) is int and run["returncode"] == 0
            and run.get("selfhost_execution_profile") == EXECUTION
            and run.get("execution_subject") == reference(execution_subject),
            "v3 execution lost its original successful child or subject")
    report = run.get("report", {})
    require(report.get("schema") == "hepta.hia.agent.selfhost-scalar-leaf-reuse-execution-observation.v3"
            and report.get("artifact_sha256") == reference(artifact)["sha256"]
            and report.get("selfhost_execution_profile") == EXECUTION
            and report.get("execution_subject") == execution_subject
            and identical(report.get("source_identity"), {"worker_sha256": pins["worker_sha256"],
                "catalog_sha256": pins["catalog_sha256"], "checker_source_identity": scope["source_identity"]})
            and type(report.get("worker_pid")) is int and report["worker_pid"] > 0
            and all(report.get(key) is True for key in ("fresh_execution_process", "core_dump_disabled",
                "fresh_supplied_byte_validation", "complete", "admitted", "native_code_executed",
                "original_child_deadline_met", "full_rax_observed"))
            and report.get("successor_process_reuse") is False and report.get("retained_receipt_authorizes_execution") is False
            and report.get("memory_observation") == "read-only-current-process-descriptor"
            and all(type(report.get(key)) is int for key in (
                "planned_cases", "completed_cases", "measured_calls", "warmup", "repetitions", "abi_probe_calls"))
            and report.get("planned_cases") == report.get("completed_cases") == report.get("measured_calls") == len(cases)
            and report.get("warmup") == 0 and report.get("repetitions") == 1
            and report.get("abi_probe_calls") == 4 * len(cases) and report.get("argument_high_bit_patterns") == HIGH_WORDS,
            "v3 execution lacks fresh proof/load, complete RAX or original scope")
    validation = report.get("validation")
    validate_raw_proof(validation, raw_subject, run.get("execution_queries"), query_data,
                       scope=scope, image_binding=image_binding)
    loaded = report.get("loaded_before")
    require(type(loaded) is dict and identical(loaded, report.get("loaded_after"))
            and identical(loaded.get("image_binding"), image_binding)
            and loaded.get("exact_sealed_file_bytes_observed") is True
            and loaded.get("exact_live_executable_bytes_observed") is True
            and loaded.get("serialized_evidence_is_authority") is False,
            "v3 actual load does not bind the fresh supplied-byte proof before and after calls")
    rows = report.get("observations")
    require(type(rows) is list and len(rows) == len(cases), "v3 child omitted a frozen workload case")
    total = 0
    for case, row in zip(cases, rows):
        expected = case["expected"]["values"]
        require(row.get("status") == "returned" and row.get("mismatch") is False
                and type(row.get("values")) is list and len(row["values"]) == 1
                and type(row["values"][0]) is int and 0 <= row["values"][0] < 256 and row["values"] == expected
                and type(row.get("abi_probe_rax")) is list and len(row["abi_probe_rax"]) == 4
                and all(type(word) is str and re.fullmatch("0|[1-9][0-9]*", word)
                        and len(word) <= 20 and int(word) == expected[0] for word in row["abi_probe_rax"])
                and type(row.get("elapsed_ns")) is str and re.fullmatch("0|[1-9][0-9]*", row["elapsed_ns"])
                and len(row["elapsed_ns"]) <= 20, "v3 complete RAX/high-word observations differ from frozen Core results")
        total += int(row["elapsed_ns"])
    require(report.get("total_native_ns") == str(total), "v3 observation omitted native call costs")
    return report["worker_pid"]


class SourceBoundTransport:
    def __init__(self, actual, check):
        self.actual, self.check = actual, check

    def __getattr__(self, name):
        return getattr(self.actual, name)

    def call(self, tool, arguments):
        self.check()
        result = self.actual.call(tool, arguments)
        self.check()
        return result

    def list_tools(self):
        self.check()
        result = self.actual.list_tools()
        self.check()
        return result


class Readback:
    """Export original immutable bytes only after the bounded business phase."""
    def __init__(self, session, directory):
        self.session, self.directory = session, directory
        directory.mkdir(mode=0o700)
        self.rows, self.cache = [], {}

    def read(self, ref, label):
        reference(ref)
        require(re.fullmatch("[a-z][a-z0-9_-]{0,159}", label) is not None, "fixed evidence label required")
        key = encoded(ref)
        if key not in self.cache:
            raw = self.session.read(ref)
            require(digest(raw) == ref["sha256"], "MCP readback changed issued bytes")
            name = f"{len(self.rows):04d}-{label}.bin"
            retain_bytes(self.directory / name, raw)
            self.rows.append({"artifact": ref, "path": name, "bytes": len(raw), "sha256": digest(raw)})
            self.cache[key] = raw
            write_json(self.directory / "inventory.json", self.rows)
        return self.cache[key]

    def json(self, ref, label):
        return decode_json(self.read(ref, label))

    def queries(self, queries, label):
        require(type(queries) is list and len(queries) == len(OBLIGATIONS), "complete v3 query readback required")
        result = {}
        for index, row in enumerate(queries):
            raw = self.read(row["artifact"], label + "-query-" + str(index))
            require(digest(raw) == row.get("sha256"), "query descriptor changed original bytes")
            result[row["sha256"]] = raw
        return result


def reviewed_plans(before_sha, after_sha):
    def plan(sha, registers, constants, operations, reuse):
        return {"schema": "hepta.hia.scalar-leaf-plan.v3", "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v3",
            "core_sha256": sha, "value_registers": registers, "constant_forms": constants,
            "operation_forms": operations, "operand_reuse": reuse,
            "abi_registers": {"parameter": "rdi", "result": "rax"}}
    return (
        plan(before_sha, {"x": "rdi", "increment": "r8", "initial_answer": "rdi", "zero": "r9", "answer": "rax"},
             {"increment": "embedded_only", "zero": "embedded_only"},
             {"initial_answer": "rhs_simm8", "answer": "rhs_simm8"},
             {"initial_answer": "reuse_dying_lhs", "answer": "copy_lhs"}),
        plan(after_sha, {"x": "rax", "increment": "r9", "answer": "rax"},
             {"increment": "embedded_only"}, {"answer": "rhs_simm8"}, {"answer": "reuse_dying_lhs"}),
    )


def installation_command(python, manifest, pin):
    return [str(python), "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
        "--selfhost-compiler-manifest", str(manifest), "--selfhost-compiler-sha256", pin,
        "--selfhost-delivery-profile", DELIVERY, "--selfhost-execution-profile", EXECUTION,
        "--installation-manifest"]


def runtime_configuration(*, hepta, runtime_source, output, private, inputs, target, pins, manifest, pin):
    return {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
        "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": target, "platform": "linux",
            "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
            "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_read_path_prefixes": [str(hepta), str(runtime_source), str(output), str(private),
                                            str(Path(sys.executable).parent), "/usr/bin"],
            "allowed_write_path_prefixes": [str(private), str(output)]}},
        "hia_worker": {"host": "loopback", "python_executable": sys.executable,
            "working_directory": str(hepta), "state_root": str(private / "worker-state"),
            "artifact_roots": [str(inputs)], **pins, "selfhost_compiler_manifest": str(manifest),
            "selfhost_compiler_sha256": pin, "selfhost_delivery_profile": DELIVERY,
            "selfhost_execution_profile": EXECUTION, "timeout_seconds": WORKER_WALL_SECONDS,
            "memory_max_bytes": WORKER_MEMORY_BYTES}}


def consumer_request(action, pins, artifact, generation, *, lease=None, argument=None):
    request = {"schema": CONSUMER_REQUEST, "action": action, "slot": SLOT,
        "installation": pins, "artifact": artifact, "generation": generation,
        "lease": lease, "argument": argument}
    validate_consumer_request(request)
    return request


def validate_consumer_request(request):
    require(type(request) is dict and set(request) == {"schema", "action", "slot", "installation",
        "artifact", "generation", "lease", "argument"} and request["schema"] == CONSUMER_REQUEST
        and request["slot"] == SLOT and type(request["generation"]) is str and request["generation"] in {"0", "1"}
        and type(request["action"]) is str and request["action"] in {"acquire", "invoke", "release", "released-invoke"},
        "consumer accepts only its fixed v3 lifecycle request")
    reference(request["artifact"])
    pins = request["installation"]
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(is_digest(value) for value in pins.values()) and pins["catalog_sha256"] == CATALOG_SHA256,
            "consumer installation is not the exact v3 catalog")
    if request["action"] == "acquire":
        require(request["lease"] is None and request["argument"] is None, "acquire cannot supply a retained lease")
    else:
        lease = request["lease"]
        require(type(lease) is dict and set(lease) == {"id", "slot", "generation", "artifact"}
                and type(lease.get("id")) is str and re.fullmatch("lease-[0-9a-f]{32}", lease["id"])
                and lease.get("slot") == SLOT and lease.get("artifact") == request["artifact"]
                and lease.get("generation") == request["generation"], "consumer lease differs from the selected immutable generation")
        if request["action"] in {"invoke", "released-invoke"}:
            require(type(request["argument"]) is int and request["argument"] in {0, 128, 249, 255},
                    "consumer only invokes its reviewed pure-u8 cases")
        else:
            require(request["argument"] is None, "release has no invocation arguments")


def validate_consumer_result(result, request):
    action = request["action"]
    require(type(result) is dict, "consumer result must be a structured original observation")
    if action == "acquire":
        require(set(result) == {"id", "slot", "generation", "artifact"}
                and type(result.get("id")) is str and re.fullmatch("lease-[0-9a-f]{32}", result["id"])
                and result.get("slot") == SLOT and result.get("artifact") == request["artifact"]
                and result.get("generation") == request["generation"], "lease acquired a different generation")
    elif action == "invoke":
        require(result.get("status") == "returned" and identical(result.get("values"), [(request["argument"] + 7) & 255])
                and result.get("artifact") == request["artifact"] and result.get("generation") == request["generation"]
                and result.get("termination_confirmed") is True and result.get("selfhost_execution_profile") == EXECUTION,
                "lease invocation changed the full result or execution profile")
        reference(result.get("execution_receipt"))
    elif action == "release":
        require(identical(result, {"released": True, "generation": request["generation"], "artifact_retained": True}),
                "lease release was not durably confirmed for the original generation")
    else:
        require(identical(result, {"rejected": "E_HIA_LEASE", "phase": "admission",
                    "message": "lease is released, unknown or modified"}), "released lease remained callable")


def consumer_main(argv):
    parser = argparse.ArgumentParser(description="Fixed v3 lease consumer under an actual Runtime owner")
    for name in ("runtime-source", "hepta", "state-root", "artifact-root", "import-cache", "producer-manifest"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "producer-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "consumer requires Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 consumer required")
    owner = os.environ.get("HEPTA_RUNTIME_JOB_ID")
    require(type(owner) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner),
            "consumer requires its original Runtime process owner")
    runtime_source, hepta = args.runtime_source.resolve(), args.hepta.resolve()
    for path in (args.runtime_source, args.hepta, args.state_root, args.artifact_root, args.producer_manifest):
        require(path.is_absolute() and path.resolve(strict=True) == path, "original canonical consumer paths required")
    require(is_digest(args.producer_sha256) and digest(args.producer_manifest.read_bytes()) == args.producer_sha256,
            "consumer producer manifest changed")
    support, common, qualification_sources = load_reviewed_support(runtime_source, args.expected_runtime_source)
    common.preserved_environment(os.environ)
    sources = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
               "hepta": support.source_identity(hepta, args.expected_hepta_source)}
    imports = support.prepare_source_imports([hepta, runtime_source], args.import_cache)
    sys.path.insert(0, str(hepta))
    raw = sys.stdin.buffer.read(65537)
    require(0 < len(raw) <= 65536, "consumer request exceeds its original byte bound")
    request = decode_json(raw)
    require(raw == encoded(request) + b"\n", "consumer requires the complete canonical original request")
    validate_consumer_request(request)
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import AgentRejected
    from hepta.hia_compiler_producer import compiler_producer_scope
    with compiler_producer_scope(args.producer_manifest, args.producer_sha256,
                                delivery_profile=DELIVERY, execution_profile=EXECUTION):
        pins = installation_manifest()
        validate_pair(runtime_source, hepta, args.expected_hepta_source, pins)
        require(pins == request["installation"], "consumer and actual MCP Worker installations differ")
        service = HIAAgentService(args.state_root, artifact_roots=(args.artifact_root,))
        try:
            require(service.identities == pins, "consumer service changed selected installation")
            before = service.inspect_slot(SLOT)
            action = request["action"]
            if action == "acquire":
                result = service.acquire_slot(SLOT)
            elif action == "invoke":
                result = service.invoke_lease(request["lease"], "transform", [request["argument"]])
            elif action == "release":
                result = service.release_slot(request["lease"])
            else:
                try:
                    service.invoke_lease(request["lease"], "transform", [request["argument"]])
                except AgentRejected as error:
                    result = {"rejected": error.code, "phase": error.phase, "message": str(error)}
                else:
                    raise RuntimeError("released v3 lease remained callable")
            validate_consumer_result(result, request)
            after = service.inspect_slot(SLOT)
            require(installation_manifest() == pins, "consumer installation changed during its action")
        finally:
            service.close()
    sources_after = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                     "hepta": support.source_identity(hepta, args.expected_hepta_source)}
    imports_after = [support.source_import_inventory(root) for root in (hepta, runtime_source)]
    require(sources_after == sources and imports_after == imports
            and digest(args.producer_manifest.read_bytes()) == args.producer_sha256,
            "consumer source or producer identity changed during the action")
    report = {"schema": CONSUMER_SCHEMA, "complete": True, "process_job_id": owner,
        "request_sha256": digest(encoded(request)), "execution_profile": EXECUTION,
        "installation": pins, "producer_manifest_sha256": args.producer_sha256,
        "sources": sources, "sources_after": sources_after, "qualification_sources": qualification_sources,
        "python_source_imports": imports, "python_source_imports_after": imports_after,
        "action": action, "snapshot_before": before, "snapshot_after": after, "result": result,
        "native_worker_release_claimed": False, "retained_receipt_authorizes_execution": False}
    sys.stdout.buffer.write(encoded(report) + b"\n")
    sys.stdout.buffer.flush()
    return 0


def consumer_arguments(request, label, *, config, runtime_source, hepta, sources, manifest, pin, private):
    require(re.fullmatch("[a-z][a-z0-9-]{0,63}", label) is not None, "fixed original consumer label required")
    return {"host": "loopback", "executable": sys.executable,
        "args": ["-I", "-B", str(runtime_source / DRIVER), "--consumer",
            "--runtime-source", str(runtime_source), "--hepta", str(hepta),
            "--expected-runtime-source", sources["runtime"]["commit"],
            "--expected-hepta-source", sources["hepta"]["commit"],
            "--state-root", config["hia_worker"]["state_root"],
            "--artifact-root", config["hia_worker"]["artifact_roots"][0],
            "--producer-manifest", str(manifest), "--producer-sha256", pin,
            "--import-cache", str(private / ("consumer-import-cache-" + label))],
        "cwd": str(hepta), "env": {}, "stdin": (encoded(request) + b"\n").decode("utf-8"),
        "idempotency_key": "native-leaf-reuse-v3/" + label,
        "timeout_seconds": WORKER_WALL_SECONDS, "memory_max_bytes": WORKER_MEMORY_BYTES,
        "cpu_quota_percent": 100, "nice": 0}


def validate_process_owner(owner, arguments):
    fields = {"args", "cpu_quota_percent", "cwd", "env", "executable", "host",
              "memory_max_bytes", "nice", "stdin", "timeout_seconds"}
    require(set(arguments) == fields | {"idempotency_key"}, "original consumer process field inventory differs")
    require(type(owner) is dict and type(owner.get("id")) is str
            and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner["id"])
            and owner.get("host") == arguments["host"] and owner.get("execution_mode") == "operator"
            and owner.get("idempotency_key") == arguments["idempotency_key"]
            and owner.get("request_digest") == digest(encoded({key: arguments[key] for key in fields}))
            and owner.get("executable") == arguments["executable"] and owner.get("args") == arguments["args"]
            and owner.get("cwd") == arguments["cwd"] and owner.get("env_keys") == [],
            "consumer owner changed original command, stdin, resources or request key")


def run_consumer(support, transport, request, label, *, config, runtime_source, hepta, sources,
                 source_hashes, imports, manifest, pin, private, output, journal):
    arguments = consumer_arguments(request, label, config=config, runtime_source=runtime_source,
        hepta=hepta, sources=sources, manifest=manifest, pin=pin, private=private)
    before = support.job_ids(transport, journal)
    start = time.monotonic_ns()
    launched = support.generic_call(transport, "process_start", arguments, journal)
    owner = launched.get("job", {})
    validate_process_owner(owner, arguments)
    require(launched.get("reused") is False and owner["id"] not in before,
            "new fixed consumer did not receive a distinct original process owner")
    write_json(output / ("consumer-" + label + "-original-owner.json"),
               {"request": request, "arguments": arguments, "owner": owner})
    status = support.generic_call(transport, "process_status", {"host": "loopback", "job_id": owner["id"]}, journal)
    while status.get("terminal_publication_confirmed") is not True:
        require(time.monotonic_ns() - start < WORKER_WALL_SECONDS * 1_000_000_000,
                "original consumer exhausted its observation budget; retain its original owner")
        status = support.generic_call(transport, "process_wait",
            {"host": "loopback", "job_id": owner["id"], "timeout_seconds": 30}, journal)
    captured = support.retain_failed_worker_output(transport, owner["id"], output, journal,
                                                  directory_name="consumer-" + label)
    require(time.monotonic_ns() - start < WORKER_WALL_SECONDS * 1_000_000_000
            and status.get("job_id") == owner["id"] and status.get("state") == "succeeded"
            and type(status.get("exit_code")) is int and status["exit_code"] == 0,
            "consumer lacks its original successful terminal within the unchanged cap")
    require(set(support.job_ids(transport, journal)) == set(before) | {owner["id"]},
            "consumer created an unaccounted process owner")
    path = Path(config["state_dir"]) / "jobs" / (owner["id"] + ".json")
    require(path.is_file() and not path.is_symlink(), "original consumer owner record is not an ordinary file")
    owner_raw = path.read_bytes()
    validate_process_owner(decode_json(owner_raw), arguments)
    directory = output / ("consumer-" + label)
    retain_bytes(directory / "owner-record.json", owner_raw)
    require(captured.get("status") == "COMPLETE" and captured["streams"]["stderr"]["retained_bytes"] == 0,
            "consumer terminal requires complete stdout and empty stderr")
    result = decode_json((directory / captured["streams"]["stdout"]["path"]).read_bytes())
    require(result.get("schema") == CONSUMER_SCHEMA and result.get("complete") is True
            and result.get("process_job_id") == owner["id"] and result.get("request_sha256") == digest(encoded(request))
            and result.get("execution_profile") == EXECUTION and result.get("action") == request["action"]
            and result.get("installation") == request["installation"] and result.get("producer_manifest_sha256") == pin
            and result.get("sources") == result.get("sources_after") == sources
            and result.get("qualification_sources") == source_hashes
            and result.get("python_source_imports") == result.get("python_source_imports_after") == imports
            and result.get("native_worker_release_claimed") is False
            and result.get("retained_receipt_authorizes_execution") is False,
            "consumer report changed its exact owner, source, profile or request")
    validate_consumer_result(result.get("result"), request)
    return {"request": request, "arguments": arguments, "owner": owner, "terminal": status,
            "capture": captured, "owner_bytes_sha256": digest(owner_raw), "report": result}


def validate_execution_subject(subject, ref, publication, build, pins):
    receipt, raw_subject = publication["receipt"], publication["raw_subject"]
    require(type(subject) is dict and set(subject) == {"schema", "execution_profile", "context", "candidate",
            "core_sha256", "input_sha256", "output_kind", "codegen", "machine_plan", "installation", "signatures",
            "foreign_buffer_exports", "object_artifact", "object_sha256", "producer", "delivery_profile",
            "final_image_sha256", "native_build"}
            and subject.get("schema") == "hepta.hia.agent.selfhost-scalar-leaf-reuse-execution-subject.v3"
            and digest(encoded(subject)) == reference(ref)["sha256"]
            and subject.get("execution_profile") == EXECUTION and subject.get("delivery_profile") == DELIVERY
            and subject.get("context") == receipt.get("context") and subject.get("candidate") == build["candidate"]
            and subject.get("installation") == pins and subject.get("producer") == receipt["producer"]
            and subject.get("machine_plan") == publication["plan"]
            and subject.get("codegen") == receipt["codegen"] and subject.get("output_kind") == "shared"
            and subject.get("native_build") == receipt["native_build"]
            and subject.get("object_artifact") == receipt["object_artifact"]
            and subject.get("foreign_buffer_exports") == []
            and subject.get("signatures") == {"transform": {"params": ["u8"], "returns": ["u8"]}}
            and all(subject.get(key) == raw_subject[key] for key in (
                "core_sha256", "input_sha256", "object_sha256", "final_image_sha256")),
            "v3 execution subject changed immutable publication inputs")


def admit_fresh_child(children, child):
    require(type(child) is int and child > 0 and child not in children,
            "v3 execution reused an earlier native child identity")
    children.add(child)


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-runtime-binary-sha256", "expected-hepta-source"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--environment-profile", choices=(GITHUB_ENVIRONMENT, EXISTING_DEV_ENVIRONMENT),
                        default=GITHUB_ENVIRONMENT)
    parser.add_argument("--existing-dev-ssh-target")
    parser.add_argument("--existing-dev-root", type=Path)
    return parser


def main(argv=None):
    args = argument_parser().parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "qualification requires Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 qualification required")
    require(is_digest(args.expected_runtime_binary_sha256), "actual Runtime binary SHA256 must be pinned")
    runtime, runtime_source, hepta = args.runtime.resolve(strict=True), args.runtime_source.resolve(strict=True), args.hepta.resolve(strict=True)
    support, common, source_hashes = load_reviewed_support(runtime_source, args.expected_runtime_source)
    workspace, environment = common.environment_workspace(args, os.environ), common.preserved_environment(os.environ)
    os.umask(0o077)
    output = args.output.resolve()
    require(output.is_relative_to(workspace), "qualification output must remain in the selected private workspace")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.native-leaf-reuse-mcp-qualification.v3", "status": "STARTED",
        "runtime_mcp_qualified": False, "checks": {}, "transport_sessions": [], "consumers": [],
        "qualification_sources": source_hashes, "environment_profile": args.environment_profile,
        "scope": {"delivery_profile": DELIVERY, "execution_profile": EXECUTION,
            "instruction_profile": POLICY, "proof_profile": ARTIFACT_PROFILE,
            "transport": "actual_Rust_stdio_MCP_and_configured_SSH",
            "lease_consumer": "fixed_hosted_API_under_actual_Runtime_process_owner",
            "native_worker_release_qualified": False, "whole_worker_self_hosted": False,
            "production_deployed": False, "whole_language_soundness_proved": False,
            "net_optimization_benefit_proved": False, "retained_receipt_authorizes_execution": False}}
    transport = client = ssh = journal = None
    started = time.monotonic_ns()
    active_leases, cleanup_errors = {}, []

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        report["active_leases"] = active_leases
        if client is not None:
            report["calls"] = client.records
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            old, transport = transport, None
            report["transport_sessions"].append({"initialize": old.initialized,
                "protocol": old.protocol_records, "stderr": old.stderr()})
            old.close()
            save()

    try:
        save()
        journal = (output / "calls.jsonl").open("xb")
        sources = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                   "hepta": support.source_identity(hepta, args.expected_hepta_source)}
        report["sources"] = sources
        require(digest(runtime.read_bytes()) == args.expected_runtime_binary_sha256,
                "actual Runtime binary differs from its frozen operator selection")
        report["runtime_binary_sha256"] = args.expected_runtime_binary_sha256
        imports = support.prepare_source_imports([hepta, runtime_source], private / "qualification-import-cache")
        report["python_source_imports"] = imports
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_qualification import ToolClient, Session, add_program, exhaustive_u8_workload
        from tools.hia_agent_native_transport import MCPStdio
        from hepta.hia_program import verify_program
        from hepta.hia_scalar_leaf_reuse_native import _frame, _inspect_object
        from hepta.hia_safe_core_leaf_elf import bind_scalar_leaf_artifact
        from tools.build_hia_scalar_leaf_reuse_native import build as build_producer
        compiler, cold_raw, cold_binding = support.admit_cold_compiler(hepta, args.cold_report)
        cold_sha = digest(cold_raw)
        report["cold_binding"], report["cold_report_sha256"] = cold_binding, cold_sha
        retain_bytes(output / "original-cold-report.json", cold_raw)
        manifest_path = build_producer(output / "native-leaf-reuse-producer", compiler, args.cold_report)
        manifest_raw = manifest_path.read_bytes()
        manifest, pin = decode_json(manifest_raw), digest(manifest_raw)
        require(manifest.get("compiler_sha256") == digest(compiler.read_bytes())
                and manifest.get("cold_report_sha256") == cold_sha, "v3 producer did not use this original cold compiler")
        report["producer_manifest_sha256"] = pin
        installation = support.retained_selfhost_command(installation_command(sys.executable, manifest_path, pin),
            directory=output, label="v3-installation", environment=environment, timeout=30,
            stdout_limit=131072, working_directory=hepta)
        require(installation.returncode == 0 and installation.stderr == b"", "explicit v3 Worker installation failed")
        pins = decode_json(installation.stdout)
        validate_pair(runtime_source, hepta, args.expected_hepta_source, pins)
        report["installation"] = pins
        scope = proof_scope()
        report["proof_scope"] = scope
        selected_files = {path: digest(path.read_bytes()) for path in (
            runtime, manifest_path, compiler, args.cold_report.resolve(strict=True),
            hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", runtime_source / "src/mcp/hia_tool_catalog.json",
            runtime_source / "config/hia-source-pair.json")}

        def check_sources():
            require([support.source_import_inventory(root) for root in (hepta, runtime_source)] == imports,
                    "importable source changed during the actual MCP qualification")
            for path, expected in selected_files.items():
                require(digest(path.read_bytes()) == expected, "selected source or native input changed: " + str(path))
            if args.environment_profile == EXISTING_DEV_ENVIRONMENT and ssh is not None:
                ssh.check_selection()

        ssh = (support.ExistingDevSSH(private, output, environment, target=args.existing_dev_ssh_target)
               if args.environment_profile == EXISTING_DEV_ENVIRONMENT
               else support.DisposableSSH(private, output, environment))
        ssh.start()
        report["checks"]["actual_authorized_SSH_and_original_resource_properties"] = True
        config = runtime_configuration(hepta=hepta, runtime_source=runtime_source, output=output,
            private=private, inputs=inputs, target=ssh.target, pins=pins, manifest=manifest_path, pin=pin)
        config_path = output / "runtime-config.json"
        write_json(config_path, config)
        selected_files[config_path] = digest(config_path.read_bytes())

        def open_transport():
            check_sources()
            actual = MCPStdio([str(runtime), "mcp", "--path", str(output), "--runtime-config", str(config_path)],
                              cwd=runtime_source, env=ssh.env, timeout=180)
            try:
                check_sources()
            except BaseException:
                actual.close()
                raise
            return SourceBoundTransport(actual, check_sources)

        transport = open_transport()
        sys.path.insert(0, str(runtime_source / "deploy"))
        from hia_mcp_catalog import verify_native
        listing = transport.list_tools()
        verify_native(listing)
        report["tools_list"] = listing
        client = ToolClient(lambda tool, arguments: transport.call(tool, arguments),
            catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            journal=lambda event: support.record(journal, event))
        session = Session(client, prefix="native-leaf-reuse-v3")
        require(session.manifest["installation"] == pins, "actual MCP discovery changed the selected v3 installation")
        backend = session.read_json(session.manifest["profile_manifests"]["backend"])
        validation_profile = session.read_json(session.manifest["profile_manifests"]["validation"])
        require(backend.get("delivery_profile") == DELIVERY and backend.get("execution_profile") == EXECUTION
                and backend.get("output_kinds") == ["shared"] and backend.get("codegen_kinds") == ["explicit_scalar_leaf"]
                and backend.get("machine_plans") is True and backend.get("evaluate_supported") is True
                and backend.get("adopt_supported") is True
                and validation_profile.get("independent_native_refinement", {}).get("method") == METHOD
                and validation_profile["independent_native_refinement"].get("artifact_profile") == ARTIFACT_PROFILE,
                "actual MCP discovery did not advertise the separate v3 contract")
        producer = backend["producer"]
        report.update(discovery=session.discovery, backend=backend, validation_profile=validation_profile)
        report["checks"]["exact_pair_and_actual_v3_worker_discovery"] = True

        workload = exhaustive_u8_workload()
        limits = {"max_total_wall_ms": CONTEXT_WALL_MS, "max_native_wall_ms": NATIVE_WALL_MS,
                  "max_memory_bytes": str(CHILD_MEMORY_BYTES)}
        _, setup_timing = support.freeze_observed_context(session, workload,
            state_root=Path(config["hia_worker"]["state_root"]), label="v3-setup", budget=limits)
        before, after = add_program(optimized=True, redundant_additions=1), add_program(optimized=True)
        before["schema"] = after["schema"] = "hepta.hia.program.v8"
        checked = {"baseline": verify_program(before), "candidate": verify_program(after)}
        before_plan, after_plan = reviewed_plans(checked["baseline"].sha256, checked["candidate"].sha256)
        plans = {"baseline": before_plan, "candidate": after_plan}
        frames = {}
        for label, plan in plans.items():
            frame, plan_bytes, export = _frame(checked[label], plan)
            require(plan_bytes == encoded(plan) and export == "transform",
                    "v3 frame adapter changed the explicit reviewed plan or public entry")
            frames[label] = frame
        baseline_program = session.import_program(before)
        cost_policy = session.artifact({"schema": "hepta.hia.agent.cost-policy.v1",
            "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
            "external_costs_complete": False, "expected_invocations": "3"})
        _, business_timing = support.freeze_observed_context(session, workload,
            state_root=Path(config["hia_worker"]["state_root"]), label="v3-comparison", baseline=baseline_program,
            objective={"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                "required_claims": ["core_admission", "behavior_equivalence", "lowering_refinement"],
                "allow_unchanged": True, "min_improvement_ratio": 0.0, "require_net_benefit": False},
            budget={**limits, "cost_policy": cost_policy})
        report["context_timing"] = [setup_timing, business_timing]
        critical_start = len(client.records)
        candidate_program = session.import_program(after)
        baseline_check = session.verify(baseline_program)
        candidate_check = session.verify(candidate_program, base=baseline_program,
                                          claims=["core_admission", "behavior_equivalence"])
        require(all(row["status"] == "proved" for row in baseline_check["checks"] + candidate_check["checks"]),
                "v3 pair lacks Core admission and equivalent behavior")
        builds, proofs = {}, {}
        for label, program, verification in (("baseline", baseline_program, baseline_check),
                                              ("candidate", candidate_program, candidate_check)):
            builds[label] = session.emit(program, receipts=[verification["verification_receipt"]],
                codegen={"kind": "explicit_scalar_leaf", "plan_profile": session.profiles["plan"],
                         "plan": session.artifact(plans[label])})
            proofs[label] = session.verify(program,
                subject={"kind": "native_artifact", "backend_profile": session.backend,
                    "native_artifact": builds[label]["native_artifact"], "build_receipt": builds[label]["build_receipt"]},
                claims=["lowering_refinement"])
            require(len(proofs[label]["checks"]) == 1 and proofs[label]["checks"][0]["status"] == "proved"
                    and proofs[label]["checks"][0]["checker"]["method"] == METHOD,
                    "actual v3 publication lacks its separate ABI_REUSE refinement")
        receipts = [candidate_check["verification_receipt"], proofs["candidate"]["verification_receipt"]]
        evaluation = session.evaluate(builds["baseline"], builds["candidate"], receipts=receipts)
        adoption_arguments = session.arguments(target_slot=SLOT, expected_current={"generation": "0", "epoch": "0"},
            candidate_artifact=builds["candidate"]["native_artifact"],
            evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts)
        business_timing["adopt_dispatch_unix_ns"] = str(time.time_ns())
        adoption = client.result("hia_adopt", adoption_arguments)
        business_timing["adopt_observed_unix_ns"] = str(time.time_ns())
        require(adoption.get("selfhost_execution_profile") == EXECUTION
                and adoption.get("current") == {"generation": "1", "epoch": "1"}
                and adoption.get("active_artifact") == builds["candidate"]["native_artifact"],
                "v3 adoption changed the exact evaluated generation")

        def consume(action, label, side, generation, *, lease=None, argument=None):
            request = consumer_request(action, pins, builds[side]["native_artifact"], generation,
                                       lease=lease, argument=argument)
            observed = run_consumer(support, transport, request, label, config=config,
                runtime_source=runtime_source, hepta=hepta, sources=sources, source_hashes=source_hashes,
                imports=imports, manifest=manifest_path, pin=pin, private=private, output=output, journal=journal)
            report["consumers"].append(observed)
            result = observed["report"]["result"]
            if action == "acquire":
                active_leases[result["id"]] = result
            elif action == "release":
                active_leases.pop(lease["id"])
            save()
            return result

        held = consume("acquire", "candidate-acquire", "candidate", "1")
        lease_observations = []

        def invoke(lease, argument, label, side):
            observed = consume("invoke", label, side, lease["generation"], lease=lease, argument=argument)
            lease_observations.append({"lease": lease, "argument": argument, "observation": observed, "side": side})

        invoke(held, 255, "candidate-before-rollback", "candidate")
        business_timing["rollback_dispatch_unix_ns"] = str(time.time_ns())
        rollback = client.result("hia_rollback", session.arguments(target_slot=SLOT,
            expected_current=adoption["current"], retained_generation="0", reason="retain original v3 baseline"))
        business_timing["rollback_observed_unix_ns"] = str(time.time_ns())
        require(rollback.get("current") == {"generation": "0", "epoch": "2"}
                and rollback.get("active_artifact") == builds["baseline"]["native_artifact"],
                "v3 rollback changed the retained baseline")
        invoke(held, 128, "candidate-after-rollback", "candidate")
        business_timing["critical_client_artifact_reads"] = sum(
            row["tool"] == "hia_read" for row in client.records[critical_start:])
        require(business_timing["critical_client_artifact_reads"] == 0,
                "observer artifact paging entered the original bounded business phase")
        for stage in ("adopt_dispatch", "adopt_observed", "rollback_dispatch", "rollback_observed"):
            elapsed = int(business_timing[stage + "_unix_ns"]) - int(business_timing["context_created_unix_ns"])
            business_timing[stage + "_elapsed_ns"] = str(elapsed)
            require(0 <= elapsed < CONTEXT_WALL_MS * 1_000_000,
                    "v3 lifecycle exhausted the unchanged context budget")
        business_timing["business_completed_unix_ns"] = str(time.time_ns())
        report.update(workload=workload, baseline_program=baseline_program, candidate_program=candidate_program,
            core_and_behavior=candidate_check, builds=builds, refinements=proofs,
            evaluation=evaluation, adoption=adoption, rollback=rollback, lease_observations=lease_observations)
        save()

        originals = [row for row in client.records[critical_start:]
            if "request_key" in row["arguments"] and row.get("response", {}).get("status") == "completed"]
        require(len(originals) >= 10 and {"hia_candidate", "hia_emit", "hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback"}
                <= {row["tool"] for row in originals}, "original v3 operation inventory is incomplete")
        owned = []
        for index, original in enumerate(originals):
            directory = "worker-" + str(index).zfill(3) + "-" + original["tool"]
            retained = support.retain_selected_worker_report(transport, config, original, pins, output, journal,
                                                            directory_name=directory)
            path = Path(config["state_dir"]) / "jobs" / (retained["owner"]["id"] + ".json")
            require(path.is_file() and not path.is_symlink(), "original Worker owner record changed file kind")
            raw = path.read_bytes()
            require(decode_json(raw) == retained["owner"], "original Worker owner changed during retention")
            retain_bytes(output / directory / "owner-record.json", raw)
            owned.append({"original": original, "evidence": retained, "owner_path": str(path), "owner_sha256": digest(raw)})
        report["original_worker_owners"] = owned
        before_restart = support.job_ids(transport, journal)
        close_transport()
        transport = open_transport()
        for retained in owned:
            original = retained["original"]
            response = client.call(original["tool"], original["arguments"])
            require(encoded(response) == encoded(original["response"]), "restarted v3 replay changed the original response")
            require(digest(Path(retained["owner_path"]).read_bytes()) == retained["owner_sha256"],
                    "restarted v3 replay replaced the original durable Worker owner")
        require(support.job_ids(transport, journal) == before_restart,
                "restarted v3 replay created replacement process owners")
        report["checks"]["all_original_v3_worker_requests_replayed_after_actual_stdio_restart"] = True
        following = consume("acquire", "baseline-after-restart-acquire", "baseline", "0")
        invoke(following, 0, "baseline-after-restart-invoke", "baseline")
        released = [consume("release", "candidate-release", "candidate", "1", lease=held),
                    consume("release", "baseline-release", "baseline", "0", lease=following)]
        refusal = consume("released-invoke", "released-candidate-refusal", "candidate", "1", lease=held, argument=255)
        report.update(released=released, released_lease_refusal=refusal)
        report["checks"]["held_and_new_leases_retain_original_generations_and_release_refuses"] = True
        save()

        readback = Readback(session, output / "original-artifacts")
        publications = {}
        for label in ("baseline", "candidate"):
            build, proof, plan = builds[label], proofs[label], plans[label]
            receipt = readback.json(build["build_receipt"], label + "-build-receipt")
            native = receipt["native_build"]
            linked = readback.json(native["linked_receipt"], label + "-linked-receipt")
            object_bytes = readback.read(native["object_artifact"], label + "-original-object")
            final_bytes = readback.read(build["native_artifact"], label + "-original-final-image")
            evidence = readback.json(proof["checks"][0]["evidence_artifact"], label + "-refinement-evidence")
            query_data = readback.queries(native["linked_validation_queries"], label + "-linked")
            query_data.update(readback.queries(evidence["queries"], label + "-refinement"))
            image_binding = bind_scalar_leaf_artifact(object_bytes, final_bytes, "transform")["binding"]
            text = _inspect_object(object_bytes, "transform")
            require(linked.get("machine_text_sha256") == digest(text)
                    and type(linked.get("machine_text_bytes")) is int and linked["machine_text_bytes"] == len(text),
                    "v3 retained whole-function text differs from the actual object")
            raw_subject = validate_capture(build, receipt, linked, proof, evidence, object_bytes, final_bytes,
                query_data, pins=pins, producer=producer, manifest=manifest, manifest_sha=pin, cold_sha=cold_sha,
                plan=plan, frame=frames[label], scope=scope, image_binding=image_binding)
            retain_bytes(output / (label + "-original-frame.bin"), frames[label])
            publications[label] = {"receipt": receipt, "linked": linked, "proof": proof, "evidence": evidence,
                "plan": plan, "raw_subject": raw_subject, "image_binding": image_binding,
                "frame_sha256": digest(frames[label]), "frame_bytes": len(frames[label]),
                "object_bytes": len(object_bytes), "final_image_bytes": len(final_bytes),
                "machine_text_sha256": digest(text), "machine_text_bytes": len(text)}
        report["publications"] = publications
        report["checks"]["independent_v3_frame_ABI_reuse_objects_and_original_proof_queries_bound"] = True
        measured = readback.json(evaluation["measurements"], "measurements")
        costs = readback.json(evaluation["full_cost_ledger"], "full-cost-ledger")
        require(evaluation.get("selfhost_execution_profile") == measured.get("selfhost_execution_profile") == EXECUTION
                and evaluation.get("baseline_artifact") == builds["baseline"]["native_artifact"]
                and evaluation.get("candidate_artifact") == builds["candidate"]["native_artifact"]
                and all(evaluation.get(key) is True for key in (
                    "report_complete", "planned_workload_complete", "termination_confirmed"))
                and evaluation.get("outcome") in {"improved", "unchanged"} and evaluation.get("adopted") is False,
                "v3 evaluation changed its pair or complete observation scope")
        require(costs.get("future_execution_count") == "3"
                and costs.get("external_costs") == {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None}
                and costs.get("full_search_cost_complete") is False and costs.get("net_optimization_benefit_proved") is False
                and type(costs.get("native_child_wall_ns")) is str
                and re.fullmatch("[1-9][0-9]*", costs["native_child_wall_ns"]),
                "v3 costs omitted actual child time or promoted unknown external costs")
        children, execution_subjects = set(), {}
        for label in ("baseline", "candidate"):
            require(measured["native_runs"][label].get("traps") == [], "pure-u8 evaluation introduced trapping cases")
            run = measured["native_runs"][label]["normal"]
            subject = readback.json(run["execution_subject"], label + "-execution-subject")
            validate_execution_subject(subject, run["execution_subject"], publications[label], builds[label], pins)
            execution_subjects[label] = run["execution_subject"]
            queries = readback.queries(run["execution_queries"], label + "-fresh-execution")
            child = validate_execution_run(run, artifact=builds[label]["native_artifact"],
                execution_subject=run["execution_subject"], raw_subject=publications[label]["raw_subject"],
                image_binding=publications[label]["image_binding"], pins=pins, cases=workload["cases"],
                query_data=queries, scope=scope)
            admit_fresh_child(children, child)
        require(evaluation.get("execution_subjects") == measured.get("execution_subjects") == execution_subjects,
                "v3 evaluation lost its two exact immutable execution subjects")
        for index, item in enumerate(lease_observations):
            lease, argument, side = item["lease"], item["argument"], item["side"]
            receipt = readback.json(item["observation"]["execution_receipt"], "lease-execution-" + str(index))
            require(receipt.get("schema") == "hepta.hia.agent.lease-execution.v1"
                    and receipt.get("lease") == lease and receipt.get("function") == "transform"
                    and receipt.get("arguments") == [argument]
                    and receipt.get("budget_scope") ==
                    "one future invocation; proof, load, ABI probes and call share the existing native call cap",
                    "v3 lease receipt changed its original invocation or shared budget")
            outcome = receipt["outcome"]
            require(outcome.get("execution_subject") == execution_subjects[side],
                    "future v3 lease replaced the evaluated immutable subject")
            queries = readback.queries(outcome["execution_queries"], "lease-" + str(index) + "-fresh")
            child = validate_execution_run(outcome, artifact=lease["artifact"], execution_subject=execution_subjects[side],
                raw_subject=publications[side]["raw_subject"], image_binding=publications[side]["image_binding"],
                pins=pins, cases=[{"function": "transform", "arguments": [argument],
                    "expected": {"status": "returned", "values": [(argument + 7) & 255]}}],
                query_data=queries, scope=scope)
            admit_fresh_child(children, child)
            item["receipt"] = receipt
        require(len(children) == 5 and active_leases == {}, "v3 lifecycle lacks five distinct fresh loads or durable release")
        report.update(measurements=measured, full_cost_ledger=costs, execution_subjects=execution_subjects,
                      native_child_pids=sorted(children), artifact_readback=readback.rows)
        report["checks"]["actual_256_case_pair_and_three_lease_calls_each_fresh_proof_full_RX_full_RAX"] = True
        report["checks"]["unknown_external_costs_remain_unknown"] = True
        check_sources()
        sources_after = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                         "hepta": support.source_identity(hepta, args.expected_hepta_source)}
        require(sources_after == sources, "qualification source changed during the original execution")
        report["sources_after"] = sources_after
        report.update(status="PASS", runtime_mcp_qualified=True)
    except BaseException as error:
        report.update(status="BLOCKED", runtime_mcp_qualified=False,
                      error={"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()})
    finally:
        for label, cleanup in (("stdio", close_transport),
                               ("SSH", lambda: ssh.close() if ssh is not None else None),
                               ("journal", lambda: journal.close() if journal is not None else None)):
            try:
                cleanup()
            except BaseException as error:
                cleanup_errors.append({"stage": label, "type": type(error).__name__, "message": str(error)})
        if cleanup_errors:
            report.update(status="BLOCKED", runtime_mcp_qualified=False, cleanup_errors=cleanup_errors)
        # An uncertain process or lease stays with its original owner and durable
        # request journal. This observer never invents a replacement cleanup call.
        save()
    print(json.dumps({"status": report["status"], "runtime_mcp_qualified": report["runtime_mcp_qualified"],
                      "report": str(output / "report.json")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--consumer":
        raise SystemExit(consumer_main(sys.argv[2:]))
    raise SystemExit(main())

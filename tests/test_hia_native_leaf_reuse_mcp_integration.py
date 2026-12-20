#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls for the independent v3 stdio capture consumer.

Fixtures below are deliberately synthetic schema records, never machine images
or solver evidence. These tests exercise rejection and custody logic only. The
separate integration driver requires real ELF binding, native process owners,
original solver queries and fresh actual loads before it can qualify a pair.
"""
from copy import deepcopy
import ast
from hashlib import sha1
import json
from pathlib import Path
import struct
import tempfile
import types
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name("hia_native_leaf_reuse_mcp_integration.py")
driver = types.ModuleType("v3_capture_source_controls")
driver.__file__ = str(SOURCE)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), driver.__dict__)


def ref(label, data):
    return {"id": label, "sha256": driver.digest(data), "uri": "hia://artifacts/" + label}


def source_scope():
    return {"source_identity": {"schema_control_only": True}, "solver": {"schema_control_only": True},
        "property": "schema-control-only-no-solver-run", "assumptions": ["synthetic fixture"],
        "claims": {"fixture_only": True, "whole_language_soundness_proved": False},
        "limits": {"fixture_count": 1}, "unproved_obligations": ["all real execution"]}


def queries():
    obligations, records, contents = [], [], {}
    for index, (name, expected) in enumerate(driver.OBLIGATIONS):
        raw = ("; synthetic schema control, no solver run: " + name + "\n").encode()
        sha = driver.digest(raw)
        name = f"{index:02d}-{name}.smt2"
        obligations.append({"name": driver.OBLIGATIONS[index][0], "expected": expected, "result": expected,
                            "query_file": name, "query_sha256": sha})
        records.append({"name": name, "sha256": sha, "artifact": ref("query-" + str(index), raw)})
        contents[sha] = raw
    return obligations, records, contents


def raw_proof(subject, scope, image_binding):
    obligations, rows, contents = queries()
    value = {"schema": "hepta.hia.safe-core-machine-validation.v1", "profile": driver.ARTIFACT_PROFILE,
        "artifact_input_profile": driver.ARTIFACT_PROFILE, "validation_mode": "independent_supplied_bytes",
        "subject": deepcopy(subject), "core_schema": "hepta.hia.program.v8", "core_sha256": subject["core_sha256"],
        "input_sha256": subject["input_sha256"], "function": "transform", "foreign_buffer_exports": [],
        "backend_implementation_sha256": None, "ok": True, "complete": True, "status": "smt_validated",
        **deepcopy(scope), "image_binding": deepcopy(image_binding), "obligations": obligations}
    value["checker"] = {"name": "hepta.hia_safe_core.validate_safe_core_artifact",
        "source_identity": deepcopy(scope["source_identity"]), "solver": deepcopy(scope["solver"]),
        "producer_reemission_used": False}
    return value, rows, contents


def fixture():
    """Construct only the bounded consumer field inventory, without ELF/proof."""
    object_bytes, final_bytes = b"synthetic schema object", b"synthetic schema final"
    plan = driver.reviewed_plans("b" * 64, "c" * 64)[1]
    plan_sha, object_sha, final_sha = driver.digest(driver.encoded(plan)), driver.digest(object_bytes), driver.digest(final_bytes)
    # This is only a header/identity fixture. The real main uses admitted _frame
    # and validates the original object/final ELF before consuming the records.
    frame = struct.pack("<8Q", int.from_bytes(b"HIALFV03", "little"), 3, 2, 2, 9, 0, 7, 0)
    frame += struct.pack("<8Q", 0, 1, 0, 0, 7, 0, 0, 0)
    frame += struct.pack("<8Q", 1, 2, 0, 1, 0, 1, 0, 0) + b"transform"
    manifest = {"schema": "hepta.hia.native-scalar-leaf-producer.v3", "executable_sha256": "1" * 64,
        "image_sha256": "2" * 64, "source_sha256": {"schema-control.hia": "3" * 64},
        "compiler_sha256": "4" * 64, "cold_report_sha256": "5" * 64}
    manifest_sha, cold_sha = driver.digest(driver.encoded(manifest)), manifest["cold_report_sha256"]
    selected = {"producer_manifest_sha256": manifest_sha, "producer_executable_sha256": manifest["executable_sha256"],
        "producer_image_sha256": manifest["image_sha256"], "producer_source_sha256": manifest["source_sha256"],
        "compiler_sha256": manifest["compiler_sha256"], "cold_report_sha256": cold_sha}
    producer = {"schema": "hepta.hia.agent.scalar-leaf-reuse-producer.v3", "manifest_schema": manifest["schema"],
        "profile": driver.PRODUCER_PROFILE, "kind": "selfhost", "target": "x86_64-unknown-linux-gnu",
        "delivery_profile": driver.DELIVERY, "execution_profile": driver.EXECUTION,
        "scalar_instruction_profile": driver.POLICY, "whole_worker_self_hosted": False, **selected}
    pins = {"worker_sha256": "6" * 64, "catalog_sha256": driver.CATALOG_SHA256}
    pins["backend_sha256"] = driver.digest(driver.encoded({"producer": producer, "worker_source_sha256": pins["worker_sha256"]}))
    build = {"codegen_backend": "hia-selfhost", "selfhost_delivery_profile": driver.DELIVERY,
        "linker_used": True, "llvm_codegen_used": False, "external_assembler_used": False,
        "native_execution_observed": False, "adopted": False, "candidate": ref("candidate", b"candidate"),
        "native_artifact": ref("final", final_bytes), "backend_profile": "schema-control-profile",
        "build_receipt": ref("build", b"schema-only receipt reference")}
    raw = {"schema": "hepta.hia.native-scalar-leaf-emission.v3", "status": "native_emitted_not_executed",
        "profile": driver.PRODUCER_PROFILE, "scalar_instruction_profile": driver.POLICY,
        "core_sha256": plan["core_sha256"], "input_sha256": "7" * 64, "machine_plan_sha256": plan_sha,
        "frame_sha256": driver.digest(frame), "object_sha256": object_sha, "object_bytes": len(object_bytes),
        "kernel_executable_seals": 15, "claims": deepcopy(driver.PRODUCER_CLAIMS), **deepcopy(selected),
        "capture": {"execution": "sealed-memfd-exec", "returncode": 0, "leader_reaped": True,
            "stdout_complete": True, "stderr_complete": True, "stderr_bytes": 0,
            "stdin_sha256": driver.digest(frame), "stdin_written_bytes": len(frame),
            "stdout_sha256": object_sha, "stdout_bytes": len(object_bytes)}}
    native = {"schema": "hepta.hia.agent.selfhost-leaf-reuse-build.v3", "kind": "shared",
        "producer": producer, "producer_receipt": raw, "delivery_profile": driver.DELIVERY,
        "implementation_sha256": pins["backend_sha256"], "scalar_instruction_profile": driver.POLICY,
        "build_deadline_met": True, "core_sha256": plan["core_sha256"], "input_sha256": raw["input_sha256"],
        "machine_plan_sha256": plan_sha, "object_sha256": object_sha, "object_artifact": ref("object", object_bytes),
        "artifact_sha256": final_sha, "foreign_buffer_exports": []}
    receipt = {"schema": "hepta.hia.agent.build.v3", "installation": pins, "candidate": build["candidate"],
        "context": ref("context", b"context"), "native_artifact": build["native_artifact"],
        "backend_profile": build["backend_profile"], "output_kind": "shared", "producer": producer,
        "delivery_profile": driver.DELIVERY, "codegen": {"kind": "explicit_scalar_leaf", "plan": ref("plan", driver.encoded(plan))},
        "machine_plan": plan, "object_artifact": native["object_artifact"], "native_build": native}
    subject = {"core_sha256": plan["core_sha256"], "input_sha256": raw["input_sha256"],
        "object_sha256": object_sha, "final_image_sha256": final_sha, "entry_symbol": "transform",
        "foreign_buffer_exports": [], "artifact_layout": driver.LAYOUT, "scalar_instruction_profile": driver.POLICY}
    image_binding = {"object_sha256": object_sha, "final_image_sha256": final_sha, "entry_symbol": "transform",
        "layout": driver.LAYOUT, "dynamic_imports": [], "relocations": [], "entry_offset": 0}
    scope = source_scope()
    validation, query_rows, query_data = raw_proof(subject, scope, image_binding)
    native["linked_validation_queries"] = deepcopy(query_rows)
    linked = {"schema": "hepta.hia.native-scalar-leaf-reuse-shared-build.v3",
        "profile": "hepta.hia.selfhost-pure-u8-scalar-leaf-reuse-shared.x86_64.v3",
        "ok": True, "kind": "shared", "status": "independently_smt_validated_not_executed",
        "artifact_layout": driver.LAYOUT, "scalar_instruction_profile": driver.POLICY,
        "core_sha256": plan["core_sha256"], "input_sha256": raw["input_sha256"], "machine_plan_sha256": plan_sha,
        "object_bytes_hex": object_bytes.hex(), "object_sha256": object_sha, "object_bytes": len(object_bytes),
        "artifact_sha256": final_sha, "artifact_bytes": len(final_bytes), "producer": producer,
        "producer_receipt": raw, "claims": deepcopy(driver.LINKED_CLAIMS), "validation": deepcopy(validation)}
    proof = {"checks": [{"claim": "lowering_refinement", "status": "proved",
        "checker": {"method": driver.METHOD, "installation": pins},
        "subject": {"native_artifact": build["native_artifact"], "build_receipt": build["build_receipt"]},
        "global_safety_proved": False, "execution_authority_granted": False}]}
    evidence = {"method": driver.METHOD, "profile": driver.ARTIFACT_PROFILE, "service_profile": driver.SERVICE_PROFILE,
        "outcome": "proved", "deadline_met": True, "delivery_profile": driver.DELIVERY,
        "scalar_instruction_profile": driver.POLICY, "source_identity": scope["source_identity"],
        "checker_sha256": driver.digest(driver.encoded(scope["source_identity"])), "solver": scope["solver"],
        "artifact_binding": {"native_artifact": build["native_artifact"], "build_receipt": build["build_receipt"],
            "object_artifact": native["object_artifact"], "object_sha256": object_sha, "final_image_sha256": final_sha,
            "machine_plan_sha256": plan_sha, "artifact_layout": driver.LAYOUT, "scalar_instruction_profile": driver.POLICY},
        "validation": deepcopy(validation), "queries": deepcopy(query_rows)}
    return dict(build=build, receipt=receipt, linked=linked, proof=proof, evidence=evidence,
        object_bytes=object_bytes, final_bytes=final_bytes, query_data=query_data, pins=pins,
        producer=producer, manifest=manifest, manifest_sha=manifest_sha, cold_sha=cold_sha,
        plan=plan, frame=frame, scope=scope, image_binding=image_binding)


def execution_fixture():
    f = fixture()
    subject = driver.validate_capture(**f)
    execution_subject = ref("execution", b"schema-only execution subject reference")
    cases = [{"function": "transform", "arguments": [255], "expected": {"status": "returned", "values": [6]}}]
    loaded = {"image_binding": deepcopy(f["image_binding"]), "exact_sealed_file_bytes_observed": True,
        "exact_live_executable_bytes_observed": True, "serialized_evidence_is_authority": False}
    report = {"schema": "hepta.hia.agent.selfhost-scalar-leaf-reuse-execution-observation.v3",
        "artifact_sha256": f["build"]["native_artifact"]["sha256"], "selfhost_execution_profile": driver.EXECUTION,
        "execution_subject": execution_subject, "source_identity": {"worker_sha256": f["pins"]["worker_sha256"],
            "catalog_sha256": f["pins"]["catalog_sha256"], "checker_source_identity": f["scope"]["source_identity"]},
        "worker_pid": 12345, "fresh_execution_process": True, "core_dump_disabled": True,
        "fresh_supplied_byte_validation": True, "complete": True, "admitted": True, "native_code_executed": True,
        "original_child_deadline_met": True, "full_rax_observed": True, "successor_process_reuse": False,
        "retained_receipt_authorizes_execution": False, "memory_observation": "read-only-current-process-descriptor",
        "planned_cases": 1, "completed_cases": 1, "measured_calls": 1, "warmup": 0, "repetitions": 1,
        "abi_probe_calls": 4, "argument_high_bit_patterns": driver.HIGH_WORDS,
        "validation": deepcopy(f["linked"]["validation"]), "loaded_before": loaded, "loaded_after": deepcopy(loaded),
        "observations": [{"status": "returned", "mismatch": False, "values": [6], "abi_probe_rax": ["6"] * 4,
                          "elapsed_ns": "7"}], "total_native_ns": "7"}
    run = {"status": "returned", "termination_confirmed": True, "started": True, "returncode": 0,
        "selfhost_execution_profile": driver.EXECUTION, "execution_subject": execution_subject, "report": report,
        "execution_queries": deepcopy(f["evidence"]["queries"])}
    return dict(run=run, artifact=f["build"]["native_artifact"], execution_subject=execution_subject,
        raw_subject=subject, image_binding=f["image_binding"], pins=f["pins"], cases=cases,
        query_data=f["query_data"], scope=f["scope"])


class V3CaptureControls(unittest.TestCase):
    def test_synthetic_inventory_is_accepted_only_as_consumer_control(self):
        f = fixture()
        subject = driver.validate_capture(**f)
        self.assertEqual(subject["scalar_instruction_profile"], driver.POLICY)
        self.assertNotEqual(f["object_bytes"][:4], b"\x7fELF")

    def test_relabelled_v1_or_v2_proof_profiles_remain_rejected(self):
        for destination in ("linked", "evidence"):
            for key in ("profile", "artifact_input_profile"):
                for legacy in ("hia.safe-core.pure-u8-scalar-leaf.supplied-elf.x86_64.v1",
                               "hia.safe-core.pure-u8-scalar-leaf.immediate.supplied-elf.x86_64.v1"):
                    with self.subTest(destination=destination, key=key, legacy=legacy):
                        f = fixture(); f[destination]["validation"][key] = legacy
                        with self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_legacy_instruction_policy_is_not_qualified_by_v3_report_names(self):
        for destination in ("linked", "evidence"):
            f = fixture(); f[destination]["validation"]["subject"]["scalar_instruction_profile"] = "hia.safe-core.pure-u8-scalar-leaf.v1"
            with self.subTest(destination=destination), self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_frame_magic_version_ABI_and_original_capture_are_required(self):
        for offset, replacement in ((0, b"HIALFV01"), (8, struct.pack("<Q", 2)),
                                    (48, struct.pack("<Q", 0)), (56, struct.pack("<Q", 7)),
                                    (64, b"X")):
            f = fixture(); raw = bytearray(f["frame"]); raw[offset:offset + len(replacement)] = replacement; f["frame"] = bytes(raw)
            with self.subTest(offset=offset), self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_explicit_plan_cannot_lose_ABI_reuse_or_original_identity(self):
        for key in ("abi_registers", "operand_reuse", "constant_forms"):
            f = fixture(); del f["plan"][key]
            with self.subTest(key=key), self.assertRaises(RuntimeError): driver.validate_capture(**f)
        f = fixture(); f["plan"]["operand_reuse"] = {"answer": "copy_lhs"}
        with self.assertRaises(RuntimeError): driver.validate_capture(**f)
        f = fixture(); f["plan"]["value_registers"]["x"] = "r8"
        with self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_original_object_and_final_image_cannot_be_replaced(self):
        for key in ("object_bytes", "final_bytes"):
            f = fixture(); f[key] += b" changed"
            with self.subTest(key=key), self.assertRaises(RuntimeError): driver.validate_capture(**f)
        f = fixture(); f["linked"]["object_bytes_hex"] = "00"
        with self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_original_queries_are_complete_ordered_and_byte_bound(self):
        for mutation in ("omit", "reorder", "content", "result", "name", "reference"):
            f = fixture(); validation = f["evidence"]["validation"]
            if mutation == "omit": f["evidence"]["queries"].pop()
            elif mutation == "reorder": f["evidence"]["queries"].reverse()
            elif mutation == "content": f["query_data"][validation["obligations"][0]["query_sha256"]] += b"changed"
            elif mutation == "result": validation["obligations"][1]["result"] = "sat"
            elif mutation == "name": validation["obligations"][0]["query_file"] = "other.smt2"
            else: f["evidence"]["queries"][0]["artifact"]["sha256"] = "f" * 64
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_cold_producer_manifest_backend_and_capture_seals_stay_bound(self):
        for mutation in ("cold", "manifest", "backend", "seals", "truncated", "stdin", "stderr", "compiler"):
            f = fixture(); raw = f["receipt"]["native_build"]["producer_receipt"]
            if mutation == "cold": f["cold_sha"] = "e" * 64
            elif mutation == "manifest": f["manifest_sha"] = "e" * 64
            elif mutation == "backend": f["pins"]["backend_sha256"] = "e" * 64
            elif mutation == "seals": raw["kernel_executable_seals"] = 7
            elif mutation == "truncated": raw["capture"]["stdout_complete"] = False
            elif mutation == "stdin": raw["capture"]["stdin_written_bytes"] -= 1
            elif mutation == "stderr": raw["capture"]["stderr_bytes"] = 1
            else: raw["compiler_sha256"] = "e" * 64
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_finite_claims_cannot_be_broadened_or_integer_coerced(self):
        changes = (("producer", "python_emitter_used", True), ("producer", "native_abi_and_operand_reuse_admission", 1),
            ("linked", "whole_worker_self_hosted", True), ("linked", "serialized_receipt_authorizes_execution", True),
            ("linked", "external_linker_used", 1), ("proof", "global_safety_proved", True),
            ("proof", "execution_authority_granted", True), ("scope", "fixture_only", 1))
        for group, key, value in changes:
            f = fixture()
            target = (f["receipt"]["native_build"]["producer_receipt"]["claims"] if group == "producer" else
                      f["linked"]["claims"] if group == "linked" else
                      f["proof"]["checks"][0] if group == "proof" else f["evidence"]["validation"]["claims"])
            target[key] = value
            with self.subTest(group=group, key=key), self.assertRaises(RuntimeError): driver.validate_capture(**f)

    def test_checker_solver_scope_and_original_query_results_cannot_drift(self):
        for key in ("source_identity", "solver", "property", "assumptions", "limits", "unproved_obligations"):
            f = fixture(); f["evidence"]["validation"][key] = "substituted"
            with self.subTest(key=key), self.assertRaises(RuntimeError): driver.validate_capture(**f)


class V3ExecutionControls(unittest.TestCase):
    def test_complete_synthetic_execution_inventory(self):
        self.assertEqual(driver.validate_execution_run(**execution_fixture()), 12345)

    def test_all_256_frozen_u8_cases_are_checked_individually(self):
        f = execution_fixture()
        f["cases"] = [{"function": "transform", "arguments": [value],
                       "expected": {"status": "returned", "values": [(value + 7) & 255]}}
                      for value in range(256)]
        report = f["run"]["report"]
        report.update(planned_cases=256, completed_cases=256, measured_calls=256, abi_probe_calls=1024)
        report["observations"] = [{"status": "returned", "mismatch": False, "values": [(value + 7) & 255],
            "abi_probe_rax": [str((value + 7) & 255)] * 4, "elapsed_ns": "7"} for value in range(256)]
        report["total_native_ns"] = str(7 * 256)
        self.assertEqual(driver.validate_execution_run(**f), 12345)
        report["observations"][128]["values"] = [0]
        with self.assertRaises(RuntimeError): driver.validate_execution_run(**f)

    def test_each_evaluation_and_later_lease_requires_a_distinct_native_child(self):
        children = set()
        for child in (101, 102, 103, 104, 105): driver.admit_fresh_child(children, child)
        for child in (101, 105, 0, -1, True, "106"):
            with self.subTest(child=child), self.assertRaises(RuntimeError): driver.admit_fresh_child(children, child)
        self.assertEqual(children, {101, 102, 103, 104, 105})

    def test_execution_subject_binds_all_original_publication_inputs(self):
        f = fixture(); receipt = f["receipt"]
        publication = {"receipt": receipt, "raw_subject": driver.validate_capture(**f), "plan": f["plan"]}
        subject = {"schema": "hepta.hia.agent.selfhost-scalar-leaf-reuse-execution-subject.v3",
            "execution_profile": driver.EXECUTION, "delivery_profile": driver.DELIVERY,
            "context": receipt["context"], "candidate": f["build"]["candidate"], "installation": f["pins"],
            "producer": f["producer"], "machine_plan": f["plan"], "codegen": receipt["codegen"], "output_kind": "shared",
            "native_build": receipt["native_build"], "object_artifact": receipt["object_artifact"], "foreign_buffer_exports": [],
            "signatures": {"transform": {"params": ["u8"], "returns": ["u8"]}},
            **{key: publication["raw_subject"][key] for key in ("core_sha256", "input_sha256", "object_sha256", "final_image_sha256")}}
        reference = ref("execution", driver.encoded(subject))
        driver.validate_execution_subject(subject, reference, publication, f["build"], f["pins"])
        for mutation in ("image", "plan", "ABI", "profile", "authority"):
            altered = deepcopy(subject)
            if mutation == "image": altered["final_image_sha256"] = "f" * 64
            elif mutation == "plan": altered["machine_plan"]["operand_reuse"]["answer"] = "copy_lhs"
            elif mutation == "ABI": altered["signatures"]["transform"]["returns"] = ["u64"]
            elif mutation == "profile": altered["execution_profile"] = "selfhost-scalar-leaf-execution-v1"
            else: altered["future_execution_authority"] = True
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                driver.validate_execution_subject(altered, ref("altered", driver.encoded(altered)), publication, f["build"], f["pins"])

    def test_each_child_requires_fresh_proof_original_deadline_and_no_receipt_authority(self):
        for key, value in (("fresh_execution_process", False), ("fresh_supplied_byte_validation", False),
            ("original_child_deadline_met", False), ("full_rax_observed", False),
            ("successor_process_reuse", True), ("retained_receipt_authorizes_execution", True),
            ("worker_pid", True), ("planned_cases", True), ("warmup", False), ("repetitions", True)):
            f = execution_fixture(); f["run"]["report"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError): driver.validate_execution_run(**f)

    def test_loaded_before_and_after_must_match_actual_original_image(self):
        for mutation in ("after", "wrong-image", "sealed", "live", "authority"):
            f = execution_fixture(); report = f["run"]["report"]
            if mutation == "after": report["loaded_after"]["extra"] = True
            elif mutation == "wrong-image":
                report["loaded_before"]["image_binding"]["final_image_sha256"] = "f" * 64
                report["loaded_after"] = deepcopy(report["loaded_before"])
            elif mutation == "sealed": report["loaded_before"]["exact_sealed_file_bytes_observed"] = False
            elif mutation == "live": report["loaded_before"]["exact_live_executable_bytes_observed"] = False
            else: report["loaded_before"]["serialized_evidence_is_authority"] = True
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError): driver.validate_execution_run(**f)

    def test_low_byte_match_does_not_hide_bad_full_RAX_or_high_argument_probes(self):
        for bad in ("262", str((1 << 64) + 6), "06", "+6", "6.0", "-250", 6, True):
            f = execution_fixture(); f["run"]["report"]["observations"][0]["abi_probe_rax"][2] = bad
            with self.subTest(bad=bad), self.assertRaises(RuntimeError): driver.validate_execution_run(**f)

    def test_wrong_cases_count_values_and_native_cost_sum_are_rejected(self):
        for mutation in ("wrong-value", "boolean", "missing-case", "extra-case", "cost", "lost-probe"):
            f = execution_fixture(); report = f["run"]["report"]
            if mutation == "wrong-value": report["observations"][0]["values"] = [7]
            elif mutation == "boolean": report["observations"][0]["values"] = [True]
            elif mutation == "missing-case": report["observations"].clear()
            elif mutation == "extra-case": report["observations"].append(deepcopy(report["observations"][0]))
            elif mutation == "cost": report["total_native_ns"] = "8"
            else: report["argument_high_bit_patterns"] = driver.HIGH_WORDS[:3]
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError): driver.validate_execution_run(**f)

    def test_execution_subject_and_fresh_query_inventory_cannot_be_substituted(self):
        for mutation in ("subject", "method", "query", "profile"):
            f = execution_fixture()
            if mutation == "subject": f["run"]["execution_subject"] = ref("other", b"other")
            elif mutation == "method": f["run"]["report"]["validation"]["checker"]["producer_reemission_used"] = True
            elif mutation == "query": f["run"]["execution_queries"].pop()
            else: f["run"]["report"]["validation"]["artifact_input_profile"] = "legacy-profile"
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError): driver.validate_execution_run(**f)


class V3OwnerAndLeaseControls(unittest.TestCase):
    def setUp(self):
        f = fixture(); self.pins, self.artifact = f["pins"], f["build"]["native_artifact"]
        self.lease = {"id": "lease-" + "a" * 32, "slot": driver.SLOT, "generation": "1", "artifact": self.artifact}

    def request(self, action="invoke"):
        return driver.consumer_request(action, self.pins, self.artifact, "1", lease=self.lease,
                                       argument=255 if action in {"invoke", "released-invoke"} else None)

    def test_fixed_consumer_rejects_request_shape_profile_arguments_and_lease_changes(self):
        for mutation in ("extra", "slot", "action", "generation", "catalog", "argument", "boolean", "lease-id", "lease-extra", "lease-artifact"):
            request = deepcopy(self.request())
            if mutation == "extra": request["command"] = "ignored-command"
            elif mutation == "slot": request["slot"] = "other-slot"
            elif mutation == "action": request["action"] = "arbitrary-process"
            elif mutation == "generation": request["generation"] = 1
            elif mutation == "catalog": request["installation"]["catalog_sha256"] = "6" * 64
            elif mutation == "argument": request["argument"] = 256
            elif mutation == "boolean": request["argument"] = True
            elif mutation == "lease-id": request["lease"]["id"] = "unknown"
            elif mutation == "lease-extra": request["lease"]["hidden"] = True
            else: request["lease"]["artifact"] = ref("other", b"other")
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError): driver.validate_consumer_request(request)

    def test_acquire_release_and_released_refusal_remain_exact(self):
        acquire = driver.consumer_request("acquire", self.pins, self.artifact, "1")
        driver.validate_consumer_result(self.lease, acquire)
        release = self.request("release")
        good = {"released": True, "generation": "1", "artifact_retained": True}
        driver.validate_consumer_result(good, release)
        for value in ({"released": True}, {**good, "generation": "0"}, {**good, "artifact_retained": False}, {**good, "released": 1}):
            with self.subTest(value=value), self.assertRaises(RuntimeError): driver.validate_consumer_result(value, release)
        refused = {"rejected": "E_HIA_LEASE", "phase": "admission", "message": "lease is released, unknown or modified"}
        request = self.request("released-invoke")
        driver.validate_consumer_result(refused, request)
        with self.assertRaises(RuntimeError): driver.validate_consumer_result({**refused, "phase": "execution"}, request)

    def test_process_owner_digest_binds_original_stdin_limits_and_identity(self):
        arguments = driver.consumer_arguments(self.request(), "fixture", config={"hia_worker": {
            "state_root": "/private/state", "artifact_roots": ["/private/artifacts"]}},
            runtime_source=Path("/source/runtime"), hepta=Path("/source/Hepta"),
            sources={"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}},
            manifest=Path("/private/manifest.json"), pin="c" * 64, private=Path("/private"))
        owner = {"id": "job-fixture", "host": arguments["host"], "execution_mode": "operator",
            "idempotency_key": arguments["idempotency_key"], "executable": arguments["executable"],
            "args": arguments["args"], "cwd": arguments["cwd"], "env_keys": [],
            "request_digest": driver.digest(driver.encoded({k: v for k, v in arguments.items() if k != "idempotency_key"}))}
        driver.validate_process_owner(owner, arguments)
        for key, value in (("stdin", "changed\n"), ("memory_max_bytes", 1), ("cpu_quota_percent", 1),
                           ("timeout_seconds", 1), ("env", {"CHANGED": "1"}), ("idempotency_key", "replacement")):
            altered = deepcopy(arguments); altered[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError): driver.validate_process_owner(owner, altered)

    def test_source_checks_surround_original_transport_without_a_fallback(self):
        events = []
        class Transport:
            def call(self, name, arguments): events.append((name, arguments)); return {"original": True}
            def list_tools(self): events.append("list"); return ["original"]
        bound = driver.SourceBoundTransport(Transport(), lambda: events.append("source"))
        self.assertEqual(bound.call("fixed", {}), {"original": True})
        self.assertEqual(events, ["source", ("fixed", {}), "source"])
        events.clear(); self.assertEqual(bound.list_tools(), ["original"])
        self.assertEqual(events, ["source", "list", "source"])

    def test_tracked_source_admission_refuses_modified_support_and_unknown_HEAD(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            data = {driver.DRIVER: SOURCE.read_bytes(), driver.SUPPORT: b"ADMITTED = True\n", driver.COMMON: b"ADMITTED = True\n"}
            for name, raw in data.items(): (root / name).write_bytes(raw)
            expected = "a" * 40
            def git(command, **_options):
                if "rev-parse" in command: return expected + "\n"
                name = command[-1]; raw = data[name]
                blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                return ("100644 blob " + blob + "\t" + name + "\0").encode()
            with patch.object(driver, "__file__", str(root / driver.DRIVER)), patch.object(driver.subprocess, "check_output", side_effect=git):
                support, common, identities = driver.load_reviewed_support(root, expected)
                self.assertTrue(support.ADMITTED and common.ADMITTED)
                self.assertEqual(set(identities), set(data))
                (root / driver.SUPPORT).write_bytes(b"ADMITTED = False\n")
                with self.assertRaises(RuntimeError): driver.load_reviewed_support(root, expected)
                with self.assertRaises(RuntimeError): driver.load_reviewed_support(root, "b" * 40)

    def test_readback_retains_original_bytes_once_and_refuses_mismatched_digest(self):
        calls, data = [], b"original immutable bytes"
        class Session:
            def read(self, reference): calls.append(reference); return data
        with tempfile.TemporaryDirectory() as directory:
            reader = driver.Readback(Session(), Path(directory) / "evidence")
            reference = ref("original", data)
            self.assertEqual(reader.read(reference, "original"), data)
            self.assertEqual(reader.read(reference, "same-original"), data)
            self.assertEqual(len(calls), 1)
            with self.assertRaises(RuntimeError): reader.read(ref("wrong", b"other"), "wrong")

    def test_duplicate_JSON_nonfinite_values_and_reference_changes_are_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError): driver.decode_json(raw)
        with self.assertRaises(RuntimeError): driver.reference({**self.artifact, "uri": "file:///replacement"})

    def test_CLI_requires_exact_source_binary_and_original_environment_selection(self):
        parser = driver.argument_parser()
        argv = ["--runtime", "/bin/runtime", "--runtime-source", "/source/runtime", "--hepta", "/source/hepta",
            "--cold-report", "/cold.json", "--output", "/output", "--expected-runtime-source", "a" * 40,
            "--expected-runtime-binary-sha256", "b" * 64, "--expected-hepta-source", "c" * 40, "--allow-disposable-sshd"]
        parsed = parser.parse_args(argv)
        self.assertEqual(parsed.environment_profile, driver.GITHUB_ENVIRONMENT)
        self.assertTrue(parsed.allow_disposable_sshd)
        self.assertEqual(driver.CONTEXT_WALL_MS, 120000)
        self.assertEqual(driver.NATIVE_WALL_MS, 10000)
        self.assertEqual(driver.CHILD_MEMORY_BYTES, 536870912)
        self.assertEqual(driver.WORKER_WALL_SECONDS, 120)
        self.assertEqual(driver.WORKER_MEMORY_BYTES, 1073741824)

    def test_new_consumer_does_not_alias_or_mutate_any_v1_capture_function(self):
        tree = ast.parse(SOURCE.read_bytes())
        capture = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "validate_capture")
        self.assertFalse(any(isinstance(node, ast.Attribute) and node.attr.startswith("validate_selfhost_scalar")
                             for node in ast.walk(capture)))
        self.assertFalse(any(isinstance(node, ast.Assign) and any(isinstance(t, ast.Attribute)
            and isinstance(t.value, ast.Name) and t.value.id == "support" for t in node.targets) for node in ast.walk(tree)))


if __name__ == "__main__":
    unittest.main()

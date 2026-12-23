#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Inert consumer and workflow controls; never dispatch HIA, MCP, SSH or native code."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "installed_m3_qualification_controls", ROOT / "deploy/qualify_hia_installed_m3_mcp.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def synthetic_completed_report():
    """Synthetic metadata only. It is never an installed qualification artifact."""
    source = {"runtime": {"commit": "a" * 40, "tree": "b" * 40},
              "hepta": {"commit": gate.HEPTA_SOURCE, "tree": gate.HEPTA_TREE}}
    no_scope = (
        "qualification_inherited", "old_four_profile_union_extended", "primitive_v8_qualification_inherited",
        "fresh_replay_is_new_codegen", "fresh_replay_repeats_solver", "original_source_records_rewritten",
        "original_physical_custody_restored", "installed_cold_rebuild_verified",
        "compiler_f0_external_ABI_qualified", "whole_worker_native", "universal_machine_refinement_proved",
        "default_selected", "production_activated")
    stdin = {"actual_owner_join_pending": False, "reconstructed_bytes_used_as_original": False,
             "actual_owner_join": {"terminal_publication_confirmed": True}}
    subject = {"generated_object_invocations": 0, "object_bytes": 16, "object_sha256": "c" * 64,
               "canonical_core_bytes": 17, "canonical_core_sha256": "d" * 64,
               "original_core_bytes_retained": True, "emission_stdin": stdin, "encoding_stdin": stdin}
    epoch = {"worker_count": 1, "workers": [{"synthetic_metadata_only": True}],
             "all_loaded_hepta_origins_inside_installation": True,
             "original_stdin_preserved_without_reencoding": True, "old_qualification_inherited": False}
    return {
        "schema": gate.SCHEMA, "status": "PASS", "profile": gate.PROFILE, "cleanup_errors": [],
        "checks": {name: True for name in gate.CHECKS}, "sources": source, "sources_after": copy.deepcopy(source),
        "runtime_binary_sha256": "e" * 64, "runtime_binary": {"sha256": "e" * 64},
        "client_sha256": "f" * 64, "source_reference_is_installed_qualification": False,
        "original_inputs": {**{name: "1" * 64 for name in ("cold_sha256", "module_manifest_sha256",
            "wheel_installation_report_sha256", "helper_manifests_input_sha256")}, "cold_binding": {"synthetic": True}},
        "installation": {name: "2" * 64 for name in
                         ("worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256")},
        "scope": {**{name: False for name in no_scope}, "selected_profile": gate.PROFILE,
                  "installed_M3_MCP_verified": True, "generated_object_invocations": 0},
        "budgets": {"worker_seconds": 120, "worker_memory_bytes": 1073741824,
            "transport_seconds": 180, "response_seconds": 30, "per_context_wall_ms": 600000,
            "per_context_native_wall_ms": 10000, "per_context_memory_bytes": 536870912,
            "portable_prepare_seconds": 120},
        "subjects": {name: copy.deepcopy(subject) for name in ("word", "complete")},
        "original_controller_epoch": copy.deepcopy(epoch), "fresh_controller_epoch": copy.deepcopy(epoch),
    }


class CompletedReportControls(unittest.TestCase):
    def setUp(self):
        self.report = synthetic_completed_report()

    def test_metadata_consumer_never_claims_activation_or_old_qualification(self):
        before = copy.deepcopy(self.report)
        value = gate.admit_completed(self.report)
        self.assertTrue(value["installed_M3_MCP_verified"])
        self.assertFalse(value["previous_qualification_inherited"])
        self.assertTrue(value["qualification_artifact_only"])
        self.assertFalse(value["generated_object_executed"])
        self.assertFalse(value["production_activated"])
        self.assertEqual(self.report, before)

    def test_missing_both_source_snapshots_cannot_pass_by_none_equality(self):
        for removal in (("sources",), ("sources_after",), ("sources", "sources_after")):
            value = copy.deepcopy(self.report)
            for name in removal:
                del value[name]
            with self.subTest(removal=removal), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_partial_failure_cleanup_and_wrong_profile_remain_hold(self):
        for key, wrong in (("status", "STARTED"), ("status", "HOLD"), ("cleanup_errors", ["unknown"]),
                           ("profile", "module-built-classic-v9-object-development-v1"),
                           ("schema", "hepta.runtime.installed-object-compiler-mcp.v1")):
            value = copy.deepcopy(self.report)
            value[key] = wrong
            with self.subTest(key=key, wrong=wrong), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_every_original_check_is_required_and_boolean_true_is_strict(self):
        for name in gate.CHECKS:
            for operation in ("missing", "false", "integer"):
                value = copy.deepcopy(self.report)
                if operation == "missing":
                    del value["checks"][name]
                else:
                    value["checks"][name] = False if operation == "false" else 1
                with self.subTest(check=name, operation=operation), self.assertRaises(ValueError):
                    gate.admit_completed(value)
        value = copy.deepcopy(self.report)
        value["checks"]["new_inferred_qualification"] = True
        with self.assertRaises(ValueError):
            gate.admit_completed(value)

    def test_other_hepta_tree_or_malformed_runtime_pin_never_inherits_qualification(self):
        for source, member, wrong in (
            ("hepta", "commit", "1" * 40), ("hepta", "tree", "2" * 40),
            ("runtime", "commit", "A" * 40), ("runtime", "tree", True)):
            value = copy.deepcopy(self.report)
            value["sources"][source][member] = wrong
            value["sources_after"] = copy.deepcopy(value["sources"])
            with self.subTest(source=source, member=member), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_actual_binary_observer_and_each_original_input_pin_are_required(self):
        changes = [("runtime_binary_sha256", None), ("client_sha256", "z" * 64),
                   ("runtime_binary", {"sha256": "0" * 64}),
                   ("source_reference_is_installed_qualification", True)]
        for key, wrong in changes:
            value = copy.deepcopy(self.report)
            value[key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.admit_completed(value)
        for key in self.report["original_inputs"]:
            value = copy.deepcopy(self.report)
            del value["original_inputs"][key]
            with self.subTest(input=key), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_false_scope_and_zero_invocation_are_not_truthy_numeric_aliases(self):
        for key, previous in self.report["scope"].items():
            if previous is not False:
                continue
            value = copy.deepcopy(self.report)
            value["scope"][key] = 0
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.admit_completed(value)
        for wrong in (False, 0.0, 1, -1):
            value = copy.deepcopy(self.report)
            value["scope"]["generated_object_invocations"] = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_component_budgets_cannot_be_extended_reduced_or_bool_coerced(self):
        for key, old in self.report["budgets"].items():
            for wrong in (old + 1, old - 1, True, str(old), float(old)):
                value = copy.deepcopy(self.report)
                value["budgets"][key] = wrong
                with self.subTest(key=key, wrong=wrong), self.assertRaises(ValueError):
                    gate.admit_completed(value)

    def test_both_complete_subjects_and_original_stdin_terminal_are_required(self):
        for label in ("word", "complete"):
            value = copy.deepcopy(self.report)
            del value["subjects"][label]
            with self.subTest(label=label, missing=True), self.assertRaises(ValueError):
                gate.admit_completed(value)
            for field, wrong in (("object_bytes", True), ("object_sha256", "z" * 64),
                                 ("canonical_core_bytes", 0), ("original_core_bytes_retained", 1)):
                value = copy.deepcopy(self.report)
                value["subjects"][label][field] = wrong
                with self.subTest(label=label, field=field), self.assertRaises(ValueError):
                    gate.admit_completed(value)
            for phase in ("emission_stdin", "encoding_stdin"):
                for field, wrong in (("actual_owner_join_pending", True),
                                     ("reconstructed_bytes_used_as_original", True),
                                     ("actual_owner_join", {"terminal_publication_confirmed": False})):
                    value = copy.deepcopy(self.report)
                    value["subjects"][label][phase][field] = wrong
                    with self.subTest(label=label, phase=phase, field=field), self.assertRaises(ValueError):
                        gate.admit_completed(value)

    def test_partial_epoch_or_inherited_owner_custody_is_refused(self):
        for epoch in ("original_controller_epoch", "fresh_controller_epoch"):
            for field, wrong in (("worker_count", True), ("worker_count", 0), ("worker_count", 2),
                                 ("workers", {}), ("workers", []),
                                 ("original_stdin_preserved_without_reencoding", False),
                                 ("old_qualification_inherited", True),
                                 ("all_loaded_hepta_origins_inside_installation", False)):
                value = copy.deepcopy(self.report)
                value[epoch][field] = wrong
                with self.subTest(epoch=epoch, field=field, wrong=wrong), self.assertRaises(ValueError):
                    gate.admit_completed(value)

    def test_exact_source_pair_requires_the_new_portable_successor(self):
        with mock.patch.object(gate.pair, "HEPTA_SOURCE", gate.HEPTA_SOURCE), \
                mock.patch.object(gate.pair, "HEPTA_TREE", gate.HEPTA_TREE):
            gate.exact_source_pair()
        for name in ("HEPTA_SOURCE", "HEPTA_TREE"):
            with mock.patch.object(gate.pair, "HEPTA_SOURCE", gate.HEPTA_SOURCE), \
                    mock.patch.object(gate.pair, "HEPTA_TREE", gate.HEPTA_TREE):
                setattr(gate.pair, name, "0" * 40)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    gate.exact_source_pair()


class CompilerStdinOriginalControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="installed-m3-original-stdin-")
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name)
        self.document = {"schema": "hepta.hia.program.v9", "functions": [{"name": "f0"}]}
        core = wire(self.document)
        self.checked = types.SimpleNamespace(
            sha256=gate.base.sha256(core), input_sha256=gate.base.sha256(core),
            scalar_entrypoints={"f0"}, as_dict=lambda: copy.deepcopy(self.document))
        self.pins = {name: character * 64 for name, character in
                     (("worker_sha256", "a"), ("backend_sha256", "b"),
                      ("catalog_sha256", "c"), ("native_helpers_sha256", "d"))}
        self.call = {"tool": "hia_emit", "arguments": {"request_key": "actual/emit", "value": 1}}
        self.receipt = {name: "e" * 64 for name in gate.COMPILER_FIELDS}
        self.receipt["compiler_cold_report_sha256"] = None
        self.receipt["compiler_provenance"] = {"compiler_sha256": "f" * 64}
        self.stdin = wire({**self.document, "exports": ["f0"]})
        self.request = {"tool": self.call["tool"], "arguments": copy.deepcopy(self.call["arguments"]),
                        "current_v9_module_backend": self.pins["backend_sha256"]}
        self.owner = {"pid": 234, "parent_pid": 123, "thread_id": 345, "created_ns": 123456789}
        self.record = {
            "schema": "hepta.hia.compiler-stdin-custody.v1", "invocation": "a" * 32,
            "request_id": "r-" + gate.base.sha256(wire(self.request)), "tool": self.call["tool"],
            "owner": self.owner, "installation": self.pins, "core_sha256": self.checked.sha256,
            "input_sha256": self.checked.input_sha256, **copy.deepcopy(self.receipt),
            "stdin_bytes": len(self.stdin), "stdin_sha256": gate.base.sha256(self.stdin),
            "retained_before_launch": True, "execution_observed": False,
        }
        self.capture = {"stdin_bytes": len(self.stdin), "stdin_written_bytes": len(self.stdin),
                        "stdin_sha256": gate.base.sha256(self.stdin),
                        "stdin_owner": {"compiler_pid": 456, "parent_pid": 234, "invocation": "a" * 32}}
        self.receipt.update(capture=self.capture, compiler_wire_sha256=gate.base.sha256(self.stdin))
        self.payloads = {}
        self.reads = []
        package = types.ModuleType("hepta")
        package.__path__ = []
        store = types.ModuleType("hepta.hia_agent_store")
        store.wire = wire
        patcher = mock.patch.dict(sys.modules, {"hepta": package, "hepta.hia_agent_store": store})
        patcher.start()
        self.addCleanup(patcher.stop)

    def artifact(self, label, raw):
        self.payloads[label] = raw
        return {"kind": label, "sha256": gate.base.sha256(raw), "bytes": len(raw)}

    def read(self, reference):
        self.reads.append(reference["kind"])
        raw = self.payloads[reference["kind"]]
        gate.base.require(reference["sha256"] == gate.base.sha256(raw)
                          and reference["bytes"] == len(raw), "synthetic issued artifact changed")
        return raw

    def prepare_artifacts(self):
        self.record["stdin"] = self.artifact("compiler-stdin-original", self.stdin)
        self.record["request"] = self.artifact("compiler-stdin-request", wire(self.request))
        self.record_raw = wire(self.record)
        self.capture["stdin_original"] = self.artifact("compiler-stdin-custody", self.record_raw)

    def call_consumer(self):
        self.prepare_artifacts()
        return gate.compiler_stdin_originals(
            types.SimpleNamespace(read=self.read), self.receipt, self.checked, self.pins,
            self.call, self.output, "actual")

    def test_three_originals_are_read_before_expectation_and_saved_byte_for_byte(self):
        value = self.call_consumer()
        self.assertEqual(self.reads,
                         ["compiler-stdin-custody", "compiler-stdin-original", "compiler-stdin-request"])
        folder = self.output / "actual-compiler-stdin"
        self.assertEqual((folder / "custody.original.json").read_bytes(), self.record_raw)
        self.assertEqual((folder / "stdin.original.bin").read_bytes(), self.stdin)
        self.assertEqual((folder / "request.original.json").read_bytes(), wire(self.request))
        self.assertTrue(value["actual_owner_join_pending"])
        self.assertFalse(value["reconstructed_bytes_used_as_original"])
        self.assertFalse(value["record"]["execution_observed"])

    def test_missing_prelaunch_record_never_reconstructs_input(self):
        with self.assertRaises(ValueError):
            gate.compiler_stdin_originals(types.SimpleNamespace(read=self.read), self.receipt,
                self.checked, self.pins, self.call, self.output, "missing")
        self.assertEqual(self.reads, [])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_all_original_record_fields_are_required(self):
        self.prepare_artifacts()
        before = copy.deepcopy(self.record)
        for name in before:
            self.record = copy.deepcopy(before)
            del self.record[name]
            raw = wire(self.record)
            self.capture["stdin_original"] = self.artifact("compiler-stdin-custody", raw)
            with self.subTest(name=name), self.assertRaises(ValueError):
                gate.compiler_stdin_originals(types.SimpleNamespace(read=self.read), self.receipt,
                    self.checked, self.pins, self.call, self.output, "missing-" + name)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_actual_write_count_hash_and_wire_pin_cannot_be_inferred(self):
        for field, wrong in (("stdin_bytes", True), ("stdin_written_bytes", 0),
                             ("stdin_sha256", "0" * 64)):
            original = self.capture[field]
            self.capture[field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.call_consumer()
            self.capture[field] = original
        self.receipt["compiler_wire_sha256"] = "1" * 64
        with self.assertRaises(ValueError):
            self.call_consumer()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_another_backend_request_is_not_the_actual_compiler_request(self):
        self.request["current_v9_module_backend"] = "0" * 64
        self.record["request_id"] = "r-" + gate.base.sha256(wire(self.request))
        with self.assertRaises(ValueError):
            self.call_consumer()

    def test_bool_float_and_integer_request_values_are_not_interchangeable(self):
        for value in (True, 1.0):
            self.request["arguments"]["value"] = value
            self.record["request_id"] = "r-" + gate.base.sha256(wire(self.request))
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.call_consumer()

    def test_unrelated_verification_cannot_be_used_as_encoding_stdin(self):
        self.call = {"tool": "hia_verify", "arguments": {"claims": ["core_admission"]}}
        self.request = {**self.call, "current_v9_module_backend": self.pins["backend_sha256"]}
        self.record.update(tool="hia_verify", request_id="r-" + gate.base.sha256(wire(self.request)))
        with self.assertRaises(ValueError):
            self.call_consumer()

    def test_wrong_request_id_subject_installation_or_compiler_provenance_is_refused(self):
        changes = (
            ("request_id", "r-" + "0" * 64), ("core_sha256", "1" * 64),
            ("input_sha256", "2" * 64), ("installation", {**self.pins, "backend_sha256": "3" * 64}),
            ("compiler_provenance", {"compiler_sha256": "4" * 64}),
            ("retained_before_launch", 1), ("execution_observed", 0))
        for field, wrong in changes:
            previous = copy.deepcopy(self.record[field])
            self.record[field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.call_consumer()
            self.record[field] = previous

    def test_parent_child_and_invocation_require_actual_strict_integer_owners(self):
        for field, wrong in (("compiler_pid", True), ("compiler_pid", 0),
                             ("parent_pid", 999), ("invocation", "b" * 32)):
            original = self.capture["stdin_owner"][field]
            self.capture["stdin_owner"][field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.call_consumer()
            self.capture["stdin_owner"][field] = original
        for field in self.owner:
            original = self.owner[field]
            self.owner[field] = True
            with self.subTest(owner=field), self.assertRaises(ValueError):
                self.call_consumer()
            self.owner[field] = original

    def test_complete_canonical_expected_bytes_never_replace_different_originals(self):
        self.stdin = wire({**self.document, "exports": []})
        self.record.update(stdin_bytes=len(self.stdin), stdin_sha256=gate.base.sha256(self.stdin))
        self.capture.update(stdin_bytes=len(self.stdin), stdin_written_bytes=len(self.stdin),
                            stdin_sha256=gate.base.sha256(self.stdin))
        self.receipt["compiler_wire_sha256"] = gate.base.sha256(self.stdin)
        with self.assertRaisesRegex(ValueError, "complete selected Core"):
            self.call_consumer()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_missing_or_changed_issued_original_fails_without_a_replacement_file(self):
        self.prepare_artifacts()
        del self.payloads["compiler-stdin-original"]
        with self.assertRaises(KeyError):
            gate.compiler_stdin_originals(types.SimpleNamespace(read=self.read), self.receipt,
                self.checked, self.pins, self.call, self.output, "missing")
        self.assertEqual(list(self.output.iterdir()), [])
        self.prepare_artifacts()
        self.payloads["compiler-stdin-original"] += b"\n"
        with self.assertRaisesRegex(ValueError, "artifact changed"):
            gate.compiler_stdin_originals(types.SimpleNamespace(read=self.read), self.receipt,
                self.checked, self.pins, self.call, self.output, "changed")
        self.assertEqual(list(self.output.iterdir()), [])


class OriginalTerminalAndJoinControls(unittest.TestCase):
    def setUp(self):
        self.streams = {"stdout": b'{"actual":1}\n', "stderr": b""}
        self.status = {
            "job_id": "original-owner", "launch_nonce": "a" * 32, "terminal_publication_protocol": 1,
            "exit_code": 0, "state": "succeeded", "terminal_publication_confirmed": True,
            "output_complete": True, "output_durable": True, "automatic_retry": False,
            "cancelled": False, "timed_out": False, "log_synced": {"stdout": True, "stderr": True},
            "log_truncated": {"stdout": False, "stderr": False}, "log_errors": {"stdout": None, "stderr": None},
            "log_bytes": {name: {"seen": len(raw), "stored": len(raw)} for name, raw in self.streams.items()},
        }

    def check(self):
        return gate.terminal_original(self.status, "original-owner", "a" * 32, 0, self.streams)

    def test_full_durable_terminal_binds_exact_stream_byte_counts(self):
        self.assertIsNone(self.check())
        failed = copy.deepcopy(self.status)
        failed.update(exit_code=2, state="failed")
        gate.terminal_original(failed, "original-owner", "a" * 32, 2, self.streams)

    def test_missing_or_wrong_owner_nonce_protocol_and_status_are_refused(self):
        for name, wrong in (("job_id", "another-owner"), ("launch_nonce", "b" * 32),
                            ("terminal_publication_protocol", True), ("exit_code", False),
                            ("state", "running"), ("output_durable", False),
                            ("terminal_publication_confirmed", False), ("automatic_retry", True)):
            original = self.status[name]
            self.status[name] = wrong
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check()
            self.status[name] = original

    def test_truncated_or_incomplete_logs_and_numeric_aliases_are_refused(self):
        for stream in self.streams:
            for field, wrong in (("log_synced", 1), ("log_truncated", True), ("log_errors", "partial")):
                original = self.status[field][stream]
                self.status[field][stream] = wrong
                with self.subTest(field=field, stream=stream), self.assertRaises(ValueError):
                    self.check()
                self.status[field][stream] = original
        for wrong in (True, 0.0, 999):
            original = self.status["log_bytes"]["stdout"]["stored"]
            self.status["log_bytes"]["stdout"]["stored"] = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.check()
            self.status["log_bytes"]["stdout"]["stored"] = original

    def joins(self):
        workers, subjects = [], {}
        for subject in ("word", "complete"):
            subjects[subject] = {}
            for phase in ("emission_stdin", "encoding_stdin"):
                key = subject + "/" + phase
                pid = 100 + len(workers)
                call = {"tool": "hia_emit" if phase == "emission_stdin" else "hia_verify",
                        "arguments": {"request_key": key, "flag": 1}}
                subjects[subject][phase] = {"record": {"owner": {"pid": pid}},
                    "original_call": call, "actual_owner_join_pending": True}
                workers.append({"epoch": "original", "request": copy.deepcopy(call), "actual_entry_pid": pid,
                    "owner": {"id": key}, "request_sha256": "c" * 64,
                    "terminal": {"terminal_publication_confirmed": True},
                    "originals": {"process-request.original.json": {"sha256": "d" * 64}}})
        return subjects, [{"workers": workers}, {"workers": []}]

    def test_four_actual_stdin_parents_join_only_original_epoch_owners(self):
        subjects, epochs = self.joins()
        gate.join_compiler_owners(subjects, epochs)
        for subject in subjects.values():
            for value in subject.values():
                self.assertFalse(value["actual_owner_join_pending"])
                self.assertEqual(value["actual_owner_join"]["epoch"], "original")
                self.assertTrue(value["actual_owner_join"]["terminal_publication_confirmed"])

    def test_fresh_same_key_cannot_be_substituted_for_the_original_codegen_owner(self):
        subjects, epochs = self.joins()
        epochs[0]["workers"][0]["epoch"] = "fresh"
        with self.assertRaises(ValueError):
            gate.join_compiler_owners(subjects, epochs)

    def test_missing_ambiguous_pid_or_request_type_alias_never_selects_one_owner(self):
        for mutation in ("missing", "duplicate", "pid", "request"):
            subjects, epochs = self.joins()
            if mutation == "missing":
                epochs[0]["workers"].pop(0)
            elif mutation == "duplicate":
                epochs[0]["workers"].append(copy.deepcopy(epochs[0]["workers"][0]))
            elif mutation == "pid":
                epochs[0]["workers"][0]["actual_entry_pid"] = 999
            else:
                epochs[0]["workers"][0]["request"]["arguments"]["flag"] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                gate.join_compiler_owners(subjects, epochs)


class BoundedPreparationAndOutcomeControls(unittest.TestCase):
    def process(self):
        return {"status": "OWNED_PROCESS_COMPLETED", "qualification_seconds": 60,
                "cleanup_seconds": 3, "exit_observed_before_deadline": True,
                "timed_out": False, "returncode": 0, "cleanup": {"complete": True}}

    def test_original_sixty_plus_three_bound_must_have_observed_zero_exit_and_cleanup(self):
        gate.completed_process(self.process(), seconds=60)
        for key, wrong in (("status", "STARTED"), ("qualification_seconds", 61),
                           ("cleanup_seconds", 4), ("cleanup_seconds", True), ("returncode", False),
                           ("timed_out", True), ("exit_observed_before_deadline", False),
                           ("cleanup", {"complete": False})):
            value = self.process()
            value[key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.completed_process(value, seconds=60)

    def outcome(self, *, steps=None, report=None):
        temporary = tempfile.TemporaryDirectory(prefix="installed-m3-outcome-")
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "report.json"
        gate.base.write_json(path, synthetic_completed_report() if report is None else report)
        adapter = types.SimpleNamespace(STAGES=("cold", "generation_core_controls_pin", "generation_core_mcp"))
        defaults = {name: {"outcome": "success"} for name in
                    ("cold", "generation_core_controls_pin", "python_prefix", "installed_source_controls",
                     "installed_environment", "installed_m3_mcp")}
        with mock.patch.object(gate.pair, "load_module", return_value=adapter):
            return gate.stage_outcomes(defaults if steps is None else steps, path, "a" * 40, gate.HEPTA_SOURCE)

    def test_new_profile_outcome_does_not_require_or_inherit_old_profile_mcp(self):
        value = self.outcome()
        self.assertEqual(value["status"], "PASS")
        self.assertNotIn("generation_core_mcp", value["required_stage_outcomes"])
        self.assertTrue(value["installed_M3_MCP_qualified"])
        self.assertFalse(value["original_four_profiles_replaced"])
        self.assertFalse(value["qualification_inherited"])

    def test_source_stage_success_cannot_replace_partial_new_installed_report(self):
        report = synthetic_completed_report()
        report["status"] = "STARTED"
        value = self.outcome(report=report)
        self.assertEqual(value["status"], "HOLD")
        self.assertFalse(value["installed_M3_MCP_qualified"])
        self.assertIsNotNone(value["report_read_or_admission_error"])

    def test_each_missing_failed_skipped_or_cancelled_original_stage_is_hold(self):
        names = ("cold", "generation_core_controls_pin", "python_prefix", "installed_source_controls",
                 "installed_environment", "installed_m3_mcp")
        for name in names:
            for outcome in (None, "failure", "skipped", "cancelled"):
                steps = {key: {"outcome": "success"} for key in names}
                if outcome is None:
                    del steps[name]
                else:
                    steps[name]["outcome"] = outcome
                with self.subTest(name=name, outcome=outcome):
                    value = self.outcome(steps=steps)
                    self.assertEqual(value["status"], "HOLD")

    def test_source_pair_mismatch_cannot_be_hidden_by_successful_stages(self):
        value = synthetic_completed_report()
        value["sources"]["runtime"]["commit"] = "b" * 40
        value["sources_after"] = copy.deepcopy(value["sources"])
        result = self.outcome(report=value)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("another exact source pair", result["report_read_or_admission_error"]["message"])

    def test_stage_input_is_read_without_product_invocation(self):
        with (mock.patch.object(gate, "Qualification", side_effect=AssertionError("no product")),
              mock.patch.object(gate, "prepare_environment", side_effect=AssertionError("no preparation"))):
            self.assertEqual(self.outcome()["status"], "PASS")



class InstalledWorkflowSourceControls(unittest.TestCase):
    def test_live_original_stage_authority_matches_the_independent_new_job(self):
        adapter = gate.pair.load_module("installed_m3_source_stage_authority",
            ROOT / "scripts/hia_generation_core_ci.py")
        self.assertEqual(adapter.STAGES[-1], "generation_core_mcp")
        _, current = self.workflow("hia-installed-m3.yml")
        self.assertEqual(set(current), set(adapter.STAGES[:-1]) | {
            "python_prefix", "installed_source_controls", "installed_environment", "installed_m3_mcp",
            "installed_word64_mcp"})

    def workflow(self, name):
        raw = (ROOT / ".github/workflows" / name).read_text()
        parts = raw.split("\n      - name: ")[1:]
        steps = {}
        for part in parts:
            rows = part.splitlines()
            fields = {}
            for line in rows[1:]:
                if line.startswith("        id: "):
                    fields["id"] = line.removeprefix("        id: ")
                if line.startswith("        if: "):
                    fields["if"] = line.removeprefix("        if: ")
            fields["text"] = part
            if "        run: |\n" in part:
                script = part.split("        run: |\n", 1)[1]
                fields["run"] = "\n".join(line[10:] if line.startswith("          ") else line
                                          for line in script.splitlines()).rstrip()
            if "id" in fields:
                self.assertNotIn(fields["id"], steps)
                steps[fields["id"]] = fields
        return raw, steps

    def test_original_same_job_preconditions_are_preserved_without_the_old_mcp_union(self):
        _, original = self.workflow("hia-current-generation-core.yml")
        new_text, current = self.workflow("hia-installed-m3.yml")
        self.assertNotIn("generation_core_mcp", current)
        self.assertIn("installed_m3_mcp", current)
        self.assertIn("    timeout-minutes: 60\n", new_text)
        self.assertIn("  contents: read\n", new_text)
        for name, previous in original.items():
            if name == "generation_core_mcp":
                continue
            self.assertIn(name, current)
            expected = previous.get("run")
            if expected is None:
                continue
            expected = expected.replace("hia-current-generation-core", "hia-installed-m3")
            if name == "dependencies":
                actual_lines = iter(current[name]["run"].splitlines())
                for line in expected.splitlines():
                    self.assertTrue(any(value == line for value in actual_lines), (name, line))
            else:
                self.assertEqual(current[name]["run"], expected, name)

    def test_same_job_paths_bind_cold_m3_core_original_worker_and_fresh_wheel(self):
        text, steps = self.workflow("hia-installed-m3.yml")
        run = steps["installed_m3_mcp"]["run"]
        self.assertIn("--profile installed-module-m3-native-core-object-v1", run)
        for suffix in (
            "cold.json", "generation-core-build/installation-files/module-generation-core-manifest.json",
            "generation-core-worker", "installed-environment/helper-manifests.json",
            "installed-environment/wheel-installation/installed",
            "installed-environment/wheel-installation/wheel-installation.json", "installed-m3-mcp"):
            self.assertIn('"$RUNNER_TEMP/hia-installed-m3/' + suffix + '"', run)
        self.assertIn("--module-manifest-sha256", run)
        self.assertIn("--expected-runtime-source", run)
        self.assertNotIn("actions/download-artifact", text)
        self.assertNotIn("module-built-classic-v9-generational-native-core-object-development-v1", run)
        self.assertIn("steps.installed_environment.outcome == 'success'", steps["installed_m3_mcp"]["if"])

    def test_private_prefix_is_single_explicit_preparation_before_original_cold(self):
        text, steps = self.workflow("hia-installed-m3.yml")
        self.assertEqual(text.count("deploy/prepare_hia_private_python.py --derive-timestamp-pyc"), 1)
        self.assertLess(text.index("id: python_prefix"), text.index("id: cold"))
        run = steps["python_prefix"]["run"]
        self.assertIn('"$RUNNER_TEMP/hia-installed-m3-private-python"', run)
        self.assertIn('"$RUNNER_TEMP/hia-installed-m3-private-python/prefix/bin" >> "$GITHUB_PATH"', run)
        self.assertIn("tests/test_hia_private_python.py", run)
        self.assertIn("tests/test_hia_private_timestamp_cache.py", run)
        self.assertNotIn("sudo", run)

    def test_complete_owner_stdin_failure_and_original_cache_paths_always_upload(self):
        text, _ = self.workflow("hia-installed-m3.yml")
        upload = text.split("      - name: Retain all same-job inputs original owners compiler stdin and failure streams\n")[1]
        self.assertIn("        if: always()\n", upload)
        self.assertIn("          include-hidden-files: true\n", upload)
        self.assertIn("runner.temp }}/hia-installed-m3/\n", upload)
        for suffix in ("*.json", "*.elf", "*-probe.stdout", "*-probe.stderr",
                       "timestamp-cache-compiler.stdout", "timestamp-cache-compiler.stderr",
                       "timestamp-cache-files/*.pyc", "timestamp-cache-mode-files/*.pyc"):
            self.assertIn("runner.temp }}/hia-installed-m3-private-python/" + suffix, upload)

    def test_new_controls_are_live_and_an_outcome_is_retained_on_failure(self):
        text, steps = self.workflow("hia-installed-m3.yml")
        controls = steps["installed_source_controls"]["run"]
        for test in ("test_hia_installed_mcp.py", "test_hia_installed_object_compiler.py",
                     "test_hia_installed_m3_compiler.py", "test_hia_installed_m3_qualification.py"):
            self.assertIn("tests/" + test, controls)
        for test in ("tests.test_hia_compiler_stdin", "tests.test_hia_module_core_observation",
                     "tests.test_hia_installed_m3_core"):
            self.assertIn(test, controls)
        outcome = text.split("      - name: Preserve this profile outcome without extending the old four-profile union\n")[1]
        self.assertIn("        if: always()\n", outcome)
        self.assertIn("deploy/qualify_hia_installed_m3_mcp.py outcomes", outcome)
        self.assertIn('"installed_M3_MCP_qualified": False', outcome)



class RefusalRequestSchemaControls(unittest.TestCase):
    """Validate original negative requests; synthetic replies grant no MCP result."""
    def fixture(self, *, wrong_code=None):
        from jsonschema import Draft202012Validator
        catalog = json.loads((ROOT / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        schemas = {item["name"]: item["inputSchema"] for item in catalog["tools"]}
        testcase = self

        def profile(name):
            return {"id": "fixture-" + name, "sha256": "1" * 64}

        def artifact(name):
            return {"id": "fixture-" + name, "sha256": "2" * 64,
                    "uri": "hia://artifacts/fixture-" + name}

        class InertSession:
            def __init__(self):
                self.sequence = 0
                self.catalog_sha256 = catalog["catalog_sha256"]
                self.context = profile("context")
                self.profiles = {name: profile(name) for name in ("backend", "validation", "plan", "lowering")}
                self.artifact_inputs = []

            def key(self, label):
                self.sequence += 1
                return "fixture-refusal/" + str(self.sequence) + "/" + label

            def arguments(self, *, mutable=True, context=True, **fields):
                value = {"catalog_sha256": self.catalog_sha256}
                if mutable:
                    value["request_key"] = self.key("call")
                if context:
                    value["context"] = copy.deepcopy(self.context)
                value.update(fields)
                return value

            def artifact(self, value):
                self.artifact_inputs.append(copy.deepcopy(value))
                return artifact("plan")

        expected = (
            ("hia_emit", "E_HIA_SELFHOST_PROFILE"),
            ("hia_describe", "E_HIA_PROFILE"),
            ("hia_emit", "E_HIA_PROFILE_STALE"),
            ("hia_verify", "E_HIA_SELFHOST_PROFILE"),
            ("hia_evaluate", "E_HIA_MODULE_V9_PROFILE"),
            ("hia_slot_status", "E_HIA_MODULE_V9_PROFILE"),
            ("hia_rollback", "E_HIA_MODULE_V9_PROFILE"),
            ("hia_adopt", "E_HIA_MODULE_V9_PROFILE"),
        )

        class InertClient:
            def __init__(self):
                self.records = []

            def call(self, tool, arguments, *, expected_status):
                # Real pinned schema validation, before the synthetic boundary reply.
                Draft202012Validator(schemas[tool]).validate(arguments)
                index = len(self.records)
                testcase.assertLess(index, len(expected))
                testcase.assertEqual(tool, expected[index][0])
                testcase.assertEqual(expected_status, "rejected")
                code = wrong_code if wrong_code is not None and index == 3 else expected[index][1]
                response = {"status": "rejected", "error": {"code": code}}
                self.records.append({"tool": tool, "arguments": copy.deepcopy(arguments),
                                     "response": copy.deepcopy(response), "synthetic_metadata_only": True})
                return response

        session = InertSession()
        candidate = artifact("candidate")
        admitted, encoded = artifact("core-receipt"), artifact("encoding-receipt")
        word = {
            "session": session, "candidate": candidate,
            "arguments": session.arguments(candidate=candidate, backend_profile=copy.deepcopy(session.profiles["backend"]),
                output_kind="object", codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
                verification_receipts=[admitted]),
            "emitted": {"native_artifact": artifact("object"), "build_receipt": artifact("build")},
            "admitted": {"verification_receipt": admitted},
            "encoded": {"verification_receipt": encoded},
        }
        qualification = gate.Qualification.__new__(gate.Qualification)
        qualification.client = InertClient()
        qualification.report = {"checks": {}}
        qualification.keep = mock.Mock()
        qualification.save = mock.Mock()
        return qualification, word, schemas, expected

    def test_all_eight_original_refusals_have_valid_public_request_schemas(self):
        qualification, word, _schemas, expected = self.fixture()
        before = copy.deepcopy({key: value for key, value in word.items() if key != "session"})
        profiles_before = copy.deepcopy(word["session"].profiles)
        with mock.patch.object(gate.subprocess, "run", side_effect=AssertionError("no product process")):
            qualification.refuse_word(word)
        calls = qualification.client.records
        self.assertEqual(len(calls), 8)
        self.assertEqual([(call["tool"], call["response"]["error"]["code"]) for call in calls], list(expected))
        subject = calls[3]["arguments"]["subject"]
        self.assertEqual(subject["backend_profile"], profiles_before["backend"])
        self.assertEqual(subject["plan_profile"], profiles_before["plan"])
        self.assertEqual(subject["kind"], "agent_machine_plan")
        self.assertEqual(qualification.keep.call_count, 8)
        self.assertEqual(qualification.save.call_count, 1)
        self.assertEqual(len(qualification.report["refusals"]), 8)
        self.assertEqual(word["session"].profiles, profiles_before)
        self.assertEqual({key: value for key, value in word.items() if key != "session"}, before)

    def test_missing_machine_plan_backend_reproduces_the_client_schema_refusal(self):
        from jsonschema import Draft202012Validator, ValidationError
        qualification, word, schemas, _expected = self.fixture()
        qualification.refuse_word(word)
        request = copy.deepcopy(qualification.client.records[3]["arguments"])
        del request["subject"]["backend_profile"]
        with self.assertRaises(ValidationError):
            Draft202012Validator(schemas["hia_verify"]).validate(request)

    def test_another_backend_error_is_not_accepted_as_the_expected_refusal(self):
        qualification, word, _schemas, _expected = self.fixture(wrong_code="E_HIA_PROFILE")
        with self.assertRaisesRegex(ValueError, "machine-plan"):
            qualification.refuse_word(word)
        self.assertEqual(len(qualification.client.records), 4)
        self.assertEqual(qualification.keep.call_count, 3)
        qualification.save.assert_not_called()
        self.assertNotIn("shared_unissued_stale_backend_plan_and_execution_refused", qualification.report["checks"])
        self.assertNotIn("adoption_rollback_and_slot_access_refused_before_effects", qualification.report["checks"])


class _InstalledCustodyScheduleFixture:
    """Tiny metadata and bytes only; no Worker, compiler or product is started."""
    READS = ("candidate", "build-receipt", "native", "build-object",
             "emission-record", "emission-stdin", "emission-request",
             "encoding-evidence", "encoding-record", "encoding-stdin",
             "encoding-request", "admission-evidence")

    def __init__(self, testcase):
        self.testcase = testcase
        self.directory = tempfile.TemporaryDirectory(prefix="installed-m3-custody-order-")
        testcase.addCleanup(self.directory.cleanup)
        self.events, self.reads, self.original_calls = [], [], []
        self.references, self.bytes = {}, {}
        self.allow_reads, self.fail_read, self.fail_observation = False, None, False
        self.document = {"schema": "hepta.hia.program.v9", "exports": ["fixture_scalar"]}
        core = wire(self.document)
        self.checked = types.SimpleNamespace(
            canonical_bytes=core, sha256=gate.base.sha256(core), input_sha256="1" * 64,
            structured_bytes=None, scalar_entrypoints={"fixture_scalar": []},
            as_dict=lambda: copy.deepcopy(self.document))
        self.pins = {"worker_sha256": "2" * 64, "backend_sha256": "3" * 64,
                     "catalog_sha256": "4" * 64, "native_helpers_sha256": "5" * 64}
        self.identity = {"fixture_installed_identity": True}
        candidate = self.put("candidate", core)
        self.put("source", core)
        native = b"inert object bytes; never executable"
        native_ref = self.put("native", native)
        object_ref = self.put("build-object", native)
        self.put("admission-evidence", wire({"fixture_admission": True}))
        self.admitted = {"checks": [{"claim": "core_admission", "status": "proved",
                                    "evidence_artifact": self.references["admission-evidence"]}],
                         "verification_receipt": {"fixture": "admission"}}
        receipts = {}
        for role in ("emission", "encoding"):
            stdin = self.put(role + "-stdin", core)
            request = self.put(role + "-request", wire({"fixture_original_call": role}))
            record = self.put(role + "-record", wire({"stdin": stdin, "request": request}))
            receipts[role] = {"core_sha256": self.checked.sha256,
                "exports": ["fixture_scalar"], "installed_m3_native_core": self.identity,
                "artifact_bytes": len(native), "artifact_sha256": gate.base.sha256(native),
                "capture": {"execution": "sealed-memfd-exec", "leader_reaped": True,
                            "returncode": 0, "stdin_original": record}}
        self.built = {"output_kind": "object", "candidate": candidate,
            "core_sha256": self.checked.sha256, "object_artifact": object_ref,
            "native_build": {"core_sha256": self.checked.sha256,
                             "producer_receipt": receipts["emission"]}}
        build_ref = self.put("build-receipt", wire(self.built))
        self.emitted = {"build_receipt": build_ref, "native_artifact": native_ref,
            "codegen_backend": "hia-selfhost", **dict.fromkeys(("llvm_codegen_used",
                "external_assembler_used", "linker_used", "native_execution_observed", "adopted"), False)}
        evidence = {"method": "complete_native_rederivation", "bytes_equal": True,
            "object_identity_equal": True, "native_build": {"producer_receipt": receipts["encoding"]}}
        evidence_ref = self.put("encoding-evidence", wire(evidence))
        self.encoded = {"checks": [{"claim": "encoding_check", "status": "proved",
                                   "evidence_artifact": evidence_ref}],
                        "verification_receipt": {"fixture": "encoding"}}
        self.imported = {"candidate": candidate, "core_admitted": True, "adopted": False}
        fixture = self

        class Client:
            def __init__(self):
                self.records = []

            def record(self, tool, arguments, response):
                self.records.append({"tool": tool, "arguments": copy.deepcopy(arguments),
                                     "response": copy.deepcopy(response)})

            def result(self, tool, arguments):
                testcase.assertEqual(tool, "hia_candidate")
                fixture.events.append("candidate")
                self.record(tool, arguments, {"status": "completed", "result": fixture.imported})
                return copy.deepcopy(fixture.imported)

            def call(self, tool, arguments):
                testcase.assertEqual(tool, "hia_emit")
                fixture.events.append("emit")
                response = {"status": "completed", "result": copy.deepcopy(fixture.emitted)}
                self.record(tool, arguments, response)
                return response

        class Session:
            def __init__(self):
                self.manifest = {"installation": fixture.pins}
                self.profiles = {"lowering": {"id": "fixture-lowering"}}
                self.backend = {"id": "fixture-backend"}
                self.context, self.sequence = None, 0

            def freeze(self, workload):
                testcase.assertIsNone(self.context)
                self.context = {"id": "fixture-original-context", "sha256": "6" * 64}
                fixture.events.append("freeze")

            def arguments(self, *, context=True, **fields):
                self.sequence += 1
                value = {"request_key": "fixture/" + str(self.sequence), **fields}
                if context:
                    value["context"] = copy.deepcopy(self.context)
                return value

            def verify(self, reference):
                testcase.assertEqual(reference, candidate)
                fixture.events.append("verify")
                fixture.client.record("hia_verify", self.arguments(candidate=reference,
                    claims=["core_admission"]), {"status": "completed", "result": fixture.admitted})
                return copy.deepcopy(fixture.admitted)

            def encoding(self, reference, emitted):
                testcase.assertEqual(reference, candidate)
                testcase.assertEqual(emitted, fixture.emitted)
                fixture.events.append("encoding")
                fixture.client.record("hia_verify", self.arguments(candidate=reference,
                    claims=["encoding_check"]), {"status": "completed", "result": fixture.encoded})
                return copy.deepcopy(fixture.encoded)

            def read(self, reference):
                if not fixture.allow_reads:
                    raise RuntimeError("original context controls must precede custody reads")
                name = reference["id"].removeprefix("fixture-")
                testcase.assertEqual(reference, fixture.references[name])
                fixture.reads.append(name)
                if name == fixture.fail_read:
                    raise ValueError("missing original custody bytes")
                raw = fixture.bytes[name]
                fixture.client.record("hia_read", {"artifact": reference}, {"content": raw.hex()})
                return raw

        self.client, self.session = Client(), Session()
        q = self.qualification = gate.Qualification.__new__(gate.Qualification)
        q.client = self.client
        q.Session = lambda client, prefix: self.session
        q.pins, q.binding = self.pins, {"installed_identity": self.identity}
        q.contract, q.compiler_manifest, q.selected = {}, {}, {"fixture_selection": True}
        q.report, q.output = {"subjects": {}, "checks": {}}, Path(self.directory.name)
        q.expected_objects = {"complete": {"bytes": len(native), "sha256": gate.base.sha256(native)}}
        q.capture_source = lambda session, label, raw: self.references["source"]
        q.keep = lambda label, call: {"owner": {"id": "fixture-owner-" + label}}
        q.save = mock.Mock()

    def put(self, name, raw):
        reference = {"id": "fixture-" + name, "sha256": gate.base.sha256(raw),
                     "uri": "hia://artifacts/fixture-" + name}
        self.references[name], self.bytes[name] = reference, raw
        return reference

    def produce(self):
        with mock.patch.object(gate, "selected_profile", return_value=self.qualification.selected):
            return self.qualification.emit_subject("complete", self.checked,
                {"fixture_workload": True}, {"fixture_source": True})

    def compiler_originals(self, session, receipt, checked, pins, original_call, output, label):
        role = "emission" if label.endswith("-emission") else "encoding"
        self.testcase.assertIs(checked, self.checked)
        self.testcase.assertEqual(pins, self.pins)
        self.testcase.assertEqual(original_call["tool"], "hia_emit" if role == "emission" else "hia_verify")
        if role == "encoding":
            self.testcase.assertEqual(original_call["arguments"]["claims"], ["encoding_check"])
        self.original_calls.append(copy.deepcopy(original_call))
        record = json.loads(session.read(receipt["capture"]["stdin_original"]))
        session.read(record["stdin"])
        session.read(record["request"])
        return {"record": {"invocation": ("a" if role == "emission" else "b") * 32},
                "fixture_original_call": copy.deepcopy(original_call)}

    def observations(self, session, admitted, built, encoded, checked, identity):
        session.read(admitted["checks"][0]["evidence_artifact"])
        if self.fail_observation:
            raise ValueError("changed original native Core observation")
        self.testcase.assertEqual(identity, self.identity)
        return {"fixture_native_observations": True}

    def retain(self, subject):
        self.allow_reads = True
        with mock.patch.object(gate, "compiler_stdin_originals", side_effect=self.compiler_originals), \
             mock.patch.object(gate, "native_core_observations", side_effect=self.observations):
            self.qualification.retain_subject("complete", subject)


class InstalledCustodyScheduleControls(unittest.TestCase):
    def assert_pending(self, fixture, subject):
        self.assertIn("_pending_custody", subject)
        self.assertEqual(fixture.qualification.report["checks"], {})
        fixture.qualification.save.assert_not_called()

    def test_same_context_semantics_complete_before_any_paged_custody(self):
        fixture = _InstalledCustodyScheduleFixture(self)
        subject = fixture.produce()
        self.assertEqual(fixture.events, ["freeze", "candidate", "verify", "emit", "encoding"])
        self.assertEqual(fixture.reads, [])
        self.assert_pending(fixture, subject)
        calls = subject["_pending_custody"]
        self.assertEqual(calls["emission_call"]["tool"], "hia_emit")
        self.assertEqual(calls["encoding_call"]["tool"], "hia_verify")
        self.assertEqual(calls["emission_call"]["arguments"]["context"], fixture.session.context)
        self.assertEqual(calls["encoding_call"]["arguments"]["context"], fixture.session.context)

    def test_all_original_refs_and_two_invocations_are_retained_before_final_shape(self):
        fixture = _InstalledCustodyScheduleFixture(self)
        subject = fixture.produce()
        originals = copy.deepcopy(subject["_pending_custody"])
        fixture.retain(subject)
        self.assertEqual(fixture.reads, list(fixture.READS))
        self.assertNotEqual(fixture.references["native"], fixture.references["build-object"])
        self.assertEqual(fixture.references["native"]["sha256"], fixture.references["build-object"]["sha256"])
        self.assertEqual(fixture.original_calls, [originals["emission_call"], originals["encoding_call"]])
        self.assertEqual(set(subject), {"session", "checked", "core_bytes", "candidate", "artifact",
            "admitted", "arguments", "response", "emitted", "first_owner", "build_raw", "built",
            "object_bytes", "encoded"})
        self.assertEqual(subject["build_raw"], fixture.bytes["build-receipt"])
        self.assertEqual(subject["built"], fixture.built)
        self.assertEqual(subject["object_bytes"], fixture.bytes["native"])
        self.assertEqual((fixture.qualification.output / "complete.o").read_bytes(), fixture.bytes["native"])
        self.assertEqual(fixture.qualification.report["checks"], {
            "complete_complete_Core_object_encoding_and_original_stdin": True,
            "complete_actual_HIA_Core_verification_emission_encoding": True})
        fixture.qualification.save.assert_called_once()
        self.assertEqual(fixture.events.count("freeze"), 1)

    def test_import_authority_refuses_before_verify_even_when_reads_are_deferred(self):
        for field, value in (("core_admitted", False), ("adopted", True)):
            with self.subTest(field=field):
                fixture = _InstalledCustodyScheduleFixture(self)
                fixture.imported[field] = value
                with self.assertRaisesRegex(ValueError, "did not admit"):
                    fixture.produce()
                self.assertEqual(fixture.events, ["freeze", "candidate"])
                self.assertEqual(fixture.reads, [])
                self.assertEqual(fixture.qualification.report["checks"], {})

    def test_each_missing_original_keeps_custody_incomplete(self):
        for name in _InstalledCustodyScheduleFixture.READS:
            with self.subTest(original=name):
                fixture = _InstalledCustodyScheduleFixture(self)
                subject = fixture.produce()
                fixture.fail_read = name
                with self.assertRaisesRegex(ValueError, "missing original custody bytes"):
                    fixture.retain(subject)
                self.assertEqual(fixture.reads[-1], name)
                self.assert_pending(fixture, subject)

    def test_native_observation_failure_does_not_publish_custody_checks(self):
        fixture = _InstalledCustodyScheduleFixture(self)
        subject = fixture.produce()
        fixture.fail_observation = True
        with self.assertRaisesRegex(ValueError, "changed original native Core"):
            fixture.retain(subject)
        self.assertEqual(fixture.reads, list(fixture.READS))
        self.assert_pending(fixture, subject)
        self.assertTrue((fixture.qualification.output / "complete.o").is_file())

    def test_original_run_keeps_late_byte_or_refusal_failure_hold_with_pending_inputs(self):
        for failure in ("byte", "refusal"):
            with self.subTest(failure=failure):
                fixture = _InstalledCustodyScheduleFixture(self)
                q = fixture.qualification
                q.transport = q.ssh = None
                q.complete, q.cleanup_errors = False, []
                q.journal = mock.Mock()
                q.report["scope"] = {"installed_M3_MCP_verified": False}
                for name in ("admit_sources", "prepare_installation", "start_mcp", "frontend_scene",
                             "lifecycle_scene", "final_source_checks"):
                    setattr(q, name, mock.Mock())
                def scene():
                    subject = fixture.produce()
                    q.subjects = {"complete": subject}
                    if failure == "refusal":
                        raise ValueError("complete f0 was not refused at the original Core import boundary")
                    fixture.fail_read = "encoding-stdin"
                    fixture.retain(subject)
                q.subjects_scene = scene
                report = q.run()
                self.assertEqual(report["status"], "HOLD")
                self.assertIs(report["scope"]["installed_M3_MCP_verified"], False)
                self.assertIn("_pending_custody", q.subjects["complete"])
                self.assertEqual(report["checks"], {})
                self.assertEqual(report["error"]["type"], "ValueError")
                q.lifecycle_scene.assert_not_called()
                q.final_source_checks.assert_not_called()
                q.journal.close.assert_called_once()

    def test_source_keeps_all_read_roots_and_never_renews_the_context(self):
        import ast
        tree = ast.parse(Path(gate.__file__).read_text())
        owner = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Qualification")
        methods = {node.name: node for node in owner.body if isinstance(node, ast.FunctionDef)}
        def calls(name, owner_name, method):
            return [node for node in ast.walk(methods[name]) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == owner_name and node.func.attr == method]
        self.assertEqual(len(calls("emit_subject", "session", "freeze")), 1)
        self.assertEqual(calls("emit_subject", "session", "read"), [])
        self.assertEqual(calls("retain_subject", "session", "freeze"), [])
        reads = calls("retain_subject", "session", "read")
        expected = ("candidate", 'emitted["build_receipt"]', 'emitted["native_artifact"]',
                    'built["object_artifact"]', 'encoded["checks"][0]["evidence_artifact"]')
        self.assertCountEqual([ast.dump(node.args[0]) for node in reads],
                              [ast.dump(ast.parse(value, mode="eval").body) for value in expected])
        original_helpers = [node.func.id for node in ast.walk(methods["retain_subject"])
                            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)]
        self.assertEqual(original_helpers.count("compiler_stdin_originals"), 2)
        self.assertEqual(original_helpers.count("native_core_observations"), 1)
        self.assertEqual(gate.CONTEXT_WALL_MS, 600000)

    def test_source_requires_original_negatives_before_custody_and_lifecycle(self):
        import ast
        tree = ast.parse(Path(gate.__file__).read_text())
        owner = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Qualification")
        methods = {node.name: node for node in owner.body if isinstance(node, ast.FunctionDef)}
        scene = methods["subjects_scene"]
        calls = [node for node in ast.walk(scene) if isinstance(node, ast.Call)]
        retained = {node.args[0].value: node for node in calls
                    if isinstance(node.func, ast.Attribute) and node.func.attr == "retain_subject"}
        refused_word = next(node for node in calls
                            if isinstance(node.func, ast.Attribute) and node.func.attr == "refuse_word")
        complete_emit = next(node for node in calls if isinstance(node.func, ast.Attribute)
                             and node.func.attr == "emit_subject" and node.args[0].value == "complete")
        self.assertEqual(set(retained), {"word", "complete"})
        self.assertLess(refused_word.lineno, retained["word"].lineno)
        self.assertLess(retained["word"].lineno, complete_emit.lineno)
        expected = ast.parse('''base.require(refused.get("error", {}).get("code") == "E_HIA_TYPE"
            and refused["error"].get("phase") == "core_verification"
            and refused["error"].get("message") == "E_HIA_TYPE: public exports cannot carry resource descriptors"
            and "result" not in refused, "complete f0 was not refused at the original Core import boundary")''').body[0].value
        actual = next(node for node in calls if ast.dump(node) == ast.dump(expected))
        self.assertLess(actual.lineno, retained["complete"].lineno)
        stages = [node.func.attr for node in ast.walk(methods["run"])
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr in ("subjects_scene", "lifecycle_scene", "final_source_checks")]
        self.assertEqual(stages, ["subjects_scene", "lifecycle_scene", "final_source_checks"])

class CompactReportSnapshotControls(unittest.TestCase):
    """Only tiny report values and ordinary private files; no product calls."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="installed-m3-compact-report-")
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "report.json"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)

    def qualification(self, report=None):
        value = gate.Qualification.__new__(gate.Qualification)
        value.output = Path(self.directory.name)
        value.started = 100
        value.report = copy.deepcopy(synthetic_completed_report() if report is None else report)
        value.calls = [{"tool": "hia_read", "arguments": {"cursor": None},
                        "response": {"items": [None, False, True, 0, 1, 0.0, -0.0, "雪\n\\"]}}]
        value.client = types.SimpleNamespace(records=copy.deepcopy(value.calls))
        return value

    def save(self, qualification):
        with mock.patch.object(gate.time, "monotonic_ns", return_value=123):
            qualification.save()
        return self.path.read_bytes()

    def test_compact_snapshot_preserves_every_value_order_and_both_original_record_copies(self):
        qualification = self.qualification()
        qualification.report["compiler_stdin"] = [
            {"owner": "emission", "raw": "same\n雪", "reference": {"uri": "artifact:first"}},
            {"owner": "encoding", "raw": "same\n雪", "reference": {"uri": "artifact:second"}},
        ]
        before = copy.deepcopy(qualification.report)
        raw = self.save(qualification)
        expected = {**before, "elapsed_ns": "23", "calls": qualification.calls,
                    "original_tool_client_records": qualification.client.records}
        pretty = json.dumps(expected, sort_keys=True, indent=2, ensure_ascii=False).encode() + b"\n"
        compact = json.dumps(expected, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        self.assertEqual(raw, compact)
        self.assertLess(len(raw), len(pretty))
        self.assertEqual(wire(gate.base.document(raw)), wire(gate.base.document(pretty)))
        self.assertEqual(qualification.report, expected)
        self.assertEqual(qualification.report["compiler_stdin"], before["compiler_stdin"])
        self.assertIn(b'"calls":', raw)
        self.assertIn(b'"original_tool_client_records":', raw)
        self.assertIn("雪".encode(), raw)

    def test_every_snapshot_flushes_and_fsyncs_the_same_private_inode_before_return(self):
        qualification = self.qualification()
        original_stat = self.path.stat()
        actual_fsync = os.fsync
        observed = []

        def synced(fd):
            info = os.fstat(fd)
            expected = json.dumps(qualification.report, sort_keys=True,
                separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
            self.assertEqual(self.path.read_bytes(), expected)
            self.assertEqual((info.st_dev, info.st_ino), (original_stat.st_dev, original_stat.st_ino))
            self.assertEqual(info.st_mode & 0o777, 0o600)
            observed.append(expected)
            actual_fsync(fd)

        with mock.patch.object(gate.os, "fsync", side_effect=synced):
            first = self.save(qualification)
            qualification.calls.append({"tool": "hia_read", "arguments": {"cursor": "next"},
                                        "response": {"data": "second original"}})
            qualification.client.records = copy.deepcopy(qualification.calls)
            second = self.save(qualification)
        self.assertEqual(observed, [first, second])
        self.assertEqual(len(gate.base.document(second)["calls"]), 2)
        self.assertEqual(gate.base.capture(self.path, maximum=64 << 20)[0], second)

    def test_unselected_client_keeps_the_previous_original_records_without_reconstruction(self):
        qualification = self.qualification()
        self.save(qualification)
        original = copy.deepcopy(qualification.report["original_tool_client_records"])
        qualification.client = None
        qualification.calls.append({"tool": "retained-observation", "arguments": {}, "response": {}})
        raw = self.save(qualification)
        saved = gate.base.document(raw)
        self.assertEqual(saved["original_tool_client_records"], original)
        self.assertEqual(saved["calls"], qualification.calls)
        self.assertEqual(saved["elapsed_ns"], "23")

    def test_only_whitespace_can_cross_a_tiny_capture_bound_without_losing_any_row(self):
        qualification = self.qualification({"status": "HOLD", "rows": [
            {"position": index, "nested": {"raw": "fixture", "accepted": False}}
            for index in range(24)]})
        compact = self.save(qualification)
        pretty = json.dumps(qualification.report, sort_keys=True, indent=2, ensure_ascii=False).encode() + b"\n"
        boundary = (len(compact) + len(pretty)) // 2
        self.assertLessEqual(len(compact), boundary)
        self.assertLess(boundary, len(pretty))
        pretty_path = self.path.with_name("pretty-original-fixture.json")
        gate.base.write_new(pretty_path, pretty)
        with self.assertRaisesRegex(ValueError, "bounded private ordinary file"):
            gate.base.capture(pretty_path, maximum=boundary)
        retained, _ = gate.base.capture(self.path, maximum=boundary)
        self.assertEqual(wire(gate.base.document(retained)), wire(gate.base.document(pretty)))
        self.assertEqual(len(gate.base.document(retained)["rows"]), 24)
        self.assertEqual(gate.base.document(retained)["status"], "HOLD")

    def test_serialization_flush_or_fsync_failure_cannot_return_or_publish_a_candidate(self):
        for phase in ("serialization", "flush", "fsync"):
            with self.subTest(phase=phase):
                qualification = self.qualification()
                for name in ("admit_sources", "prepare_installation", "start_mcp", "frontend_scene",
                             "subjects_scene", "lifecycle_scene", "final_source_checks"):
                    setattr(qualification, name, mock.Mock())
                qualification.cleanup = mock.Mock(side_effect=qualification.save)
                stream = mock.MagicMock()
                stream.__enter__.return_value = stream
                stream.__exit__.return_value = False
                stream.fileno.return_value = 73
                exception = TypeError("original JSON value cannot serialize") if phase == "serialization" \
                    else OSError("original " + phase + " failed")
                if phase == "serialization":
                    qualification.report["unserializable_original"] = object()
                if phase == "flush":
                    stream.flush.side_effect = exception
                with mock.patch.object(gate.Path, "open", return_value=stream), \
                        mock.patch.object(gate.os, "fsync",
                            side_effect=exception if phase == "fsync" else None) as fsync, \
                        mock.patch.object(gate.base, "write_json") as publish:
                    with self.assertRaises(type(exception)):
                        qualification.run()
                qualification.cleanup.assert_called_once()
                publish.assert_not_called()
                stream.__exit__.assert_called_once()
                if phase != "fsync":
                    fsync.assert_not_called()
                else:
                    fsync.assert_called_once_with(73)
                self.assertFalse((qualification.output / "inactive-profile-candidate.json").exists())

    def test_actual_report_consumer_keeps_the_original_bound_and_failed_stage_refusal(self):
        qualification = self.qualification()
        raw = self.save(qualification)
        adapter = types.SimpleNamespace(STAGES=("cold", "generation_core_controls_pin", "generation_core_mcp"))
        stages = {name: {"outcome": "success"} for name in (
            "cold", "generation_core_controls_pin", "python_prefix", "installed_source_controls",
            "installed_environment", "installed_m3_mcp")}
        actual_capture = gate.base.capture
        with mock.patch.object(gate.pair, "load_module", return_value=adapter), \
                mock.patch.object(gate.base, "capture", wraps=actual_capture) as capture:
            admitted = gate.stage_outcomes(stages, self.path, "a" * 40, gate.HEPTA_SOURCE)
            self.assertEqual(admitted["status"], "PASS")
            self.assertEqual(admitted["report_sha256"], gate.base.sha256(raw))
            stages["installed_m3_mcp"]["outcome"] = "failure"
            refused = gate.stage_outcomes(stages, self.path, "a" * 40, gate.HEPTA_SOURCE)
            self.assertEqual(refused["status"], "HOLD")
            self.assertFalse(refused["installed_M3_MCP_qualified"])
            self.assertEqual(refused["report_sha256"], gate.base.sha256(raw))
            self.assertEqual(capture.call_args_list,
                [mock.call(self.path, maximum=64 << 20), mock.call(self.path, maximum=64 << 20)])


if __name__ == "__main__":
    unittest.main(verbosity=2)


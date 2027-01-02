#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata/custody controls, never MCP or native ARM qualification evidence."""
from copy import deepcopy
import importlib.util
import os
import json
import re
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

PATH = Path(__file__).with_name("hia_arm64_github_qualification.py")
SPEC = importlib.util.spec_from_file_location("arm_github_controls", PATH)
route = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), route.__dict__)


def pair():
    return {"schema": "hepta.runtime.arm64-github-source-pair.v1", "sources": {
        "runtime": {"commit": "a" * 40, "tree": "b" * 40},
        "hepta": {"commit": route.HEPTA_SOURCE, "tree": "c" * 40}}}


def export_metadata(manifest_sha):
    return {"schema": "hepta.runtime.arm64-six-owner-subject-export.v1", "status": "PASS",
        "subjects_published": True, "environment_profile": "github-disposable-ssh-v1",
        "limits": {"per_target_qualification_seconds": 180, "per_target_cleanup_seconds": 3,
            "context_wall_ms": 60000, "worker_wall_seconds": 120,
            "worker_memory_bytes": 1073741824, "parallel_MCP_lanes_per_target": 3},
        "sources": pair()["sources"], "subjects": {"sha256": manifest_sha, "objects": 22, "cases_per_target": 868},
        "targets": [{"target": target, "status": "PASS", "original_worker_inventory": {
            "all_original_worker_terminals_confirmed": True}} for target in route.TARGETS],
        "scope": {"ordinary_Rust_MCP_and_configured_SSH": True, "six_HIA_host_owners": True,
            "target_native_calls": 0, "machine_proof_selected": False, "target_execution_qualified": False,
            "native_worker_release_qualified": False, "production_deployed": False}}


class SourceControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / "source.py"
        self.path.write_bytes(b"# metadata-only source fixture\n")
        self.git("init", "-q")
        self.git("add", "source.py")
        self.git("-c", "user.name=Source control", "-c", "user.email=source@example.invalid",
                 "commit", "-qm", "metadata-only source")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.STDOUT)

    def test_complete_actual_bytes_and_modes(self):
        identity, rows = route.source_snapshot(self.root, self.commit)
        self.assertEqual(identity["files"], 1)
        self.assertEqual(rows["source.py"]["sha256"], route.digest(self.path.read_bytes()))

    def test_assume_unchanged_does_not_hide_modified_bytes(self):
        self.git("update-index", "--assume-unchanged", "source.py")
        self.path.write_bytes(b"# changed despite clean status\n")
        self.assertEqual(self.git("status", "--porcelain"), b"")
        with self.assertRaisesRegex(RuntimeError, "actual source bytes or mode"):
            route.source_snapshot(self.root, self.commit)

    def test_executable_mode_drift(self):
        self.path.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError, "actual source bytes or mode"):
            route.source_snapshot(self.root, self.commit)

    def test_untracked_source_and_import_cache(self):
        for name in ("extra.py", "__pycache__/source.pyc"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"metadata control")
            with self.assertRaisesRegex(RuntimeError, "untracked source"):
                route.source_snapshot(self.root, self.commit)
            path.unlink()

    def test_only_runtime_build_directory_excluded(self):
        target = self.root / "target"
        target.mkdir()
        (target / "output").write_bytes(b"build metadata")
        route.source_snapshot(self.root, self.commit, runtime=True)
        with self.assertRaisesRegex(RuntimeError, "untracked source"):
            route.source_snapshot(self.root, self.commit)

    def test_symlink_and_hardlink_refused(self):
        raw = self.path.read_bytes()
        self.path.unlink()
        target = self.root / "target-file"
        target.write_bytes(raw)
        self.path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "nonsymlink"):
            route.source_snapshot(self.root, self.commit)
        self.path.unlink()
        os.link(target, self.path)
        with self.assertRaisesRegex(RuntimeError, "ordinary file"):
            route.source_snapshot(self.root, self.commit)

    def test_wrong_commit_and_implicit_head(self):
        for expected in ("main", "1" * 40):
            with self.assertRaises(RuntimeError):
                route.source_snapshot(self.root, expected)


class TransferControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}
        manifest = route.wire({"metadata_only": True, "no_objects_or_native_qualification": True})
        export = route.wire(export_metadata(route.digest(manifest)))
        cold = route.wire({"metadata_only": True})
        for name, raw in (("subjects/subjects.json", manifest), ("producer-report.json", export),
                          ("cold-report.json", cold), ("source-before.json", route.wire(pair())),
                          ("source-after.json", route.wire(pair()))):
            route.create(self.root / name, raw)
        transfer = {"schema": "hepta.runtime.arm64-github-transfer.v1", "run": self.identity,
                    "source_pair": pair(), "files": route.file_map(self.root),
                    "producer_report_sha256": route.digest(export), "cold_report_sha256": route.digest(cold),
                    "subject_manifest_sha256": route.digest(manifest)}
        raw = route.wire(transfer)
        route.create(self.root / "transfer.json", raw)
        self.pin = route.digest(raw)

    def test_exact_metadata_transport_is_byte_bound(self):
        result = route.admit_transfer(self.root, self.pin, self.identity)
        self.assertEqual(result["run"], self.identity)
        self.assertNotIn("target_execution_qualified", result)

    def test_another_attempt_run_or_source_is_rejected(self):
        for field, value in (("run_attempt", "2"), ("run_id", "8"), ("runtime_commit", "d" * 40),
                             ("repository", "another/repository")):
            changed = dict(self.identity, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
                route.admit_transfer(self.root, self.pin, changed)

    def test_transport_hash_is_required(self):
        for pin in ("", "0" * 64):
            with self.assertRaises(RuntimeError):
                route.admit_transfer(self.root, pin, self.identity)

    def test_added_missing_or_changed_bytes(self):
        extra = self.root / "subjects/unreferenced.json"
        route.create(extra, b"metadata control")
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, self.identity)
        extra.unlink()
        path = self.root / "cold-report.json"
        path.write_bytes(b"changed original")
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, self.identity)
        path.unlink()
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, self.identity)

    def test_duplicate_and_nonfinite_manifest_keys(self):
        for raw in (b'{"run":1,"run":2}', b'{"limit":NaN}'):
            with self.assertRaises(RuntimeError):
                route.document(raw)

    def test_github_identity_is_observed(self):
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1",
            "RUNTIME_SOURCE_SHA": "a" * 40, "HEPTA_SOURCE_SHA": route.HEPTA_SOURCE}
        self.assertEqual(route.run_identity(environment), self.identity)
        for field in environment:
            changed = dict(environment)
            changed.pop(field)
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                route.run_identity(changed)


    def retry_environment(self, consumer="2", producer="1"):
        return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": consumer, "PRODUCER_RUN_ATTEMPT": producer,
            "RUNTIME_SOURCE_SHA": "a" * 40, "HEPTA_SOURCE_SHA": route.HEPTA_SOURCE}

    def test_consumer_retry_reads_the_exact_original_producer_artifact(self):
        original = (self.root / "transfer.json").read_bytes()
        for attempt in ("1", "2", "10"):
            environment = self.retry_environment(consumer=attempt)
            before = dict(environment)
            current = route.run_identity(environment)
            producer = route.producer_run_identity(environment)
            with self.subTest(consumer_attempt=attempt):
                self.assertEqual(current["run_attempt"], attempt)
                self.assertEqual(producer, self.identity)
                self.assertEqual(route.admit_transfer(self.root, self.pin, producer)["run"], self.identity)
                self.assertEqual(environment, before)
                self.assertEqual((self.root / "transfer.json").read_bytes(), original)
                if attempt != "1":
                    with self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
                        route.admit_transfer(self.root, self.pin, current)

    def test_explicit_producer_attempt_must_match_the_original_artifact(self):
        producer = route.producer_run_identity(self.retry_environment(producer="2"))
        with self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
            route.admit_transfer(self.root, self.pin, producer)

    def test_retry_preserves_complete_repository_run_and_source_binding(self):
        for field, value in (("GITHUB_RUN_ID", "8"), ("RUNTIME_SOURCE_SHA", "d" * 40)):
            environment = self.retry_environment()
            environment[field] = value
            producer = route.producer_run_identity(environment)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
                route.admit_transfer(self.root, self.pin, producer)
        for field, value in (("GITHUB_REPOSITORY", "another/repository"),
                             ("HEPTA_SOURCE_SHA", "d" * 40)):
            environment = self.retry_environment()
            environment[field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                route.producer_run_identity(environment)

    def test_missing_or_noncanonical_producer_attempt_is_refused(self):
        environment = self.retry_environment()
        del environment["PRODUCER_RUN_ATTEMPT"]
        with self.assertRaisesRegex(RuntimeError, "producer attempt"):
            route.producer_run_identity(environment)
        for value in (None, True, 1, 1.0, [], "", "0", "01", "-1", "+1", "1\n", " 1", "１"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "producer attempt"):
                route.producer_run_identity(self.retry_environment(producer=value))

    def test_future_producer_attempt_is_refused_with_decimal_order(self):
        accepted = route.producer_run_identity(self.retry_environment(consumer="10", producer="9"))
        self.assertEqual(accepted["run_attempt"], "9")
        for consumer, producer in (("1", "2"), ("9", "10"), ("10", "11"),
                                  ("99999999999999999999", "100000000000000000000")):
            with self.subTest(consumer=consumer, producer=producer), self.assertRaisesRegex(
                    RuntimeError, "cannot follow"):
                route.producer_run_identity(self.retry_environment(consumer=consumer, producer=producer))

    def test_retry_keeps_hash_inventory_and_original_gate_refusals(self):
        producer = route.producer_run_identity(self.retry_environment())
        with self.assertRaisesRegex(RuntimeError, "transport manifest"):
            route.admit_transfer(self.root, "0" * 64, producer)
        (self.root / "cold-report.json").write_bytes(b"modified original")
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, producer)


class ProgressObservationControls(unittest.TestCase):
    def row(self, sequence=1, stage="target_started", **fields):
        return dict({"schema": "hepta.runtime.arm64-producer-progress.v1", "target": route.TARGET,
                     "stage": stage, "sequence": sequence, "elapsed_ns": str(sequence * 10)}, **fields)

    def observe(self, raw):
        return route.summarize_producer_progress(raw, route.TARGET)

    def test_actual_writer_records_remain_ordered_per_lane_observations(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("arm_progress_writer_controls", path)
        writer = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), writer.__dict__)
        self.assertEqual(writer.ProducerProgress.STAGES, frozenset().union(*route.PROGRESS_PHASES.values()))
        self.assertEqual(writer.ProducerProgress.MAX_EVENTS, route.PROGRESS_EVENTS)
        self.assertEqual(writer.ProducerProgress.MAX_BYTES, route.PROGRESS_BYTES)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve() / "progress.jsonl"
            with patch.object(writer.time, "monotonic_ns", side_effect=range(0, 110, 10)):
                progress = writer.ProducerProgress(output, route.TARGET)
                for stage, fields in (
                    ("target_started", {}), ("source_verified", {}), ("owners_verified", {}),
                    ("lane_started", {"lane": 0}), ("lane_started", {"lane": 1}),
                    ("discovery_complete", {"lane": 0}),
                    ("fixture_started", {"lane": 0, "fixture": "control_fixture"}),
                    ("candidate_imported", {"lane": 0, "fixture": "control_fixture"}),
                    ("discovery_complete", {"lane": 1}), ("lane_started", {"lane": 2})):
                    progress.record(stage, **fields)
            raw = output.read_bytes()
        result = self.observe(raw)
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["complete_records"], 10)
        self.assertEqual(result["source_sha256"], route.digest(raw))
        self.assertEqual(result["incomplete_trailing_bytes"], 0)
        self.assertEqual(result["last_observed"], {
            "stage": "lane_started", "sequence": 10, "elapsed_ns": "100", "lane": 2})
        self.assertEqual(result["lanes"]["0"], {"stage": "candidate_imported", "sequence": 8,
            "elapsed_ns": "80", "lane": 0, "fixture": "control_fixture"})
        self.assertEqual(result["lanes"]["1"]["stage"], "discovery_complete")
        self.assertFalse(result["producer_qualification_accepted"])

    def test_all_actual_writer_fixtures_and_final_checks_fit_original_bounds(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("arm_final_progress_writer_controls", path)
        writer = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), writer.__dict__)
        final_phases = (
            "complete_source_check_started", "import_source_check_started",
            "original_inputs_check_started", "complete_source_check_complete",
            "import_source_check_complete", "original_inputs_check_complete")
        self.assertEqual(route.PROGRESS_PHASES["target"], frozenset({
            "target_started", "source_verified", "owners_verified",
            "terminal_inventory_started", "terminal_inventory_complete",
            "source_rechecked", "target_complete", *final_phases}))
        self.assertEqual(writer.ProducerProgress.STAGES,
                         frozenset().union(*route.PROGRESS_PHASES.values()))
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve() / "progress.jsonl"
            progress = writer.ProducerProgress(output, route.TARGET)
            for phase in ("target_started", "source_verified", "owners_verified"):
                progress.record(phase)
            for lane in range(3):
                progress.record("lane_started", lane=lane)
                progress.record("discovery_complete", lane=lane)
            for index in range(11):
                for phase in (
                    "fixture_started", "context_created", "source_uploaded",
                    "candidate_imported", "core_admitted", "object_emitted",
                    "readback_complete", "business_workers_retained", "fixture_complete"):
                    progress.record(phase, lane=index % 3, fixture="control_" + str(index))
            for lane in range(3):
                progress.record("lane_complete", lane=lane)
            for phase in ("terminal_inventory_started", "terminal_inventory_complete",
                          *final_phases, "source_rechecked", "target_complete"):
                progress.record(phase)
            raw = output.read_bytes()
        result = self.observe(raw)
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["complete_records"], 121)
        self.assertEqual(result["source_sha256"], route.digest(raw))
        self.assertEqual(result["incomplete_trailing_bytes"], 0)
        self.assertEqual(result["last_observed"]["stage"], "target_complete")
        self.assertEqual(route.PROGRESS_EVENTS, 128)
        self.assertEqual(route.PROGRESS_BYTES, 64 << 10)
        self.assertLess(len(raw), route.PROGRESS_BYTES)
        self.assertFalse(result["producer_qualification_accepted"])
        with self.assertRaises(RuntimeError):
            route.validate_export(result, pair(), "f" * 64)

    def test_final_check_phases_do_not_accept_lane_fixture_or_unknown_extensions(self):
        phases = (
            "complete_source_check_started", "complete_source_check_complete",
            "import_source_check_started", "import_source_check_complete",
            "original_inputs_check_started", "original_inputs_check_complete")
        for phase in phases:
            with self.subTest(phase=phase):
                result = self.observe(route.wire(self.row(stage=phase)))
                self.assertEqual(result["state"], "observed")
                self.assertFalse(result["producer_qualification_accepted"])
            for extra in ({"lane": 0}, {"fixture": "control"},
                          {"private_field": "synthetic-private"}):
                with self.subTest(phase=phase, extra=extra):
                    result = self.observe(route.wire(self.row(stage=phase, **extra)))
                    self.assertEqual(result["state"], "invalid")
                    self.assertFalse(result["producer_qualification_accepted"])
                    self.assertNotIn(b"synthetic-private", route.wire(result))
        for phase in ("complete_source_check_completed", "future_source_check",
                      "original_inputs_check_complete/extra", "source_rechecked_extended"):
            with self.subTest(phase=phase):
                result = self.observe(route.wire(self.row(stage=phase)))
                self.assertEqual(result["state"], "invalid")
                self.assertFalse(result["producer_qualification_accepted"])

    def test_interrupted_last_append_retains_explicit_prefix_boundary(self):
        complete = route.wire(self.row()) + route.wire(self.row(2, "source_verified"))
        trailing = b'{"stage":"synthetic-private-truncated-value'
        result = self.observe(complete + trailing)
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["complete_records"], 2)
        self.assertEqual(result["complete_record_bytes"], len(complete))
        self.assertEqual(result["incomplete_trailing_bytes"], len(trailing))
        self.assertEqual(result["last_observed"]["stage"], "source_verified")
        self.assertNotIn(b"synthetic-private", route.wire(result))
        self.assertEqual(result["source_sha256"], route.digest(complete + trailing))
        first_interrupted = self.observe(trailing)
        self.assertEqual(first_interrupted["complete_records"], 0)
        self.assertIsNone(first_interrupted["last_observed"])

    def test_malformed_complete_record_does_not_promote_valid_prefix(self):
        prefix = route.wire(self.row())
        for malformed in (b"\xff\n", b"null\n", b"{}\n", b"not-json\n", b"\n",
                          b'{"stage":"target_started","stage":"target_complete"}\n'):
            with self.subTest(malformed=malformed):
                result = self.observe(prefix + malformed)
                self.assertEqual(result["state"], "invalid")
                self.assertNotIn("last_observed", result)
                self.assertNotIn("lanes", result)
                self.assertFalse(result["producer_qualification_accepted"])

    def test_wrong_schema_target_fields_and_clock_types_are_not_observations(self):
        for updates in (
            {"schema": "another-schema"}, {"target": "aarch64-linux-android"},
            {"stage": "unknown_stage"}, {"stage": []}, {"sequence": True},
            {"sequence": 2}, {"sequence": -1}, {"elapsed_ns": 1},
            {"elapsed_ns": "-1"}, {"elapsed_ns": "01"}, {"elapsed_ns": str(1 << 64)},
            {"private_field": "synthetic-private"}, {"lane": 0},
            {"stage": "lane_started", "lane": True}, {"stage": "lane_started", "lane": 3},
            {"stage": "candidate_imported", "lane": 0, "fixture": "private/path"},
            {"stage": "candidate_imported", "lane": 0},
            {"stage": "lane_started", "lane": 0, "fixture": "unexpected"}):
            row = self.row()
            row.update(updates)
            with self.subTest(updates=updates):
                result = self.observe(route.wire(row))
                self.assertEqual(result["state"], "invalid")
                self.assertNotIn(b"synthetic-private", route.wire(result))

    def test_clock_regression_and_missing_or_duplicate_sequence_are_invalid(self):
        prefix = route.wire(self.row())
        for second in (self.row(2, "source_verified", elapsed_ns="9"),
                       self.row(3, "source_verified"), self.row(1, "source_verified")):
            with self.subTest(second=second):
                self.assertEqual(self.observe(prefix + route.wire(second))["state"], "invalid")

    def test_byte_and_event_bounds_leave_original_identity_without_projection(self):
        too_many = b"".join(route.wire(self.row(i)) for i in range(1, route.PROGRESS_EVENTS + 2))
        for raw, reason in ((b"x" * (route.PROGRESS_BYTES + 1), "progress_byte_bound"),
                            (too_many, "progress_event_bound")):
            result = self.observe(raw)
            self.assertEqual(result["state"], "unavailable")
            self.assertEqual(result["reason"], reason)
            self.assertEqual(result["source_sha256"], route.digest(raw))
            self.assertNotIn("last_observed", result)
        bounded = b"".join(route.wire(self.row(i)) for i in range(1, route.PROGRESS_EVENTS + 1))
        self.assertEqual(self.observe(bounded)["complete_records"], route.PROGRESS_EVENTS)

    def test_empty_and_target_complete_do_not_grant_original_terminal(self):
        self.assertEqual(self.observe(b"")["state"], "empty")
        result = self.observe(route.wire(self.row()) + route.wire(self.row(2, "target_complete")))
        self.assertEqual(result["last_observed"]["stage"], "target_complete")
        self.assertFalse(result["producer_qualification_accepted"])
        with self.assertRaises(RuntimeError):
            route.validate_export(result, pair(), "f" * 64)


class ProducerDiagnosticControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.export = self.root / "export"
        self.export.mkdir(mode=0o700)
        self.output = self.root / "diagnostics"
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}

    def retain(self, *, output=None):
        return route.retain_producer_diagnostics(self.export, output or self.output, self.identity, pair())

    def test_failed_owner_raw_bytes_and_missing_target_remain_observations(self):
        raw = b'{"status":"OWNED_PROCESS_TIMED_OUT","timed_out":true}\r\n'
        name = "targets/macos/owned-return.json"
        route.create(self.export / name, raw)
        progress_name = "targets/macos/progress.jsonl"
        progress = b'{"schema":"hepta.runtime.arm64-producer-progress.v1","stage":"candidate_imported"}\n'
        route.create(self.export / progress_name, progress)
        before = (self.export / name).stat()
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")):
            result = self.retain()
        self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertEqual((self.output / progress_name).read_bytes(), progress)
        self.assertEqual(result["files"][name], {
            "state": "retained", "bytes": len(raw), "sha256": route.digest(raw)})
        self.assertEqual(result["files"]["targets/android/owned-return.json"], {"state": "missing"})
        self.assertEqual(result["status"], "OBSERVATIONS_RETAINED")
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["target_execution_qualified"])
        self.assertFalse(result["original_qualification_or_cleanup_limits_changed"])
        self.assertEqual(result["producer_progress"]["macos"]["state"], "invalid")
        self.assertEqual(result["producer_progress"]["android"]["state"], "missing")
        self.assertEqual((self.export / name).read_bytes(), raw)
        after = (self.export / name).stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))

    def test_progress_projection_uses_the_single_retained_read(self):
        name = "targets/macos/progress.jsonl"
        row = {"schema": "hepta.runtime.arm64-producer-progress.v1", "target": route.TARGET,
               "stage": "candidate_imported", "sequence": 1, "elapsed_ns": "170000000000",
               "lane": 2, "fixture": "control_fixture"}
        raw = route.wire(row) + b'{"interrupted"'
        route.create(self.export / name, raw)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader, \
                patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")):
            result = self.retain()
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        observation = result["producer_progress"]["macos"]
        self.assertEqual(observation["source"], name)
        self.assertEqual(observation["source_sha256"], result["files"][name]["sha256"])
        self.assertEqual(observation["lanes"]["2"]["elapsed_ns"], "170000000000")
        self.assertEqual(observation["incomplete_trailing_bytes"], len(b'{"interrupted"'))
        self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(observation["producer_qualification_accepted"])

    def test_closed_names_exclude_private_state_requests_and_other_targets(self):
        sentinel = b"synthetic-private-request-must-not-be-copied"
        for name in (".private/ssh-private-key", "requests/macos.json",
                     "targets/macos/owner-receipt.json.request.json",
                     "targets/macos/runtime-config.json", "targets/macos/lane-0/calls.jsonl",
                     "targets/other/owned-return.json"):
            route.create(self.export / name, sentinel)
        result = self.retain()
        self.assertEqual(result["retained_files"], 0)
        self.assertEqual(route.inventory(self.output), {"diagnostics.json"})
        self.assertNotIn(sentinel, (self.output / "diagnostics.json").read_bytes())
        self.assertFalse(result["private_state_or_request_environments_read"])

    def test_empty_original_stream_is_retained_but_oversized_file_is_unavailable(self):
        empty = "targets/macos/producer.stdout.json"
        oversized = "targets/macos/producer.stderr.log"
        route.create(self.export / empty, b"")
        route.create(self.export / oversized, b"x" * (route.DIAGNOSTIC_FILE_BYTES + 1))
        result = self.retain()
        self.assertEqual(result["files"][empty], {
            "state": "retained", "bytes": 0, "sha256": route.digest(b"")})
        self.assertEqual(result["files"][oversized]["state"], "unavailable")
        self.assertFalse((self.output / oversized).exists())

    def test_symlink_and_hardlink_cannot_supply_diagnostic_bytes(self):
        secret = self.root / "unrelated-original"
        secret.write_bytes(b"synthetic-foreign-file")
        name = "targets/macos/producer.stderr.log"
        selected = self.export / name
        selected.parent.mkdir(parents=True)
        for mode in ("symlink", "hardlink"):
            if mode == "symlink":
                selected.symlink_to(secret)
            else:
                os.link(secret, selected)
            output = self.root / ("diagnostics-" + mode)
            result = self.retain(output=output)
            self.assertEqual(result["files"][name]["state"], "unavailable")
            self.assertFalse((output / name).exists())
            selected.unlink()

    def test_changed_read_is_unavailable_without_retry_or_partial_copy(self):
        name = "targets/macos/owner-receipt.json"
        route.create(self.export / name, b"original metadata")
        original = route.ordinary
        def changing(path, **kwargs):
            if path == self.export / name:
                raise RuntimeError("metadata-only changed read")
            return original(path, **kwargs)
        with patch.object(route, "ordinary", side_effect=changing) as reader:
            result = self.retain()
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertFalse((self.output / name).exists())

    def test_foreign_source_identity_is_refused_before_publication(self):
        identity = dict(self.identity, runtime_commit="d" * 40)
        with self.assertRaisesRegex(RuntimeError, "original run/source"):
            route.retain_producer_diagnostics(self.export, self.output, identity, pair())
        self.assertFalse(self.output.exists())

    def test_existing_overlapping_or_symlinked_roots_are_refused(self):
        self.output.mkdir()
        with self.assertRaisesRegex(RuntimeError, "new and disjoint"):
            self.retain()
        inside = self.export / "diagnostics"
        with self.assertRaisesRegex(RuntimeError, "new and disjoint"):
            self.retain(output=inside)
        self.assertFalse(inside.exists())
        alias = self.root / "export-link"
        alias.symlink_to(self.export, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "canonical diagnostic"):
            route.retain_producer_diagnostics(alias, self.root / "alias-output", self.identity, pair())



class ProducerJournalProjectionControls(unittest.TestCase):
    """Synthetic custody/parser controls, never retained producer qualification."""

    SECRET = "synthetic-journal-credential-payload-must-not-be-published"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.serial = 0
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}

    def calls(self, *, sequence=1, tool="hia_read"):
        arguments = {"synthetic_payload": self.SECRET}
        return [
            {"phase": "intent", "sequence": sequence, "tool": tool, "arguments": arguments},
            {"phase": "response", "sequence": sequence, "tool": tool, "arguments": arguments,
             "response": {"status": "completed", "payload": self.SECRET}, "elapsed_ns": "1234567"},
        ]

    def observations(self):
        arguments = {"synthetic_payload": self.SECRET}
        deadline = "123456789"
        original = {"host": "loopback", "job_id": "original-control",
                    "request_sha256": "b" * 64, "launch_nonce": "c" * 32}
        return [
            {"phase": "original_unknown", "tool": "hia_emit", "arguments": arguments,
             "response": {"status": "unknown", "payload": self.SECRET}, "deadline_monotonic_ns": deadline},
            {"phase": "intent", "tool": "process_status", "arguments": {"payload": self.SECRET},
             "deadline_monotonic_ns": deadline},
            {"phase": "response", "tool": "process_status", "response": {"payload": self.SECRET}},
            {"phase": "intent", "tool": "process_observe_hia", "arguments": {"payload": self.SECRET},
             "deadline_monotonic_ns": deadline},
            {"phase": "response", "tool": "process_observe_hia", "response": {"payload": self.SECRET}},
            {"phase": "original_observed", "tool": "hia_emit", "arguments": arguments,
             "original": original, "response": {"status": "completed", "payload": self.SECRET},
             "deadline_monotonic_ns": deadline},
        ]

    def raw(self, records):
        return b"".join(route.wire(row) for row in records)

    def project(self, raw, *, kind="calls", mode=None):
        self.serial += 1
        export = self.root / ("export-" + str(self.serial))
        output = self.root / ("output-" + str(self.serial))
        export.mkdir(mode=0o700)
        filename = "calls.jsonl" if kind == "calls" else "original-observations.jsonl"
        name = "targets/macos/lane-0/" + filename
        source = export / name
        route.create(source, raw)
        if mode is not None:
            mode(source, export)
        before = source.lstat()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader, \
                patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")), \
                patch.object(route.subprocess, "Popen", side_effect=AssertionError("no child")):
            report = route.retain_producer_diagnostics(export, output, self.identity, pair())
        observed = report["journal_observations"][name]
        projected = (route.document((output / observed["projection"]["path"]).read_bytes())
                     if "projection" in observed else None)
        self.assertEqual(sum(call.args[0] == source for call in reader.call_args_list), 1)
        self.assertFalse((output / name).exists())
        self.assertFalse(report["producer_qualification_accepted"])
        self.assertFalse(observed["complete_172_request_inventory_confirmed"])
        self.assertFalse(report["private_state_or_request_environments_read"])
        self.assertNotIn(self.SECRET.encode(), b"".join(
            path.read_bytes() for path in output.rglob("*") if path.is_file()))
        after = source.lstat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))
        return report, observed, projected, output

    def test_original_call_payloads_are_excluded_while_timings_are_projected(self):
        records = self.calls()
        records.extend([
            {"phase": "owner_intent", "tool": "process_read", "arguments": {"payload": self.SECRET}},
            {"phase": "owner_response", "tool": "process_read", "result": {"payload": self.SECRET}},
        ])
        records.extend(self.calls(sequence=2, tool="hia_emit"))
        raw = self.raw(records)
        report, observed, projected, _ = self.project(raw)
        self.assertEqual(report["maximum_files"], 17)
        self.assertEqual(report["maximum_journal_projections"], 12)
        self.assertEqual(report["retained_files"], 0)
        self.assertEqual(observed["source_bytes"], len(raw))
        self.assertEqual(observed["source_sha256"], route.digest(raw))
        self.assertEqual(observed["state"], "observed")
        self.assertTrue(observed["complete_stream"])
        self.assertNotIn("events", observed)
        self.assertEqual(projected["phase_counts"], {
            "intent": 2, "response": 2, "owner_intent": 1, "owner_response": 1})
        self.assertEqual(projected["tool_durations"], {
            "hia_read": {"calls": 1, "elapsed_ns": "1234567"},
            "hia_emit": {"calls": 1, "elapsed_ns": "1234567"}})
        self.assertEqual(projected["events"][-1]["sequence"], 2)
        self.assertFalse(projected["original_journal_retained"])
        self.assertFalse(projected["request_payloads_retained"])

    def test_truncated_tail_is_hashed_but_never_parsed_or_copied(self):
        prefix = self.raw(self.calls())
        tail = b'{"arguments":"' + self.SECRET.encode()
        _, observed, projected, _ = self.project(prefix + tail)
        self.assertEqual(observed["state"], "incomplete")
        self.assertFalse(observed["complete_stream"])
        self.assertEqual(observed["complete_record_bytes"], len(prefix))
        self.assertEqual(observed["incomplete_trailing_bytes"], len(tail))
        self.assertEqual(observed["source_sha256"], route.digest(prefix + tail))
        self.assertEqual(projected["complete_records"], 2)

    def test_unanswered_intent_and_recorded_error_do_not_become_complete(self):
        intent, response = self.calls()
        error = {key: value for key, value in response.items() if key != "response"}
        error.update(phase="error", outcome="unknown", error_type="RuntimeError", error=self.SECRET)
        for records in ([intent], [intent, error]):
            with self.subTest(records=len(records)):
                _, observed, projected, _ = self.project(self.raw(records))
                self.assertEqual(observed["state"], "incomplete")
                self.assertFalse(observed["complete_stream"])
                self.assertFalse(projected["complete_172_request_inventory_confirmed"])
        self.assertEqual(projected["events"][-1]["status"], "unknown")

    def test_gap_duplicate_reorder_and_changed_binding_are_invalid(self):
        first = self.calls()
        wrong_tool = deepcopy(first)
        wrong_tool[1]["tool"] = "hia_emit"
        wrong_body = deepcopy(first)
        wrong_body[1]["arguments"] = {"changed": True}
        for records in (first + self.calls(sequence=3), first + self.calls(sequence=1),
                        [first[1], first[0]], wrong_tool, wrong_body):
            with self.subTest(records=records):
                _, observed, projected, output = self.project(self.raw(records))
                self.assertEqual(observed["state"], "invalid")
                self.assertFalse(observed["complete_stream"])
                self.assertIsNone(projected)
                self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_malformed_unknown_or_extra_shapes_never_echo_the_original(self):
        malformed = [
            b"not-json-" + self.SECRET.encode() + b"\n",
            b'{"phase":"intent","phase":"response"}\n',
            b'{"phase":NaN}\n',
            self.raw([{"phase": self.SECRET, "tool": "hia_read"}]),
            self.raw([dict(self.calls()[0], extra=self.SECRET)]),
            self.raw([dict(self.calls()[0], tool=self.SECRET)]),
        ]
        for raw in malformed:
            with self.subTest(size=len(raw)):
                _, observed, projected, _ = self.project(raw)
                self.assertEqual(observed["state"], "invalid")
                self.assertIsNone(projected)

    def test_clock_boolean_negative_and_overflow_are_refused(self):
        for elapsed in (True, -1, "01", "-1", "18446744073709551616", "1" * 21):
            records = self.calls()
            records[1]["elapsed_ns"] = elapsed
            with self.subTest(elapsed=elapsed):
                _, observed, _, _ = self.project(self.raw(records))
                self.assertEqual(observed["state"], "invalid")

    def test_original_observation_order_and_payload_exclusion(self):
        raw = self.raw(self.observations())
        _, observed, projected, _ = self.project(raw, kind="observations")
        self.assertEqual(observed["state"], "observed")
        self.assertTrue(observed["complete_stream"])
        self.assertEqual(projected["phase_counts"], {
            "original_unknown": 1, "intent": 2, "response": 2, "original_observed": 1})
        self.assertEqual(projected["tool_durations"], {})
        self.assertEqual(projected["events"][-1]["status"], "completed")

    def test_observation_gap_replacement_and_unknown_rpc_are_invalid(self):
        rows = self.observations()
        changed_deadline = deepcopy(rows)
        changed_deadline[1]["deadline_monotonic_ns"] = "123456790"
        changed_body = deepcopy(rows)
        changed_body[-1]["arguments"] = {"changed": True}
        changed_identity = deepcopy(rows)
        changed_identity[-1]["original"]["launch_nonce"] = "bad"
        for records in ([rows[2]], [rows[0], rows[3]], [rows[0], rows[0]],
                        changed_deadline, changed_body, changed_identity, rows + [rows[-1]]):
            with self.subTest(length=len(records)):
                _, observed, projected, _ = self.project(self.raw(records), kind="observations")
                self.assertEqual(observed["state"], "invalid")
                self.assertIsNone(projected)

    def test_pending_original_observation_and_rpc_error_stay_incomplete(self):
        rows = self.observations()
        error = {"phase": "error", "tool": "process_status",
                 "error_type": "RuntimeError", "error": self.SECRET}
        for records in (rows[:1], rows[:3], rows[:2] + [error]):
            with self.subTest(length=len(records)):
                _, observed, projected, _ = self.project(self.raw(records), kind="observations")
                self.assertEqual(observed["state"], "incomplete")
                self.assertFalse(observed["complete_stream"])
                self.assertFalse(projected["producer_qualification_accepted"])

    def test_empty_journal_is_not_a_complete_request_inventory(self):
        for kind in ("calls", "observations"):
            _, observed, projected, _ = self.project(b"", kind=kind)
            self.assertEqual(observed["state"], "empty")
            self.assertEqual(projected["complete_records"], 0)
            self.assertFalse(projected["complete_172_request_inventory_confirmed"])

    def test_byte_record_and_projection_bounds_do_not_publish_partial_files(self):
        with patch.object(route, "JOURNAL_FILE_BYTES", 16):
            _, observed, projected, output = self.project(b"x" * 17)
            self.assertEqual(observed["state"], "unavailable")
            self.assertIsNone(projected)
            self.assertEqual(route.inventory(output), {"diagnostics.json"})
        with patch.object(route, "JOURNAL_EVENTS", 1):
            _, observed, projected, _ = self.project(self.raw(self.calls()))
            self.assertEqual(observed["reason"], "journal_event_bound")
            self.assertIsNone(projected)
        with patch.object(route, "JOURNAL_PROJECTION_BYTES", 16):
            _, observed, projected, output = self.project(self.raw(self.calls()))
            self.assertEqual(observed["reason"], "projection_byte_bound")
            self.assertIsNone(projected)
            self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_journal_symlink_hardlink_and_writable_modes_are_unavailable(self):
        def change(kind):
            def apply(path, export):
                raw = path.read_bytes()
                path.unlink()
                other = export / "unselected-original"
                route.create(other, raw)
                if kind == "symlink":
                    path.symlink_to(other)
                elif kind == "hardlink":
                    os.link(other, path)
                else:
                    route.create(path, raw)
                    path.chmod(0o666)
            return apply
        for kind in ("symlink", "hardlink", "writable"):
            with self.subTest(kind=kind):
                _, observed, projected, output = self.project(self.raw(self.calls()), mode=change(kind))
                self.assertEqual(observed["state"], "unavailable")
                self.assertIsNone(projected)
                self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_unparsed_tail_keeps_only_identity_and_an_incomplete_boundary(self):
        raw = self.SECRET.encode()
        _, observed, projected, output = self.project(raw)
        self.assertEqual(observed["state"], "incomplete")
        self.assertEqual(observed["source_sha256"], route.digest(raw))
        self.assertEqual(observed["complete_record_bytes"], 0)
        self.assertEqual(observed["incomplete_trailing_bytes"], len(raw))
        self.assertFalse(observed["complete_stream"])
        self.assertIsNone(projected)
        self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_changed_journal_read_has_no_retry_or_projection(self):
        original = route.ordinary
        seen = []
        def changed(path, **kwargs):
            if str(path).endswith("/targets/macos/lane-0/calls.jsonl"):
                seen.append(path)
                raise RuntimeError(self.SECRET)
            return original(path, **kwargs)
        with patch.object(route, "ordinary", side_effect=changed):
            _, observed, projected, output = self.project(self.raw(self.calls()))
        self.assertEqual(len(seen), 1)
        self.assertEqual(observed["state"], "unavailable")
        self.assertIsNone(projected)
        self.assertEqual(route.inventory(output), {"diagnostics.json"})


class OriginalGateControls(unittest.TestCase):
    def test_full_producer_workload_limits_and_terminal(self):
        report = export_metadata("f" * 64)
        route.validate_export(report, pair(), "f" * 64)
        for section, key, value in (
            ("limits", "per_target_qualification_seconds", 181),
            ("limits", "per_target_cleanup_seconds", 4), ("limits", "parallel_MCP_lanes_per_target", 2),
            ("subjects", "objects", 21), ("subjects", "cases_per_target", 867),
            ("scope", "native_worker_release_qualified", True), ("scope", "target_native_calls", 1)):
            changed = deepcopy(report)
            changed[section][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                route.validate_export(changed, pair(), "f" * 64)
        changed = deepcopy(report)
        changed["targets"][0]["original_worker_inventory"]["all_original_worker_terminals_confirmed"] = False
        with self.assertRaisesRegex(RuntimeError, "all Worker terminals"):
            route.validate_export(changed, pair(), "f" * 64)

    def test_native_workload_and_loaded_observations_are_mandatory(self):
        report = {"schema": "hepta.hia.macos-arm64-scalar-native-qualification.v2", "status": "PASS",
            "mode": route.MODE, "whole_timeout_seconds": 90, "target_object_reemitted": False,
            "native_owner_images_mapped_on_target": False, "source_files_stable": True,
            "source_before": {"synthetic": True}, "source_after": {"synthetic": True},
            "retained_subjects_before": {"synthetic": True}, "retained_subjects_after": {"synthetic": True},
            "artifact_before": {"synthetic": True}, "artifact_after": {"synthetic": True},
            "whole_release_qualified": False, "proof_claim": False, "builds": [{} for _ in range(11)],
            "mac_object_final_loaded_text_bound": True,
            "observation": {"cases": 868, "programs": 11, "all_expected_results": True,
                "mac_integer_abi_observed": True, "mac_actual_loaded_bytes_equal_before_after": True,
                "mac_loaded_mapping_permissions_observed": True}}
        route.validate_native(report)
        for key, value in (("cases", 867), ("programs", 10), ("mac_integer_abi_observed", False),
                           ("mac_actual_loaded_bytes_equal_before_after", False),
                           ("mac_loaded_mapping_permissions_observed", False)):
            changed = deepcopy(report)
            changed["observation"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                route.validate_native(changed)
        for key, value in (("whole_timeout_seconds", 91), ("target_object_reemitted", True),
                           ("source_after", {}), ("whole_release_qualified", True)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                route.validate_native(dict(report, **{key: value}))

    def terminal(self, capture, times):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        report = {}
        clock = Mock(side_effect=times)
        return root, report, lambda: route.capture_consumer(
            ["metadata-control"], root, root, capture, report, lambda: None, clock=clock)

    def test_external_original_deadline_and_return(self):
        capture = Mock(return_value=SimpleNamespace(returncode=0, raw_stdout=b"original\r\n",
            raw_stderr=b"", stdout="original\n", stderr=""))
        root, report, invoke = self.terminal(capture, [100.0, 101.0])
        invoke()
        capture.assert_called_once()
        self.assertEqual(capture.call_args.kwargs["timeout"], 90)
        self.assertEqual(capture.call_args.kwargs["_deadline"], 190.0)
        self.assertTrue(report["original_external_terminal_accepted"])
        self.assertEqual((root / "consumer.stdout").read_bytes(), b"original\r\n")

    def test_late_success_and_nonzero_terminal_are_not_retried(self):
        for returncode, elapsed in ((0, 90.01), (1, 1.0)):
            capture = Mock(return_value=SimpleNamespace(returncode=returncode, raw_stdout=b"partial",
                raw_stderr=b"diagnostic", stdout="partial", stderr="diagnostic"))
            root, report, invoke = self.terminal(capture, [100.0, 100.0 + elapsed, 100.1 + elapsed])
            with self.subTest(returncode=returncode), self.assertRaisesRegex(RuntimeError, "terminal failed or exceeded"):
                invoke()
            capture.assert_called_once()
            self.assertFalse(report["original_external_terminal_accepted"])
            self.assertEqual((root / "consumer.stderr").read_bytes(), b"diagnostic")

    def test_capture_failure_preserves_bytes_without_relaunch(self):
        error = RuntimeError("metadata-only timeout control")
        error.code = "E_CAPTURE_TIMEOUT"
        error.capture = SimpleNamespace(returncode=-9, stdout=b"original partial", stderr=b"original error")
        error.capture_error = "metadata-only cleanup refusal"
        capture = Mock(side_effect=error)
        root, report, invoke = self.terminal(capture, [100.0, 193.0])
        with self.assertRaisesRegex(RuntimeError, "timeout control"):
            invoke()
        capture.assert_called_once()
        self.assertFalse(report["original_external_terminal_accepted"])
        self.assertEqual(report["capture_code"], "E_CAPTURE_TIMEOUT")
        self.assertEqual(report["returncode"], -9)
        self.assertEqual((root / "consumer.stdout").read_bytes(), b"original partial")


class RuntimeSourcePinControls(unittest.TestCase):
    def test_runtime_contract_pins_match_actual_checkout_bytes(self):
        self.assertEqual(set(route.PINS["runtime"]), {
            route.EXPORTER, "tests/hia_native_helper_mcp_integration.py",
            "tests/hia_complete_pipeline_mcp_integration.py"})
        for path, expected in route.PINS["runtime"].items():
            with self.subTest(path=path):
                self.assertEqual(route.digest(route.ordinary(route.ROOT / path)), expected,
                                 "ARM qualification source pin must match its actual committed dependency")


class CurrentSourcePairControls(unittest.TestCase):
    def original_pair(self):
        return json.loads((route.ROOT / "config/hia-source-pair.json").read_bytes())

    def environment(self):
        return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": "1", "RUNTIME_SOURCE_SHA": "a" * 40,
            "HEPTA_SOURCE_SHA": route.HEPTA_SOURCE}

    def write_pair(self, root, value):
        path = root / "config/hia-source-pair.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        return path

    def test_actual_current_pair_workflow_and_route_select_one_core(self):
        selected = self.original_pair()["hepta_source_sha"]
        workflow = (route.ROOT / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        refs = re.findall(r"(?m)^  HEPTA_SOURCE_SHA: '([0-9a-f]{40})'$", workflow)
        self.assertEqual(refs, [selected])
        self.assertEqual(route.HEPTA_SOURCE, selected)

    def test_source_selection_requires_exact_pair_identity_and_original_scope(self):
        original = self.original_pair()
        mutations = (("schema", "unknown"), ("hepta_repository", "another/Core"),
            ("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
            ("hepta_source_sha", True), ("hepta_source_sha", None),
            ("production_activated", True), ("production_activated", 0))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_pair(root, original)
            self.assertEqual(route.selected_hepta_source(root), original["hepta_source_sha"])
            for field, value in mutations:
                changed = dict(original, **{field: value})
                self.write_pair(root, changed)
                with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                    route.selected_hepta_source(root)
            for field in ("schema", "hepta_repository", "hepta_source_sha", "production_activated"):
                changed = dict(original)
                changed.pop(field)
                self.write_pair(root, changed)
                with self.subTest(missing=field), self.assertRaises(RuntimeError):
                    route.selected_hepta_source(root)
            path = self.write_pair(root, original)
            path.write_bytes(b'{"schema":"one","schema":"two"}')
            with self.assertRaisesRegex(RuntimeError, "duplicate"):
                route.selected_hepta_source(root)
            path.write_bytes(b" " * 65537)
            with self.assertRaisesRegex(RuntimeError, "bounded ordinary"):
                route.selected_hepta_source(root)

    def test_explicit_workflow_source_must_match_the_current_declaration(self):
        environment = self.environment()
        self.assertEqual(route.run_identity(environment)["hepta_commit"], route.HEPTA_SOURCE)
        for value in (None, "main", "0" * 40, "82624c4070a947982595e49b49d1a428675f6dd0"):
            changed = dict(environment)
            if value is None:
                changed.pop("HEPTA_SOURCE_SHA")
            else:
                changed["HEPTA_SOURCE_SHA"] = value
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "selected source pair"):
                route.run_identity(changed)

    def test_changed_declaration_refuses_before_any_checkout_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_pair(root, dict(self.original_pair(), hepta_source_sha="0" * 40))
            with patch.object(route, "source_snapshot") as capture:
                with self.assertRaisesRegex(RuntimeError, "selected source pair"):
                    route.source_pair(root, root / "unused-core", "a" * 40)
                capture.assert_not_called()
            with patch.object(route, "ROOT", root):
                with self.assertRaisesRegex(RuntimeError, "selected source pair"):
                    route.run_identity(self.environment())

    def test_declared_pair_cannot_silently_reload_a_different_core(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_pair(root, self.original_pair())
            with patch.object(route, "ROOT", root):
                self.assertEqual(route.run_identity(self.environment())["hepta_commit"], route.HEPTA_SOURCE)
                self.write_pair(root, dict(self.original_pair(), hepta_source_sha="0" * 40))
                with self.assertRaisesRegex(RuntimeError, "selected source pair"):
                    route.run_identity(self.environment())

    def test_reviewed_new_sources_preserve_closed_export_selection_and_checkout_identity(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("arm_current_pair_export_controls", path)
        exporter = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), exporter.__dict__)
        current = ("cd85c33a962808363a094ab2e7e6b353e2db8b6d", "03cb33b5ed079fc55fe0238a878557bfc2c5793f", "b0a7ad3ff2c01f1f68e4b03461c470bca355343b", "c55348220e0195db2ba6c14cf171e3a92dbe392d", "d94d3978bdfc7f20b91c9731b7a57807fd0179bd")
        for selected in current:
            self.assertEqual(exporter.selected_hepta_source(selected), selected)
            for actual in current + ("82624c4070a947982595e49b49d1a428675f6dd0",):
                if actual == selected:
                    continue
                with self.subTest(selected=selected, actual=actual), patch.object(
                        exporter.subprocess, "check_output", return_value=actual + "\n") as git:
                    with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                        exporter.full_source_manifest(Path("/unused-source-pair-control"), selected)
                    git.assert_called_once()
        for value in ("main", "HEAD", "03cb33b", current[1].upper(), "1" * 40, None, True, []):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                exporter.selected_hepta_source(value)


if __name__ == "__main__":
    unittest.main()

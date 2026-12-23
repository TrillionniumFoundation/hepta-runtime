#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata/custody controls, never MCP or native ARM qualification evidence."""
from copy import deepcopy
import importlib.util
import os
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


class SourceContractControls(unittest.TestCase):
    def snapshots(self):
        # Metadata-only source-pair controls; complete real Git bytes are checked
        # separately by source_snapshot and by the hosted qualification.
        return [(pair()["sources"][name], {
            path: {"sha256": pin} for path, pin in route.PINS[name].items()
        }) for name in ("runtime", "hepta")]

    def test_checked_in_runtime_dependencies_match_reviewed_pins(self):
        # A shared helper update must not silently strand the ARM lane before
        # its original cold/MCP/target execution gates, as the 80c run did.
        for path, pin in route.PINS["runtime"].items():
            with self.subTest(path=path):
                self.assertEqual(route.digest((route.ROOT / path).read_bytes()), pin)

    def test_missing_or_changed_dependency_refuses_before_catalog_admission(self):
        for index, name in enumerate(("runtime", "hepta")):
            for path in route.PINS[name]:
                for missing in (False, True):
                    with self.subTest(source=name, path=path, missing=missing):
                        snapshots = self.snapshots()
                        if missing:
                            del snapshots[index][1][path]
                        else:
                            snapshots[index][1][path]["sha256"] = "0" * 64
                        with patch.object(route, "source_snapshot", side_effect=snapshots), \
                                patch.object(route, "ordinary") as catalog:
                            with self.assertRaisesRegex(RuntimeError,
                                    "original producer/consumer contract source changed: " + name):
                                route.source_pair(Path("/metadata-runtime"),
                                                  Path("/metadata-hepta"), "a" * 40)
                            catalog.assert_not_called()

    def test_matched_dependencies_still_require_the_identical_catalog(self):
        with patch.object(route, "source_snapshot", side_effect=self.snapshots()), \
                patch.object(route, "ordinary", side_effect=(b"left", b"right")):
            with self.assertRaisesRegex(RuntimeError, "catalog pair differs"):
                route.source_pair(Path("/metadata-runtime"), Path("/metadata-hepta"), "a" * 40)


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
            "RUNTIME_SOURCE_SHA": "a" * 40}
        self.assertEqual(route.run_identity(environment), self.identity)
        for field in environment:
            changed = dict(environment)
            changed.pop(field)
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                route.run_identity(changed)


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
    def test_current_pair_workflow_uses_the_original_producer_and_retained_consumer(self):
        self.assertEqual(route.HEPTA_SOURCE, "78dc7aff54ffa76d677ab5e316795b448fb1d78f")
        workflow = (route.ROOT / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        self.assertIn("branches: [main, 'work/hia-*', 'qualification/hia-arm64-*']", workflow)
        self.assertIn("pull_request:", workflow)
        self.assertIn("HEPTA_SOURCE_SHA: '" + route.HEPTA_SOURCE + "'", workflow)
        for command in ("tests/hia_arm64_subject_export.py", "--allow-disposable-sshd",
                        "tools/replay_hia_selfhost_cold.py", "needs: linux-producer",
                        "artifact-ids: ${{ needs.linux-producer.outputs.artifact_id }}",
                        "--transfer-sha256 \"$TRANSFER_SHA256\"", "runs-on: macos-15"):
            self.assertIn(command, workflow)
        self.assertEqual(route.MODE, "macos-arm64-scalar-object-retained-six-owner")
        self.assertEqual(route.WHOLE_SECONDS, 90)

    def test_runtime_contract_pins_match_actual_checkout_bytes(self):
        self.assertEqual(set(route.PINS["runtime"]), {
            route.EXPORTER, "tests/hia_native_helper_mcp_integration.py",
            "tests/hia_ssh_observation_profile.py",
            "tests/hia_complete_pipeline_mcp_integration.py"})
        for path, expected in route.PINS["runtime"].items():
            with self.subTest(path=path):
                self.assertEqual(route.digest(route.ordinary(route.ROOT / path)), expected,
                                 "ARM qualification source pin must match its actual committed dependency")


class ExplicitCurrentSourceControls(unittest.TestCase):
    """Actual file joins with synthetic Git rows, never a product qualification."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.runtime, self.hepta = self.root / "runtime", self.root / "hepta"
        self.runtime.mkdir(mode=0o700)
        self.hepta.mkdir(mode=0o700)
        self.raw = (route.ROOT / route.CURRENT_SOURCE_PAIR).read_bytes()
        self.catalog = (route.ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()
        self.path = self.runtime / route.CURRENT_SOURCE_PAIR
        route.create(self.path, self.raw)
        route.create(self.runtime / "src/mcp/hia_tool_catalog.json", self.catalog)
        route.create(self.hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", self.catalog)

    def row(self, raw=None):
        raw = self.raw if raw is None else raw
        return {"mode": "100644", "size": len(raw), "sha256": route.digest(raw),
                "git_blob": route.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

    def admit(self, row=None):
        return route.current_pair_manifest(self.runtime,
            {route.CURRENT_SOURCE_PAIR: self.row() if row is None else row}, route.digest(self.catalog))

    def snapshots(self, profile):
        selection = route.selected_source_profile(profile)
        maps = [{path: {"sha256": pin} for path, pin in route.PINS["runtime"].items()},
                {path: {"sha256": pin} for path, pin in selection["hepta_pins"].items()}]
        maps[0][route.CURRENT_SOURCE_PAIR] = self.row()
        return [({"commit": "a" * 40, "tree": "b" * 40, "synthetic_source_control": True}, maps[0]),
                ({"commit": selection["hepta_source"], "tree": "c" * 40,
                  "synthetic_source_control": True}, maps[1])]

    def environment(self):
        return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": "1", "RUNTIME_SOURCE_SHA": "a" * 40}

    def test_closed_selection_preserves_legacy_and_does_not_discover_head(self):
        self.assertEqual(route.SOURCE_PROFILES, ("legacy-78dc", "current-source-pair-v1"))
        legacy = route.selected_source_profile(route.LEGACY_SOURCE_PROFILE)
        current = route.selected_source_profile(route.CURRENT_SOURCE_PROFILE)
        self.assertEqual(legacy["hepta_source"], route.HEPTA_SOURCE)
        self.assertEqual(current["hepta_source"], route.CURRENT_HEPTA_SOURCE)
        self.assertNotEqual(legacy["hepta_source"], current["hepta_source"])
        changed = {path for path in legacy["hepta_pins"]
                   if legacy["hepta_pins"][path] != current["hepta_pins"][path]}
        self.assertEqual(changed, {route.CONSUMER})
        current["hepta_pins"][route.CONSUMER] = "0" * 64
        self.assertEqual(route.selected_source_profile(route.LEGACY_SOURCE_PROFILE), legacy)
        for name in (None, True, {}, [], "", "HEAD", "main", "current-source-pair-v2", route.CURRENT_HEPTA_SOURCE):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "explicit reviewed"):
                route.selected_source_profile(name)

    def actual_runtime_authority_rows(self):
        rows = {}
        for path, expected in route.PINS["runtime"].items():
            raw = route.ordinary(route.ROOT / path)
            observed = route.digest(raw)
            self.assertEqual(observed, expected, path)
            rows[path] = {"sha256": observed, "size": len(raw),
                          "actual_complete_source_bytes": True}
        self.assertEqual(len(rows), 4)
        return rows

    def test_both_profiles_bind_all_actual_complete_runtime_authorities(self):
        rows = self.actual_runtime_authority_rows()
        for profile in route.SOURCE_PROFILES:
            selection = route.selected_source_profile(profile)
            snapshots = self.snapshots(profile)
            snapshots[0][1].update(deepcopy(rows))
            with self.subTest(profile=profile), \
                    patch.object(route, "source_snapshot", side_effect=snapshots) as snapshot:
                result, observed = route.source_pair(self.runtime, self.hepta, "a" * 40,
                                                     source_profile=profile)
            self.assertEqual(snapshot.call_args_list[0].args, (self.runtime, "a" * 40))
            self.assertEqual(snapshot.call_args_list[1].args, (self.hepta, selection["hepta_source"]))
            self.assertEqual(result["sources"]["hepta"]["commit"], selection["hepta_source"])
            for path, actual in rows.items():
                self.assertEqual(observed["runtime"][path], actual)
                self.assertEqual(observed["runtime"][path]["sha256"], route.PINS["runtime"][path])

    def test_old_runtime_exporter_digest_refuses_for_both_profiles(self):
        rows = self.actual_runtime_authority_rows()
        old = "b1318b1fb0f26c16d7c88b38715b9f27ef6bc0680f88f8e073c4e4aa860712e9"
        self.assertNotEqual(old, rows[route.EXPORTER]["sha256"])
        for profile in route.SOURCE_PROFILES:
            snapshots = self.snapshots(profile)
            snapshots[0][1].update(deepcopy(rows))
            snapshots[0][1][route.EXPORTER]["sha256"] = old
            with self.subTest(profile=profile), \
                    patch.object(route, "source_snapshot", side_effect=snapshots), \
                    patch.object(route, "ordinary") as reader:
                with self.assertRaisesRegex(RuntimeError, "contract source changed: runtime"):
                    route.source_pair(self.runtime, self.hepta, "a" * 40, source_profile=profile)
                reader.assert_not_called()

    def test_changed_runtime_authority_refuses_for_both_profiles(self):
        rows = self.actual_runtime_authority_rows()
        for profile in route.SOURCE_PROFILES:
            for path in rows:
                snapshots = self.snapshots(profile)
                snapshots[0][1].update(deepcopy(rows))
                snapshots[0][1][path]["sha256"] = "0" * 64
                with self.subTest(profile=profile, path=path), \
                        patch.object(route, "source_snapshot", side_effect=snapshots), \
                        patch.object(route, "ordinary") as reader:
                    with self.assertRaisesRegex(RuntimeError, "contract source changed: runtime"):
                        route.source_pair(self.runtime, self.hepta, "a" * 40, source_profile=profile)
                    reader.assert_not_called()

    def test_actual_tracked_pair_bytes_are_joined_to_git_blob_and_catalog(self):
        result = self.admit()
        self.assertEqual(result["path"], route.CURRENT_SOURCE_PAIR)
        self.assertEqual(result["sha256"], route.CURRENT_SOURCE_PAIR_SHA256)
        self.assertEqual(result["git_blob"], self.row()["git_blob"])
        self.assertEqual(result["bytes"], len(self.raw))
        self.assertEqual(result["hepta_source_sha"], route.CURRENT_HEPTA_SOURCE)
        self.assertEqual(self.path.read_bytes(), self.raw)

    def test_changed_or_missing_pair_bytes_cannot_be_replaced_by_metadata(self):
        self.path.write_bytes(self.raw + b" ")
        with self.assertRaisesRegex(RuntimeError, "tracked source-pair bytes changed"):
            self.admit()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.admit()

    def test_missing_or_changed_complete_git_member_is_refused(self):
        for field, value in (("mode", "100755"), ("size", len(self.raw) + 1),
                             ("sha256", "0" * 64), ("git_blob", "0" * 40)):
            row = dict(self.row(), **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "actual Git snapshot member"):
                self.admit(row)
        with self.assertRaisesRegex(RuntimeError, "actual Git snapshot member"):
            self.admit({})

    def test_symlink_pair_is_refused_before_byte_admission(self):
        target = self.root / "pair-original.json"
        self.path.rename(target)
        self.path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "nonsymlink"):
            self.admit()

    def test_hardlinked_pair_is_refused_before_byte_admission(self):
        os.link(self.path, self.root / "pair-alias.json")
        with self.assertRaisesRegex(RuntimeError, "ordinary file"):
            self.admit()

    def test_fifo_pair_is_refused_without_opening_a_reader(self):
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        with patch.object(route.os, "open", side_effect=AssertionError("FIFO must not be opened")):
            with self.assertRaisesRegex(RuntimeError, "ordinary file"):
                self.admit()

    def test_oversized_or_group_writable_pair_is_refused(self):
        for raw, mode in ((b"x" * ((16 << 10) + 1), 0o600), (self.raw, 0o660)):
            self.path.write_bytes(raw)
            self.path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaisesRegex(RuntimeError, "ordinary file"):
                self.admit()

    def test_current_manifest_cannot_select_foreign_source_catalog_or_production(self):
        # Synthetic repinning isolates the semantic guards; it grants no source admission.
        for field, value in (("schema", "other"), ("hepta_repository", "other/repository"),
                             ("hepta_source_sha", route.HEPTA_SOURCE), ("catalog_sha256", "0" * 64),
                             ("production_activated", True), ("production_activated", 0)):
            changed = route.document(self.raw)
            changed[field] = value
            raw = route.wire(changed)
            self.path.write_bytes(raw)
            with self.subTest(field=field, value=value), \
                    patch.object(route, "CURRENT_SOURCE_PAIR_SHA256", route.digest(raw)):
                with self.assertRaisesRegex(RuntimeError, "differs from the tracked source pair"):
                    self.admit(self.row(raw))

    def test_source_pair_current_selects_exact_source_and_records_actual_manifest(self):
        with patch.object(route, "source_snapshot", side_effect=self.snapshots(route.CURRENT_SOURCE_PROFILE)) as snapshot:
            result, _ = route.source_pair(self.runtime, self.hepta, "a" * 40,
                                         source_profile=route.CURRENT_SOURCE_PROFILE)
        self.assertEqual(snapshot.call_args_list[1].args, (self.hepta, route.CURRENT_HEPTA_SOURCE))
        self.assertEqual(result["qualification_source_profile"], route.CURRENT_SOURCE_PROFILE)
        self.assertEqual(result["tracked_source_pair"], self.admit())
        self.assertEqual(result["catalog_sha256"], route.digest(self.catalog))

    def test_default_legacy_source_does_not_borrow_current_manifest(self):
        self.path.unlink()
        with patch.object(route, "source_snapshot", side_effect=self.snapshots(route.LEGACY_SOURCE_PROFILE)) as snapshot:
            result, _ = route.source_pair(self.runtime, self.hepta, "a" * 40)
        self.assertEqual(snapshot.call_args_list[1].args, (self.hepta, route.HEPTA_SOURCE))
        self.assertNotIn("qualification_source_profile", result)
        self.assertNotIn("tracked_source_pair", result)

    def test_old_mac_authority_cannot_be_used_for_current_pair(self):
        snapshots = self.snapshots(route.CURRENT_SOURCE_PROFILE)
        snapshots[1][1][route.CONSUMER]["sha256"] = route.PINS["hepta"][route.CONSUMER]
        with patch.object(route, "source_snapshot", side_effect=snapshots), \
                patch.object(route, "ordinary") as reader:
            with self.assertRaisesRegex(RuntimeError, "contract source changed: hepta"):
                route.source_pair(self.runtime, self.hepta, "a" * 40,
                                  source_profile=route.CURRENT_SOURCE_PROFILE)
            reader.assert_not_called()

    def test_current_mac_authority_cannot_silently_replace_legacy(self):
        snapshots = self.snapshots(route.LEGACY_SOURCE_PROFILE)
        snapshots[1][1][route.CONSUMER]["sha256"] = route.CURRENT_MAC_CONSUMER_SHA256
        with patch.object(route, "source_snapshot", side_effect=snapshots), \
                patch.object(route, "ordinary") as reader:
            with self.assertRaisesRegex(RuntimeError, "contract source changed: hepta"):
                route.source_pair(self.runtime, self.hepta, "a" * 40)
            reader.assert_not_called()

    def test_current_pair_still_checks_every_original_hepta_authority(self):
        for path in route.PINS["hepta"]:
            snapshots = self.snapshots(route.CURRENT_SOURCE_PROFILE)
            snapshots[1][1][path]["sha256"] = "0" * 64
            with self.subTest(path=path), patch.object(route, "source_snapshot", side_effect=snapshots):
                with self.assertRaisesRegex(RuntimeError, "contract source changed: hepta"):
                    route.source_pair(self.runtime, self.hepta, "a" * 40,
                                      source_profile=route.CURRENT_SOURCE_PROFILE)

    def test_current_pair_late_manifest_change_is_refused(self):
        self.admit()
        self.path.write_bytes(self.raw.replace(b'"production_activated": false', b'"production_activated": true'))
        # A byte replacement need not preserve length and never inherits the first read.
        if self.path.read_bytes() == self.raw:
            self.path.write_bytes(self.raw + b" ")
        with self.assertRaisesRegex(RuntimeError, "tracked source-pair bytes changed"):
            self.admit()

    def test_run_identity_keeps_profiles_separate(self):
        legacy = route.run_identity(self.environment())
        current = route.run_identity(self.environment(), source_profile=route.CURRENT_SOURCE_PROFILE)
        self.assertEqual(legacy["hepta_commit"], route.HEPTA_SOURCE)
        self.assertNotIn("qualification_source_profile", legacy)
        self.assertEqual(current["hepta_commit"], route.CURRENT_HEPTA_SOURCE)
        self.assertEqual(current["qualification_source_profile"], route.CURRENT_SOURCE_PROFILE)
        self.assertEqual(current["runtime_commit"], legacy["runtime_commit"])

    def test_inspect_cli_propagates_current_profile_to_both_admissions(self):
        identity = route.run_identity(self.environment(), source_profile=route.CURRENT_SOURCE_PROFILE)
        with patch.object(route, "run_identity", return_value=identity) as run, \
                patch.object(route, "source_pair", return_value=({"synthetic_source_control": True}, {})) as source, \
                patch("builtins.print"):
            self.assertEqual(route.main(["inspect", "--source-profile", route.CURRENT_SOURCE_PROFILE,
                "--hepta", str(self.hepta), "--output", str(self.root / "inspect.json")]), 0)
        self.assertEqual(run.call_args.kwargs, {"source_profile": route.CURRENT_SOURCE_PROFILE})
        self.assertEqual(source.call_args.kwargs, {"source_profile": route.CURRENT_SOURCE_PROFILE})

    def test_new_workflow_calls_original_closed_profile_without_a_new_device_endpoint(self):
        original = (route.ROOT / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        current = (route.ROOT / ".github/workflows/hia-current-pair-arm64.yml").read_text()
        self.assertIn("HEPTA_SOURCE_SHA: '" + route.HEPTA_SOURCE + "'", original)
        self.assertEqual(original.count("current-source-pair-v1) selected_hepta_source=" + route.CURRENT_HEPTA_SOURCE), 2)
        self.assertIn("uses: ./.github/workflows/hia-arm64-retained-subjects.yml", current)
        self.assertIn("source_profile: current-source-pair-v1", current)
        self.assertIn("ubuntu_22_04: true", current)
        self.assertIn("branches: [main]", current)
        self.assertNotIn("'work/hia-*'", current)
        self.assertNotIn("'fix/hia-*'", current)
        self.assertNotIn("workflow_dispatch", current)
        self.assertNotIn("runs-on:", current)
        self.assertNotIn("run:", current)
        self.assertIn("timeout-minutes: 60", original)
        self.assertIn("timeout-minutes: 15", original)


if __name__ == "__main__":
    unittest.main()

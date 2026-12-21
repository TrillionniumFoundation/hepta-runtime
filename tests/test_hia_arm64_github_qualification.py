#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata/custody controls, never MCP or native ARM qualification evidence."""
from copy import deepcopy
import importlib.util
import json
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
        before = (self.export / name).stat()
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")):
            result = self.retain()
        self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertEqual(result["files"][name], {
            "state": "retained", "bytes": len(raw), "sha256": route.digest(raw)})
        self.assertEqual(result["files"]["targets/android/owned-return.json"], {"state": "missing"})
        self.assertEqual(result["status"], "OBSERVATIONS_RETAINED")
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["target_execution_qualified"])
        self.assertFalse(result["original_qualification_or_cleanup_limits_changed"])
        self.assertEqual((self.export / name).read_bytes(), raw)
        after = (self.export / name).stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))

    def test_closed_names_exclude_private_state_requests_and_other_targets(self):
        sentinel = b"synthetic-private-request-must-not-be-copied"
        for name in (".private/ssh-private-key", "requests/macos.json",
                     "targets/macos/owner-receipt.json.request.json",
                     "targets/macos/runtime-config.json", "targets/other/owned-return.json",
                     "targets/macos/lane-0/runtime-config.json",
                     "targets/macos/lane-9/calls.jsonl"):
            route.create(self.export / name, sentinel)
        result = self.retain()
        self.assertEqual(result["retained_files"], 0)
        self.assertEqual(route.inventory(self.output), {"diagnostics.json"})
        self.assertNotIn(sentinel, (self.output / "diagnostics.json").read_bytes())
        self.assertFalse(result["private_state_or_request_environments_read"])

    def test_original_lane_fields_are_projected_without_arguments_or_reply_payloads(self):
        sentinel = "synthetic-private-value-must-not-be-published"
        events = [
            {"phase": "intent", "sequence": 1, "tool": "hia_emit",
             "arguments": {"request_key": sentinel, "env": {"TOKEN": sentinel}}},
            {"phase": "response", "sequence": 1, "tool": "hia_emit", "elapsed_ns": "12345",
             "response": {"status": "execution_unknown", "operation": {"job_id": "original-worker-7"},
                          "result": {"private": sentinel}}},
            {"phase": "owner_intent", "tool": "process_status",
             "arguments": {"host": "loopback", "job_id": "original-worker-7", "secret": sentinel}},
            {"phase": "owner_response", "tool": "process_status",
             "result": {"job_id": "original-worker-7", "private": sentinel}},
            {"phase": "error", "tool": "hia_read", "elapsed_ns": "19",
             "error": sentinel, "error_type": sentinel},
        ]
        raw = b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in events)
        name = "targets/macos/lane-0/calls.jsonl"
        route.create(self.export / name, raw)
        before = (self.export / name).stat()
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")):
            result = self.retain()
        binding = result["lane_journals"][name]
        projected = (self.output / binding["projection"]["path"]).read_bytes()
        observation = json.loads(projected)
        self.assertEqual(binding["original_sha256"], route.digest(raw))
        self.assertEqual(binding["original_bytes"], len(raw))
        self.assertEqual(binding["projection"]["sha256"], route.digest(projected))
        self.assertEqual(binding["projection"]["bytes"], len(projected))
        self.assertEqual(observation["source_line_numbers"], [1, 2, 3, 4, 5])
        self.assertEqual(observation["records"], [
            {"phase": "intent", "tool": "hia_emit"},
            {"phase": "response", "tool": "hia_emit", "elapsed_ns": "12345", "job_id": "original-worker-7"},
            {"phase": "owner_intent", "tool": "process_status", "job_id": "original-worker-7"},
            {"phase": "owner_response", "tool": "process_status", "job_id": "original-worker-7"},
            {"phase": "error", "tool": "hia_read", "elapsed_ns": "19"},
        ])
        self.assertTrue(observation["parsing_complete"])
        self.assertFalse(observation["complete_producer_history"])
        self.assertFalse(observation["producer_qualification_accepted"])
        self.assertFalse(result["lane_journal_raw_bytes_published"])
        self.assertFalse((self.output / name).exists())
        for path in self.output.rglob("*.json"):
            self.assertNotIn(sentinel.encode(), path.read_bytes())
        self.assertEqual((self.export / name).read_bytes(), raw)
        after = (self.export / name).stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))

    def test_interrupted_last_line_does_not_invent_a_response_or_complete_history(self):
        intent = b'{"phase":"intent","tool":"hia_emit"}\n'
        trailing = b'{"phase":"response","private":"unfinished-secret'
        raw = intent + trailing
        observation = route.producer_lane_projection(raw)
        self.assertEqual(observation["records"], [{"phase": "intent", "tool": "hia_emit"}])
        self.assertEqual(observation["complete_line_count"], 1)
        self.assertEqual(observation["trailing_bytes"], len(trailing))
        self.assertEqual(observation["trailing_sha256"], route.digest(trailing))
        self.assertEqual(observation["original_sha256"], route.digest(raw))
        self.assertFalse(observation["parsing_complete"])
        self.assertFalse(observation["complete_producer_history"])
        self.assertNotIn(b"unfinished-secret", route.wire(observation))

    def test_bounded_tail_reports_omitted_history_and_retains_last_original_intent(self):
        earlier = b'{"phase":"response","tool":"hia_read","elapsed_ns":"3"}\n'
        last = b'{"phase":"intent","tool":"hia_emit"}\n'
        raw = earlier * (route.DIAGNOSTIC_JOURNAL_RECORDS + 6) + last
        observation = route.producer_lane_projection(raw)
        self.assertEqual(len(observation["records"]), route.DIAGNOSTIC_JOURNAL_RECORDS)
        self.assertEqual(observation["omitted_complete_lines"], 7)
        self.assertEqual(observation["source_line_numbers"][0], 8)
        self.assertEqual(observation["source_line_numbers"][-1], route.DIAGNOSTIC_JOURNAL_RECORDS + 7)
        self.assertEqual(observation["records"][-1], {"phase": "intent", "tool": "hia_emit"})
        self.assertFalse(observation["parsing_complete"])
        self.assertFalse(observation["complete_producer_history"])

    def test_malformed_or_conflicting_metadata_is_counted_without_copying_error_text(self):
        good = b'{"phase":"owner_intent","tool":"process_status","arguments":{"job_id":"owner-1"}}\n'
        malformed = [
            b'{"phase":"intent","phase":"response","tool":"hia_emit"}\n',
            b'{"phase":"response","tool":"hia_emit","elapsed_ns":false}\n',
            b'{"phase":"private-unsupported","tool":"hia_emit"}\n',
            b'{"phase":"intent","tool":"hia_emit","arguments":{"job_id":"owner-1"},"result":{"job_id":"owner-2"}}\n',
            b'{"phase":"response","tool":"hia_emit","elapsed_ns":NaN}\n',
        ]
        observation = route.producer_lane_projection(good + b"".join(malformed) + good)
        self.assertEqual(observation["source_line_numbers"], [1, 7])
        self.assertEqual(observation["invalid_line_numbers"], [2, 3, 4, 5, 6])
        self.assertEqual(len(observation["records"]), 2)
        self.assertFalse(observation["parsing_complete"])
        self.assertNotIn(b"private-unsupported", route.wire(observation))

    def test_lane_journal_aliases_and_oversize_remain_unavailable(self):
        foreign = self.root / "foreign-journal"
        foreign.write_bytes(b'{"phase":"intent","tool":"hia_emit"}\n')
        name = "targets/macos/lane-1/calls.jsonl"
        selected = self.export / name
        selected.parent.mkdir(parents=True)
        for mode in ("symlink", "hardlink", "oversized"):
            if mode == "symlink":
                selected.symlink_to(foreign)
            elif mode == "hardlink":
                os.link(foreign, selected)
            else:
                selected.write_bytes(b"x" * (route.DIAGNOSTIC_FILE_BYTES + 1))
            output = self.root / ("lane-diagnostics-" + mode)
            result = self.retain(output=output)
            self.assertEqual(result["lane_journals"][name]["state"], "unavailable")
            self.assertEqual(result["projected_lane_journals"], 0)
            self.assertEqual(route.inventory(output), {"diagnostics.json"})
            selected.unlink()

    def test_changed_lane_read_has_one_observation_without_retry_or_partial_projection(self):
        name = "targets/android/lane-2/calls.jsonl"
        route.create(self.export / name, b'{"phase":"intent","tool":"hia_emit"}\n')
        original = route.ordinary
        def changing(path, **kwargs):
            if path == self.export / name:
                raise RuntimeError("synthetic changed original journal")
            return original(path, **kwargs)
        with patch.object(route, "ordinary", side_effect=changing) as reader:
            result = self.retain()
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        self.assertEqual(result["lane_journals"][name]["state"], "unavailable")
        self.assertEqual(result["projected_lane_journals"], 0)
        self.assertEqual(route.inventory(self.output), {"diagnostics.json"})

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
    def test_runtime_contract_pins_match_actual_checkout_bytes(self):
        self.assertEqual(set(route.PINS["runtime"]), {
            route.EXPORTER, "tests/hia_native_helper_mcp_integration.py",
            "tests/hia_complete_pipeline_mcp_integration.py"})
        for path, expected in route.PINS["runtime"].items():
            with self.subTest(path=path):
                self.assertEqual(route.digest(route.ordinary(route.ROOT / path)), expected,
                                 "ARM qualification source pin must match its actual committed dependency")


if __name__ == "__main__":
    unittest.main()

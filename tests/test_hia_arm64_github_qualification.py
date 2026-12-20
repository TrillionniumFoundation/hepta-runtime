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
from unittest.mock import Mock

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


if __name__ == "__main__":
    unittest.main()

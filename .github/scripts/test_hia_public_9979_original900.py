#!/usr/bin/env python3
"""Temporary-source and real owner controls; no HIA qualification is simulated."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("_public9979_controls", HERE / "hia_public_9979_original900.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
ROOT = HERE.parents[1]


class SchedulingControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.area = Path(self.temporary.name).resolve()
        self.repo = self.area / "repo"
        self.repo.mkdir()
        self.command("init", "-q")
        self.command("config", "user.name", "Inert Fixture")
        self.command("config", "user.email", "fixture@example.invalid")
        (self.repo / "a.txt").write_bytes(b"original bytes\n")
        (self.repo / ".gitignore").write_bytes(b"__pycache__/\n")
        for item in (self.repo / "a.txt", self.repo / ".gitignore"):
            item.chmod(0o644)
        self.command("add", "a.txt", ".gitignore")
        self.command("commit", "-qm", "inert source")
        self.expected = tuple(self.command("rev-parse", ref).decode().strip() for ref in ("HEAD", "HEAD^{tree}"))

    def command(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.PIPE)

    def test_complete_source_copy_and_native_identity(self):
        retained = self.area / "source"
        first = gate.snapshot(self.repo, self.expected, retained)
        self.assertEqual(first, gate.snapshot(self.repo, self.expected))
        self.assertEqual(set(first["files"]), {"a.txt", ".gitignore"})
        self.assertEqual((retained / "files/a.txt").read_bytes(), b"original bytes\n")
        self.assertEqual(len(first["files"]["a.txt"]["native9"]), 9)

    def test_hidden_index_change_still_checks_complete_bytes(self):
        self.command("update-index", "--assume-unchanged", "a.txt")
        (self.repo / "a.txt").write_bytes(b"modified bytes\n")
        self.assertEqual(self.command("status", "--porcelain=v1"), b"")
        with self.assertRaisesRegex(ValueError, "tracked source bytes"):
            gate.snapshot(self.repo, self.expected)

    def test_full_mode_change_is_refused(self):
        (self.repo / "a.txt").chmod(0o600)
        with self.assertRaisesRegex(ValueError, "exact Git mode"):
            gate.snapshot(self.repo, self.expected)

    def test_hardlinked_source_is_refused(self):
        os.link(self.repo / "a.txt", self.area / "hardlink")
        with self.assertRaisesRegex(ValueError, "single-link"):
            gate.snapshot(self.repo, self.expected)

    def test_symlink_source_is_refused(self):
        path = self.repo / "a.txt"
        path.rename(self.area / "other")
        path.symlink_to(self.area / "other")
        with self.assertRaisesRegex(ValueError, "canonical"):
            gate.captured(path)

    def test_same_bytes_replacement_during_read_is_refused(self):
        path = self.repo / "a.txt"
        original_read = os.read
        changed = False
        def read(fd, size):
            nonlocal changed
            result = original_read(fd, size)
            if not changed:
                changed = True
                replacement = self.area / "replacement"
                replacement.write_bytes(path.read_bytes())
                replacement.replace(path)
            return result
        with patch.object(gate.os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "changed during complete capture"):
                gate.captured(path)

    def test_ignored_project_bytecode_is_refused(self):
        (self.repo / "__pycache__").mkdir()
        (self.repo / "__pycache__/a.pyc").write_bytes(b"inert cache")
        with self.assertRaisesRegex(ValueError, "cached project bytecode"):
            gate.snapshot(self.repo, self.expected)

    def test_different_commit_is_refused(self):
        with self.assertRaisesRegex(ValueError, "commit/tree differs"):
            gate.snapshot(self.repo, ("0" * 40, self.expected[1]))

    def controller_fixture(self):
        for name in (".github/scripts/hia_public_9979_original900.py",
                     ".github/scripts/test_hia_public_9979_original900.py",
                     ".github/workflows/hia-public-9979-original900.yml"):
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"# inert scheduling source\n")
        self.command("add", ".github")
        self.command("commit", "-qm", "inert controller")
        return self.command("rev-parse", "HEAD").decode().strip()

    def test_scheduling_source_is_exactly_committed_and_rechecked(self):
        commit = self.controller_fixture()
        path = self.repo / ".github/scripts/hia_public_9979_original900.py"
        with patch.object(gate, "__file__", str(path)), patch.dict(os.environ, {"GITHUB_SHA": commit}):
            first = gate.controller_identity(self.area / "controller-capture")
            self.assertEqual(first, gate.controller_identity())
            self.assertEqual(len(first["files"]), 3)
            path.write_bytes(b"# changed scheduling source\n")
            with self.assertRaisesRegex(ValueError, "committed Git blob"):
                gate.controller_identity()

    def test_wrong_actual_workflow_head_is_refused(self):
        self.controller_fixture()
        path = self.repo / ".github/scripts/hia_public_9979_original900.py"
        with patch.object(gate, "__file__", str(path)), patch.dict(os.environ, {"GITHUB_SHA": "0" * 40}):
            with self.assertRaisesRegex(ValueError, "actual workflow scheduling source differs"):
                gate.controller_identity()

    def test_original_full_default_command_has_no_member_reuse(self):
        roots = {name: self.area / name for name in gate.SOURCES}
        argv = gate.native_command(sys.executable, roots, self.area / "output")
        self.assertEqual(argv[:4], [sys.executable, "-I", "-S", "-B"])
        self.assertEqual(argv[argv.index("--service-compiler-profile") + 1], "native/public_hia_service_compiler_1419_v1.json")
        self.assertEqual(argv[argv.index("--service-external-sources") + 1], "native/public_hia_service_current_1419_sources.json")
        self.assertIn("--service-g3-baseline", argv)
        self.assertIn("--service-g3-generations", argv)
        self.assertNotIn("--reuse-manifests", argv)
        self.assertNotIn("--current-public-compiler", argv)
        self.assertEqual(gate.NATIVE_SECONDS, 900)
        self.assertEqual(gate.CHILD_BUDGETS, {"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3})

    def test_real_retained_owner_success(self):
        formal = gate.load_formal(ROOT)
        row = gate.execute(formal, self.repo, self.area / "owned", "inert success",
                           [sys.executable, "-I", "-B", "-c", "print('inert complete')"], time.monotonic() + 2)
        self.assertEqual(row["returncode"], 0)
        self.assertTrue(row["observed_echild"])
        self.assertFalse(row["group_remaining"])

    def test_real_retained_owner_failure_is_refused(self):
        formal = gate.load_formal(ROOT)
        with self.assertRaisesRegex(ValueError, "command/owner refused"):
            gate.execute(formal, self.repo, self.area / "failed", "inert failure",
                         [sys.executable, "-I", "-B", "-c", "raise SystemExit(7)"], time.monotonic() + 2)
        receipt = json.loads((self.area / "failed/owners/000.json").read_bytes())
        self.assertEqual(receipt["returncode"], 7)
        self.assertTrue(receipt["cleanup"]["observed_echild"])

    def test_real_retained_owner_timeout_reaps_other_session_descendant(self):
        formal = gate.load_formal(ROOT)
        script = "import os,time; p=os.fork(); os.setsid() if p==0 else None; time.sleep(20)"
        with self.assertRaisesRegex(ValueError, "command/owner refused"):
            gate.execute(formal, self.repo, self.area / "timeout", "inert descendant timeout",
                         [sys.executable, "-I", "-B", "-c", script], time.monotonic() + 0.2)
        receipt = json.loads((self.area / "timeout/owners/000.json").read_bytes())
        self.assertTrue(receipt["timed_out"])
        self.assertTrue(receipt["cleanup"]["complete"])
        self.assertTrue(receipt["cleanup"]["observed_echild"])
        self.assertGreaterEqual(len(receipt["direct_and_adopted_children"]), 2)
        self.assertEqual(receipt["cleanup"]["remaining_direct_children"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

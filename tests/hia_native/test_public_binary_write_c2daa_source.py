#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-only custody controls for the retained c2daa writer profile."""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "runtime_support/public_binary_write_c2daa"
SPEC = importlib.util.spec_from_file_location("public_binary_write_c2daa_source", ROOT / PREFIX / "materialize.py")
profile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(profile)

class RetainedWriterSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.captured = profile.capture(ROOT)
        cls.rows = cls.captured[1]["files"]

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-c2daa-writer-source-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def clone(self, label="source"):
        root = self.directory / label
        root.mkdir()
        for row, raw, observed in self.captured[4].values():
            path = root / row["source_path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
        target = root / PREFIX / "PROFILE.json"
        target.write_bytes(self.captured[2])
        target.chmod(0o644)
        return root

    def test_complete_projection_preserves_the_original_closed_dependency_oracle(self):
        destination = self.directory / "projection"
        result = profile.materialize(ROOT, destination)
        self.assertEqual(result["files"], 99)
        self.assertTrue(result["source_before_after_equal"])
        self.assertFalse(result["qualification_executed"])
        self.assertFalse(result["current_writer_replaced"])
        q = destination / "qualification/binary_write_body/v1/native_build"
        spec = importlib.util.spec_from_file_location("retained_writer_original_custody", q / "scripts/callable_common.py")
        original = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(original)
        # This is the unchanged original 74-member closure verifier, not a
        # substitute declaration of native/filesystem execution.
        admitted = original.sources(q)
        self.assertEqual(admitted["files"], 74)
        self.assertFalse(admitted["scope"]["public_route"])
        self.assertEqual(profile.regular_members(destination), set(self.captured[4]))
        for name, (row, raw, observed) in self.captured[4].items():
            self.assertEqual((destination / name).read_bytes(), raw)

    def test_source_check_has_no_output_or_native_execution(self):
        root = self.clone()
        before = profile.regular_members(root)
        result = profile.verify_source(root)
        self.assertEqual(result["status"], "SOURCE_ONLY_PASS")
        self.assertFalse(result["historical_qualification_transferred_to_current_writer"])
        self.assertEqual(profile.regular_members(root), before)

    def test_rejects_changed_retained_and_shared_inputs_before_output(self):
        for index, origin in enumerate(("retained", "repository")):
            with self.subTest(origin=origin):
                root = self.clone("source-" + str(index))
                row = next(row for row in self.rows if row["origin"] == origin and row["path"].endswith(".hepta"))
                path = root / row["source_path"]
                path.write_bytes(path.read_bytes() + b"\n")
                destination = self.directory / ("projection-" + str(index))
                with self.assertRaisesRegex(ValueError, "source bytes differ"):
                    profile.materialize(root, destination)
                self.assertFalse(destination.exists())

    def test_rejects_extra_retained_file(self):
        root = self.clone()
        (root / PREFIX / "source/unreviewed").write_bytes(b"unreviewed\n")
        destination = self.directory / "projection"
        with self.assertRaisesRegex(ValueError, "retained source closure differs"):
            profile.materialize(root, destination)
        self.assertFalse(destination.exists())

    def test_rejects_changed_profile_including_changed_expected_hash(self):
        root = self.clone()
        path = root / PREFIX / "PROFILE.json"
        changed = json.loads(path.read_bytes())
        changed["files"][0]["sha256"] = "0" * 64
        path.write_text(json.dumps(changed))
        destination = self.directory / "projection"
        with self.assertRaisesRegex(ValueError, "source profile changed"):
            profile.materialize(root, destination)
        self.assertFalse(destination.exists())

    def test_rejects_symlink_and_executable_source(self):
        for index, kind in enumerate(("symlink", "executable")):
            with self.subTest(kind=kind):
                root = self.clone("source-" + str(index))
                row = next(row for row in self.rows if row["origin"] == "repository")
                path = root / row["source_path"]
                if kind == "symlink":
                    target = self.directory / "aliased"
                    target.write_bytes(path.read_bytes())
                    path.unlink()
                    path.symlink_to(target)
                else:
                    path.chmod(0o755)
                destination = self.directory / ("projection-" + str(index))
                with self.assertRaisesRegex(ValueError, "ordinary 0644"):
                    profile.materialize(root, destination)
                self.assertFalse(destination.exists())

    def test_rejects_existing_aliased_and_source_nested_outputs(self):
        root = self.clone()
        existing = self.directory / "existing"
        existing.mkdir()
        sentinel = existing / "sentinel"
        sentinel.write_bytes(b"keep\n")
        aliased = self.directory / "aliased"
        aliased.symlink_to(existing, target_is_directory=True)
        for destination in (existing, aliased, root / "nested"):
            with self.subTest(destination=str(destination)):
                with self.assertRaises(ValueError):
                    profile.materialize(root, destination)
        self.assertEqual(sentinel.read_bytes(), b"keep\n")
        self.assertFalse((root / "nested").exists())

    def test_source_change_after_copy_cannot_return_success(self):
        root = self.clone()
        row = next(row for row in self.rows if row["origin"] == "repository")
        path = root / row["source_path"]
        original_recheck = profile.recheck
        def concurrent_change(snapshot):
            path.write_bytes(path.read_bytes() + b"\n")
            original_recheck(snapshot)
        destination = self.directory / "projection"
        with mock.patch.object(profile, "recheck", side_effect=concurrent_change):
            with self.assertRaisesRegex(ValueError, "source changed during copy"):
                profile.materialize(root, destination)
        self.assertTrue(destination.is_dir())  # retain the failed attempt; never replay over it

if __name__ == "__main__":
    unittest.main(verbosity=2)

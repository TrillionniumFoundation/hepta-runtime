# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Admit only the explicit whole-file regular materializer successor."""
from pathlib import Path
import hashlib
import importlib.util
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


w = load("regular_materializer_derivation", ROOT / ".github/scripts/hia_native_collector_workflow.py")
ci = load("regular_materializer_admission", ROOT / ".github/scripts/hia_current_native_ci.py")


class RegularMaterializerTests(unittest.TestCase):
    def setUp(self):
        self.selected = w.regular_source_pair_original((ROOT / ci.ORIGINAL_WORKFLOW).read_bytes())
        self.assertEqual(hashlib.sha256(self.selected).hexdigest(), w.REGULAR_WORKFLOW_SELECTED_SHA256)
        self.original, self.selection = w.regular_materializer_original(self.selected)
        self.before, self.after, self.count = w.MATERIALIZER_CHANGES["runtime"][0]
        self.assertEqual(self.count, 1)

    def test_original_complete_workflow_keeps_original_profile_and_bytes(self):
        raw, selection = w.regular_materializer_original(self.original)
        self.assertEqual(raw, self.original)
        self.assertEqual(selection["profile"], "original")
        self.assertEqual(selection["actual_sha256"], ci.ORIGINAL_WORKFLOW_PIN)
        self.assertFalse(selection["whole_pipeline_qualified"])

    def test_selected_complete_workflow_has_exact_single_inverse(self):
        self.assertEqual(self.selected.count(self.after.encode()), 1)
        self.assertEqual(self.original.count(self.before.encode()), 1)
        self.assertEqual(self.original.replace(self.before.encode(), self.after.encode()), self.selected)
        self.assertEqual(hashlib.sha256(self.original).hexdigest(), ci.ORIGINAL_WORKFLOW_PIN)
        self.assertEqual(self.selection["profile"], "single-working-v1")
        self.assertEqual(self.selection["actual_sha256"], w.REGULAR_WORKFLOW_SELECTED_SHA256)
        self.assertEqual(self.selection["frozen_original_sha256"], ci.ORIGINAL_WORKFLOW_PIN)
        self.assertTrue(self.selection["full_byte_inverse_verified"])
        self.assertFalse(self.selection["whole_pipeline_qualified"])

    def test_non_bytes_and_truncated_complete_workflows_refuse(self):
        for value in (self.selected.decode(), bytearray(self.selected), None, self.selected[:-1], self.original[:-1]):
            with self.subTest(type=type(value).__name__), self.assertRaises(ValueError):
                w.regular_materializer_original(value)

    def test_changed_original_budgets_compiler_and_commands_refuse(self):
        for before, after in ((b"timeout-minutes: 15", b"timeout-minutes: 16"),
                              (ci.ORIGINAL_COMPILER.encode(), b"0" * 40),
                              (b"--prepared-sha256", b"--wrong-sha256")):
            for raw in (self.original, self.selected):
                changed = raw.replace(before, after, 1)
                self.assertNotEqual(changed, raw)
                with self.subTest(before=before, selected=raw is self.selected), self.assertRaises(ValueError):
                    w.regular_materializer_original(changed)

    def test_wrong_profile_duplicate_selection_or_unrelated_comment_refuse(self):
        for changed in (self.selected.replace(b"single-working-v1", b"unreviewed-working-v2", 1),
                        self.selected.replace(self.after.encode(), self.after.encode() * 2, 1),
                        self.selected + b"# unrelated change\n"):
            with self.subTest(bytes=len(changed)), self.assertRaises(ValueError):
                w.regular_materializer_original(changed)

    def private_runtime(self, root, workflow):
        for name in (ci.ORIGINAL_SHARD, ci.CURRENT_SHARD, ci.CURRENT_WRAPPER, ci.TRANSPORT_DERIVATION):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        (root / ci.ORIGINAL_WORKFLOW).write_bytes(workflow)

    def test_actual_admission_binds_both_full_workflow_versions_and_old_jobs(self):
        for raw, profile in ((self.original, "original"), (self.selected, "single-working-v1")):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.private_runtime(root, raw)
                result = ci.validate_original_wrapper(root, root)
                self.assertEqual(result["original"]["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(result["regular_workflow_selection"]["profile"], profile)
                self.assertEqual(result["original_jobs_sha256"], ci.ORIGINAL_JOBS_PIN)
                self.assertEqual((result["prepare_seconds"], result["collect_seconds"]), (900, 900))
                self.assertEqual((result["original_native_partitions"], result["original_rust_groups"]), (11, 8))
                self.assertFalse(result["whole_pipeline_qualified_by_source_admission"])

    def test_actual_admission_refuses_a_late_unrelated_workflow_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.private_runtime(root, self.selected)
            ci.validate_original_wrapper(root, root)
            target = root / ci.ORIGINAL_WORKFLOW
            target.write_bytes(self.selected.replace(b"timeout-minutes: 15", b"timeout-minutes: 16", 1))
            with self.assertRaises(ValueError):
                ci.validate_original_wrapper(root, root)

    def test_actual_admission_still_refuses_changed_derivation_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.private_runtime(root, self.selected)
            target = root / ci.TRANSPORT_DERIVATION
            target.write_bytes(target.read_bytes() + b"\n# unreviewed reader change\n")
            with self.assertRaises(ValueError):
                ci.validate_original_wrapper(root, root)


if __name__ == "__main__":
    unittest.main()

"""Complete current/retained archive workflow inputs before the frozen inverse."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "hia_owner_control_workflow_prepare", ROOT / ".github/scripts/hia_native_prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class OwnerControlWorkflowInputs(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-owner-workflow-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.names = (prepare.OWNER_CONTROLS_WORKFLOW_RELATION, prepare.OWNER_CONTROLS_WORKFLOW)
        for name in self.names:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, path)
        self.current = (self.source / prepare.OWNER_CONTROLS_WORKFLOW).read_bytes()
        self.mapping = json.loads((self.source / prepare.OWNER_CONTROLS_WORKFLOW_RELATION).read_bytes())
        self.row = self.mapping["files"][prepare.OWNER_CONTROLS_WORKFLOW]
        self.previous = prepare.owner_controls_workflow_input(self.source, self.current)

    def restore(self):
        for name in self.names:
            path = self.source / name
            if path.is_symlink():
                path.unlink()
            path.write_bytes((ROOT / name).read_bytes())
            path.chmod(0o644)

    def invoke(self):
        return prepare.owner_controls_workflow_input(
            self.source, (self.source / prepare.OWNER_CONTROLS_WORKFLOW).read_bytes())

    def test_current_complete_forward_and_inverse_leave_actual_source_unchanged(self):
        before = prepare.snapshot(self.source)
        self.assertEqual({**prepare.pin(self.previous), "mode": 0o644}, self.row["historical_input"])
        replay = self.previous
        for edit in self.row["edits"]:
            replay = replay.replace(edit["historical"].encode(), edit["current"].encode())
        self.assertEqual(replay, self.current)
        self.assertEqual({**prepare.pin(replay), "mode": 0o644}, self.row["current"])
        self.assertEqual(self.invoke(), self.previous)
        self.assertEqual(prepare.snapshot(self.source), before)
        for key in ("original_test_bodies_changed", "original_job_and_process_limits_changed",
                    "current_product_qualified", "current_workflow_qualified",
                    "historical_pass_relabelled", "production_activated"):
            self.assertFalse(self.mapping[key])

    def test_complete_retained_workflow_has_the_same_original_preimage(self):
        path = self.source / prepare.OWNER_CONTROLS_WORKFLOW
        path.write_bytes(self.previous)
        self.assertEqual(self.invoke(), self.previous)
        self.assertEqual(path.read_bytes(), self.previous)

    def test_unknown_current_and_retained_bytes_are_refused(self):
        path = self.source / prepare.OWNER_CONTROLS_WORKFLOW
        for raw in (self.current, self.previous):
            with self.subTest(bytes=len(raw)):
                path.write_bytes(raw + b"\n")
                with self.assertRaisesRegex(ValueError, "workflow.*differs"):
                    self.invoke()

    def test_original_native_and_archive_job_budgets_cannot_change(self):
        path = self.source / prepare.OWNER_CONTROLS_WORKFLOW
        for before, after in ((b"timeout-minutes: 15", b"timeout-minutes: 16"),
                              (b"timeout-minutes: 5", b"timeout-minutes: 6")):
            self.assertIn(before, self.current)
            path.write_bytes(self.current.replace(before, after, 1))
            with self.subTest(budget=before):
                with self.assertRaisesRegex(ValueError, "workflow.*differs"):
                    self.invoke()

    def test_current_workflow_and_self_described_relation_cannot_change_together(self):
        path = self.source / prepare.OWNER_CONTROLS_WORKFLOW
        changed = self.current + b"# unreviewed workflow\n"
        path.write_bytes(changed)
        mapping = json.loads((self.source / prepare.OWNER_CONTROLS_WORKFLOW_RELATION).read_bytes())
        mapping["files"][prepare.OWNER_CONTROLS_WORKFLOW]["current"] = {
            **prepare.pin(changed), "mode": 0o644}
        (self.source / prepare.OWNER_CONTROLS_WORKFLOW_RELATION).write_text(json.dumps(mapping))
        with self.assertRaisesRegex(ValueError, "workflow relation differs"):
            self.invoke()

    def test_both_complete_input_modes_are_bound(self):
        for name in self.names:
            self.restore()
            (self.source / name).chmod(0o600)
            with self.subTest(path=name):
                with self.assertRaisesRegex(ValueError, "workflow.*differs"):
                    self.invoke()

    def test_both_missing_inputs_are_refused(self):
        for name in self.names:
            self.restore()
            (self.source / name).unlink()
            with self.subTest(path=name):
                with self.assertRaises((ValueError, OSError)):
                    self.invoke()

    def test_both_symbolic_links_are_refused(self):
        for index, name in enumerate(self.names):
            self.restore()
            path = self.source / name
            outside = self.base / ("outside-" + str(index))
            outside.write_bytes(path.read_bytes())
            path.unlink()
            path.symlink_to(outside)
            with self.subTest(path=name):
                with self.assertRaisesRegex(ValueError, "missing or redirected"):
                    self.invoke()

    def test_both_hard_links_are_refused(self):
        for index, name in enumerate(self.names):
            self.restore()
            alias = self.base / ("hard-link-" + str(index))
            os.link(self.source / name, alias)
            try:
                with self.subTest(path=name):
                    with self.assertRaisesRegex(ValueError, "single-link"):
                        self.invoke()
            finally:
                alias.unlink()

    def test_selector_argument_must_equal_the_actual_complete_file(self):
        with self.assertRaisesRegex(ValueError, "workflow differs before projection"):
            prepare.owner_controls_workflow_input(self.source, self.previous)

    def late_change(self, name, action):
        original = prepare._main_source_content
        count = 0
        def reading(root, selected):
            nonlocal count
            result = original(root, selected)
            count += 1
            if count == 2:
                path = self.source / name
                if action == "bytes":
                    raw = path.read_bytes()
                    path.write_bytes(raw[:-1] + b" ")
                elif action == "replace":
                    temporary = path.with_name(path.name + ".replacement")
                    temporary.write_bytes(path.read_bytes())
                    temporary.chmod(0o644)
                    temporary.replace(path)
                elif action == "parent":
                    (path.parent / "unreviewed-member").write_bytes(b"late member")
                else:
                    self.fail("unknown fixture action")
            return result
        with mock.patch.object(prepare, "_main_source_content", reading):
            with self.assertRaisesRegex(ValueError, "terminal complete readback"):
                self.invoke()
        self.assertGreaterEqual(count, 3)

    def test_both_terminal_reads_reject_same_length_changed_bytes(self):
        for name in self.names:
            self.restore()
            with self.subTest(path=name):
                self.late_change(name, "bytes")

    def test_both_terminal_reads_reject_identical_byte_inode_replacement(self):
        for name in self.names:
            self.restore()
            with self.subTest(path=name):
                self.late_change(name, "replace")

    def test_parent_directory_change_is_not_hidden_by_original_file_bytes(self):
        self.late_change(prepare.OWNER_CONTROLS_WORKFLOW_RELATION, "parent")


if __name__ == "__main__":
    unittest.main()

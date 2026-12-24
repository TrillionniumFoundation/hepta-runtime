"""Actual file and permission controls for retention-only CI evidence export."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

PATH = Path(__file__).with_name("export_ci_evidence.py")
SPEC = importlib.util.spec_from_file_location("_tested_ci_evidence_exporter", PATH)
E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E)

class ExportControls(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="hia-ci-export-controls-"))
        self.source = self.base / "source"
        self.source.mkdir(mode=0o700)
        self.output = self.base / "export"
        self.uid = os.getuid()
        self.gid = os.getgid()
        self.assertGreater(self.uid, 0, "controls run without root")
        self.assertGreater(self.gid, 0)
        self.original = self.source / "REPORT.json"
        self.original.write_bytes(b'{"tick":9223372036854775807,"status":"FAIL"}\n')
        self.original.chmod(0o600)

    def tearDown(self):
        for root, dirs, files in os.walk(self.base, followlinks=False):
            os.chmod(root, 0o700)
            for name in files:
                path = Path(root) / name
                if not path.is_symlink():
                    os.chmod(path, 0o600)
        shutil.rmtree(self.base)

    def run_export(self):
        return E.export_tree(self.source, self.output, self.uid, self.gid, self.uid,
            {"scope": "actual inert file controls; no CI or product claims"})

    def test_complete_bytes_permissions_and_original_identity(self):
        nested = self.source / "commands"
        nested.mkdir(mode=0o700)
        large = nested / "stdout.log"
        large.write_bytes(bytes(range(256)) * 300)
        large.chmod(0o600)
        before = E.original_inventory(self.source, self.uid)
        result = self.run_export()
        self.assertEqual(E.original_inventory(self.source, self.uid), before)
        report = json.loads(Path(result["path"]).read_bytes())
        self.assertEqual(report["file_count"], 2)
        self.assertFalse(report["original_inodes_chowned"])
        self.assertFalse(report["product_qualification_granted"])
        self.assertFalse(report["native_execution_started"])
        for row in report["files"]:
            old, new = row["original"], row["retained"]
            self.assertEqual(Path(old["path"]).read_bytes(), Path(new["path"]).read_bytes())
            self.assertNotEqual(os.stat(old["path"]).st_ino, os.stat(new["path"]).st_ino)
            self.assertEqual(stat.S_IMODE(os.stat(new["path"]).st_mode), 0o400)
            self.assertEqual(os.stat(new["path"]).st_uid, self.uid)
            self.assertEqual(tuple(old["physical"]), E.stamp(os.stat(old["path"])))
        for root, dirs, files in os.walk(self.output):
            self.assertEqual(stat.S_IMODE(os.stat(root).st_mode), 0o700 if Path(root) == self.output else 0o500)
        self.assertEqual((self.output / "evidence/REPORT.json").read_bytes(),
            b'{"tick":9223372036854775807,"status":"FAIL"}\n')

    def test_failed_product_report_is_only_retained(self):
        result = self.run_export()
        data = json.loads(Path(result["path"]).read_bytes())
        self.assertEqual(data["status"], "PASS")
        self.assertFalse(data["product_qualification_granted"])
        self.assertEqual(json.loads((self.output / "evidence/REPORT.json").read_bytes())["status"], "FAIL")

    def test_incomplete_fixture_can_be_retained_without_qualification(self):
        self.original.rename(self.source / "partial.log")
        data = json.loads(Path(self.run_export()["path"]).read_bytes())
        self.assertFalse(data["product_qualification_granted"])
        self.assertEqual(data["file_count"], 1)

    def test_root_uploader_rejected(self):
        with self.assertRaisesRegex(ValueError, "unprivileged"):
            E.export_tree(self.source, self.output, 0, 0, self.uid, {})
        self.assertFalse(self.output.exists())

    def test_existing_destination_rejected_without_changes(self):
        self.output.mkdir(mode=0o700)
        keep = self.output / "keep"
        keep.write_bytes(b"old")
        with self.assertRaisesRegex(ValueError, "fresh"):
            self.run_export()
        self.assertEqual(keep.read_bytes(), b"old")

    def test_output_inside_source_rejected(self):
        self.output = self.source / "export"
        with self.assertRaisesRegex(ValueError, "disjoint"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_output_contains_source_rejected(self):
        with self.assertRaisesRegex(ValueError, "disjoint"):
            E.export_tree(self.source, self.base, self.uid, self.gid, self.uid, {})

    def test_symlink_file_rejected(self):
        (self.source / "link").symlink_to(self.original)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_symlink_directory_rejected(self):
        outside = self.base / "outside"
        outside.mkdir(mode=0o700)
        (self.source / "linked-dir").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_symlink_ancestor_rejected(self):
        alias = self.base / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            E.absolute(str(alias / "REPORT.json"))

    def test_hardlink_rejected(self):
        os.link(self.original, self.source / "second")
        with self.assertRaisesRegex(ValueError, "singleton"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_fifo_rejected_without_open(self):
        os.mkfifo(self.source / "fifo", 0o600)
        with self.assertRaisesRegex(ValueError, "singleton"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_group_writable_original_rejected(self):
        self.original.chmod(0o620)
        with self.assertRaisesRegex(ValueError, "singleton"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_private_directory_rejected(self):
        (self.source / ".ssh").mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "private"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_private_key_content_never_copied(self):
        self.original.write_bytes(E.PRIVATE_MARKERS[0] + b"\nprivate\n")
        with self.assertRaisesRegex(ValueError, "private key"):
            self.run_export()
        self.assertFalse((self.output / "evidence/REPORT.json").exists())
        self.assertFalse((self.output / "EXPORT.json").exists())

    def test_same_bytes_new_inode_is_rejected(self):
        original_copy = E.copy_regular
        def replace_after_copy(source, target, physical, uid, gid):
            result = original_copy(source, target, physical, uid, gid)
            replacement = source.with_name("new-input")
            replacement.write_bytes(source.read_bytes())
            replacement.chmod(0o600)
            os.replace(replacement, source)
            return result
        with mock.patch.object(E, "copy_regular", side_effect=replace_after_copy):
            with self.assertRaisesRegex(ValueError, "physical identities changed"):
                self.run_export()
        self.assertFalse((self.output / "EXPORT.json").exists())

    def test_directory_member_added_during_copy_is_rejected(self):
        original_copy = E.copy_regular
        def add_after_copy(source, target, physical, uid, gid):
            result = original_copy(source, target, physical, uid, gid)
            extra = self.source / "late"
            extra.write_bytes(b"later")
            extra.chmod(0o600)
            return result
        with mock.patch.object(E, "copy_regular", side_effect=add_after_copy):
            with self.assertRaisesRegex(ValueError, "inventory"):
                self.run_export()
        self.assertFalse((self.output / "EXPORT.json").exists())

    def test_wrong_original_owner_rejected(self):
        with self.assertRaisesRegex(ValueError, "owner"):
            E.export_tree(self.source, self.output, self.uid, self.gid, self.uid + 1, {})
        self.assertFalse(self.output.exists())

    def test_bounded_single_file_rejected_before_publication(self):
        with mock.patch.object(E, "FILE_CAP", 1):
            with self.assertRaisesRegex(ValueError, "byte bound"):
                self.run_export()
        self.assertFalse(self.output.exists())

    def test_total_bound_rejected_before_publication(self):
        with mock.patch.object(E, "TOTAL_CAP", 1):
            with self.assertRaisesRegex(ValueError, "bounds"):
                self.run_export()
        self.assertFalse(self.output.exists())

    def test_empty_source_rejected(self):
        self.original.unlink()
        with self.assertRaisesRegex(ValueError, "no original"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_normal_nonroot_host_cannot_enter_ci_exporter(self):
        args = type("Args", (), {"source": str(self.source), "output": str(self.output), "token": "1-1"})()
        with self.assertRaisesRegex(ValueError, "CI root"):
            E.admit(args, {})
        self.assertFalse(self.output.exists())


    def test_postcopy_permission_failure_has_no_success_record(self):
        original_finish = E.finish_directory
        calls = 0
        def fail_once(path, uid, gid, mode=0o500):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("actual injected postcopy permission failure")
            return original_finish(path, uid, gid, mode)
        with mock.patch.object(E, "finish_directory", side_effect=fail_once):
            with self.assertRaisesRegex(OSError, "permission failure"):
                self.run_export()
        self.assertFalse((self.output / "EXPORT.json").exists())
        failed = json.loads((self.output / "FAILURE.json").read_bytes())
        self.assertEqual(failed["status"], "FAIL")
        self.assertTrue(failed["source_closure"]["original_inventory_unchanged"])
        self.assertTrue(failed["source_closure"]["copied_original_bytes_unchanged"])
        self.assertFalse(failed["final_success_record_published"])

    def test_postcopy_original_change_is_closed_and_retained_as_failure(self):
        original_finish = E.finish_directory
        changed = False
        def change_once(path, uid, gid, mode=0o500):
            nonlocal changed
            result = original_finish(path, uid, gid, mode)
            if not changed:
                changed = True
                self.original.write_bytes(b"changed after copying")
            return result
        with mock.patch.object(E, "finish_directory", side_effect=change_once):
            with self.assertRaisesRegex(ValueError, "closure failed"):
                self.run_export()
        self.assertFalse((self.output / "EXPORT.json").exists())
        failed = json.loads((self.output / "FAILURE.json").read_bytes())
        self.assertFalse(failed["source_closure"]["original_inventory_unchanged"])
        self.assertFalse(failed["source_closure"]["copied_original_bytes_unchanged"])

    def test_final_atomic_publication_failure_retains_source_closure(self):
        with mock.patch.object(E, "atomic_final", side_effect=OSError("final publication failed")):
            with self.assertRaisesRegex(OSError, "publication failed"):
                self.run_export()
        self.assertFalse((self.output / "EXPORT.json").exists())
        failed = json.loads((self.output / "FAILURE.json").read_bytes())
        self.assertEqual(failed["status"], "FAIL")
        self.assertEqual(failed["source_closure"]["errors"], [])
        self.assertFalse(failed["final_success_record_published"])

    def test_exporter_guard_change_prevents_success_publication(self):
        guard_path = self.base / "guard.py"
        guard_path.write_bytes(b"fixed source")
        guard = {"path": str(guard_path), "bytes": len(guard_path.read_bytes()),
            "sha256": E.sha(guard_path.read_bytes()), "physical": list(E.stamp(guard_path.stat()))}
        original_finish = E.finish_directory
        changed = False
        def change_once(path, uid, gid, mode=0o500):
            nonlocal changed
            result = original_finish(path, uid, gid, mode)
            if not changed:
                changed = True
                guard_path.write_bytes(b"changed source")
            return result
        with mock.patch.object(E, "finish_directory", side_effect=change_once):
            with self.assertRaisesRegex(ValueError, "closure failed"):
                E.export_tree(self.source, self.output, self.uid, self.gid, self.uid, {}, (guard,))
        self.assertFalse((self.output / "EXPORT.json").exists())
        failed = json.loads((self.output / "FAILURE.json").read_bytes())
        self.assertFalse(failed["source_closure"]["immutable_inputs_unchanged"])

    def test_atomic_success_leaves_no_staged_success_record(self):
        result = self.run_export()
        self.assertEqual(Path(result["path"]), self.output / "EXPORT.json")
        self.assertEqual(list(self.base.glob(".hia-evidence-export-*.pending")), [])
        self.assertEqual(json.loads(Path(result["path"]).read_bytes())["source_closure"]["errors"], [])
        self.assertFalse((self.output / "FAILURE.json").exists())

if __name__ == "__main__":
    unittest.main()

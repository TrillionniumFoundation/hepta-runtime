"""Refusal and observational-equivalence controls for the independent R8 seal probe.

Copyright (c) 2026 Muvon Un Limited.
"""
import gzip
import hashlib
import importlib.util
import io
import json
import marshal
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import zipfile

HERE = Path(__file__).resolve().parent
def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
restore = load("restore", "restore_hia_r8_seal_probe.py")
phase = load("phase", "profile_hia_r8_seal_entry.py")

class RestoreControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.deadline = time.monotonic() + 60
    def tearDown(self):
        self.tmp.cleanup()
    def tar(self, rows=None):
        rows = rows or [
            (".", tarfile.DIRTYPE, 0o700, b"", ""),
            ("empty", tarfile.DIRTYPE, 0o700, b"", ""),
            ("a", tarfile.REGTYPE, 0o400, b"exact original\n", ""),
            ("unicode-\u4e2d", tarfile.REGTYPE, 0o755, bytes(range(256)), ""),
        ]
        buffer, expected = io.BytesIO(), []
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, kind, mode, data, link in rows:
                item = tarfile.TarInfo(name)
                item.type, item.mode, item.size, item.linkname = kind, mode, len(data), link
                archive.addfile(item, io.BytesIO(data) if item.isfile() else None)
                row = {"index": len(expected), "member": name, "type_hex": kind.hex(), "mode": mode,
                       "size": len(data), "linkname": link, "directory": item.isdir(),
                       "regular": item.isfile(), "full_content_read": item.isfile(),
                       "sha256": hashlib.sha256(data).hexdigest()}
                expected.append(row)
        buffer.seek(0)
        return buffer, expected
    def run_tar(self, stream, rows):
        return restore.restore_tar(stream, rows, self.root / "output", self.deadline)
    def test_complete_regular_bytes_modes_unicode_empty_directory(self):
        stream, rows = self.tar()
        result = self.run_tar(stream, rows)
        self.assertEqual(result["members"], 4)
        self.assertEqual(result["skipped_members"], 0)
        self.assertEqual((self.root / "output/a").read_bytes(), b"exact original\n")
        self.assertEqual(stat.S_IMODE((self.root / "output/a").stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE((self.root / "output/unicode-\u4e2d").stat().st_mode), 0o755)
        self.assertEqual(list((self.root / "output/empty").iterdir()), [])
    def test_actual_unexpected_member_refuses(self):
        stream, rows = self.tar()
        with self.assertRaisesRegex(ValueError, "unrecorded"):
            self.run_tar(stream, rows[:-1])
    def test_actual_missing_member_refuses(self):
        stream, rows = self.tar()
        rows.append({**rows[-1], "index": 4, "member": "missing"})
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.run_tar(stream, rows)
    def test_actual_payload_change_refuses(self):
        stream, rows = self.tar()
        rows[2]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "content"):
            self.run_tar(stream, rows)
    def test_actual_mode_change_refuses(self):
        stream, rows = self.tar()
        rows[2]["mode"] = 0o600
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.run_tar(stream, rows)
    def test_actual_order_change_refuses(self):
        stream, rows = self.tar()
        rows[2], rows[3] = rows[3], rows[2]
        with self.assertRaisesRegex(ValueError, "ordered"):
            self.run_tar(stream, rows)
    def test_actual_duplicate_member_refuses(self):
        stream, rows = self.tar([("a", tarfile.REGTYPE, 0o600, b"x", ""),
                                 ("a", tarfile.REGTYPE, 0o600, b"x", "")])
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.run_tar(stream, rows)
    def test_actual_symlink_refuses_without_touching_target(self):
        outside = self.root / "outside"
        outside.write_bytes(b"unchanged")
        stream, rows = self.tar([("link", tarfile.SYMTYPE, 0o777, b"", str(outside))])
        with self.assertRaisesRegex(ValueError, "special"):
            self.run_tar(stream, rows)
        self.assertEqual(outside.read_bytes(), b"unchanged")
        self.assertFalse((self.root / "output/link").exists())
    def test_actual_hardlink_refuses(self):
        stream, rows = self.tar([("link", tarfile.LNKTYPE, 0o600, b"", "a")])
        with self.assertRaisesRegex(ValueError, "special"):
            self.run_tar(stream, rows)
    def test_actual_fifo_refuses_before_materialization(self):
        stream, rows = self.tar([("pipe", tarfile.FIFOTYPE, 0o600, b"", "")])
        with self.assertRaisesRegex(ValueError, "special"):
            self.run_tar(stream, rows)
        self.assertFalse((self.root / "output/pipe").exists())
    def test_actual_parent_traversal_refuses(self):
        stream, rows = self.tar([("../outside", tarfile.REGTYPE, 0o600, b"x", "")])
        with self.assertRaisesRegex(ValueError, "member"):
            self.run_tar(stream, rows)
        self.assertFalse((self.root / "outside").exists())
    def test_actual_absolute_path_refuses(self):
        stream, rows = self.tar([("/outside", tarfile.REGTYPE, 0o600, b"x", "")])
        with self.assertRaisesRegex(ValueError, "member"):
            self.run_tar(stream, rows)
    def test_existing_output_refuses(self):
        (self.root / "output").mkdir()
        stream, rows = self.tar()
        with self.assertRaisesRegex(ValueError, "create-only"):
            self.run_tar(stream, rows)
    def test_expired_restoration_cannot_write_members(self):
        stream, rows = self.tar()
        self.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(ValueError, "deadline"):
            self.run_tar(stream, rows)
        self.assertEqual(list((self.root / "output").iterdir()), [])
    def test_counted_entire_stream_and_limit(self):
        stream = restore.Counted(io.BytesIO(b"abc"), self.deadline, 3)
        self.assertEqual(stream.read(2), b"ab")
        self.assertEqual(stream.read(2), b"c")
        self.assertEqual(stream.read(2), b"")
        self.assertEqual(stream.pin(), restore.pin(b"abc"))
        with self.assertRaisesRegex(ValueError, "logical"):
            restore.Counted(io.BytesIO(b"abcd"), self.deadline, 3).read(4)
    def test_held_file_sha_and_single_link(self):
        path = self.root / "fixed"
        path.write_bytes(b"x")
        stream, stamp = restore.same_file(path, restore.pin(b"x"))
        self.assertEqual(stream.read(), b"x")
        stream.close()
        os.link(path, self.root / "alias")
        with self.assertRaisesRegex(ValueError, "single-link"):
            restore.same_file(path, restore.pin(b"x"))
    def test_held_file_symlink_refuses(self):
        path = self.root / "fixed"
        path.write_bytes(b"x")
        (self.root / "alias").symlink_to(path)
        with self.assertRaises(ValueError):
            restore.same_file(self.root / "alias", restore.pin(b"x"))
    def test_actual_zip_crc_error_not_hidden_by_transport_sha(self):
        path = self.root / "sample.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("a", b"unique-original-payload")
        raw = path.read_bytes().replace(b"unique-original-payload", b"broken-original-payload")
        path.write_bytes(raw)
        with self.assertRaises(zipfile.BadZipFile):
            restore.read_zip(path, restore.pin(raw), "toolchain", self.root, self.deadline)
    def test_actual_zip_symlink_refuses(self):
        path = self.root / "sample.zip"
        with zipfile.ZipFile(path, "w") as z:
            info = zipfile.ZipInfo("link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "outside")
        with self.assertRaisesRegex(ValueError, "symlink"):
            restore.read_zip(path, restore.pin(path.read_bytes()), "toolchain", self.root, self.deadline)
    def test_nested_upload_paths_bind_exact_inventory_bytes(self):
        path = self.root / "sample.zip"
        inv = gzip.compress(b"exact inventory\n", mtime=0)
        receipt = json.dumps({"original_head": restore.HEAD, "original_run": restore.RUN,
            "original_job": restore.JOB, "original_collector_status": "cancelled",
            "seal_presence": {"original-native-report.json": {"present": False},
                             "original-native.json": {"present": False}}}).encode()
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("hia-r5-collector-readback/reports/tar-members.jsonl.gz", inv)
            z.writestr("hia-r5-collector-readback/reports/collector-readback.json", receipt)
        with mock.patch.object(restore, "INVENTORY", restore.pin(inv)), mock.patch.object(restore, "RECEIPT", restore.pin(receipt)):
            result = restore.read_zip(path, restore.pin(path.read_bytes()), "inventory", self.root, self.deadline)
        self.assertEqual(len(result["members"]), 2)
        self.assertEqual((self.root / "tar-members.jsonl.gz").read_bytes(), inv)
    def test_two_inventory_basenames_refuse(self):
        path = self.root / "sample.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("one/tar-members.jsonl.gz", b"a")
            z.writestr("two/tar-members.jsonl.gz", b"a")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            restore.read_zip(path, restore.pin(path.read_bytes()), "inventory", self.root, self.deadline)
    def test_actual_parent_swap_cannot_write_into_outside_directory(self):
        owned, outside, moved = self.root / "owned", self.root / "outside", self.root / "moved"
        anchor = restore.make_directory(owned, exclusive=True)
        outside.mkdir(mode=0o751)
        original = restore.os.open
        swapped = False
        def opening(name, flags, *args, **kwargs):
            nonlocal swapped
            if name == "payload" and kwargs.get("dir_fd") is not None and not swapped:
                swapped = True
                owned.rename(moved)
                owned.symlink_to(outside, target_is_directory=True)
            return original(name, flags, *args, **kwargs)
        with mock.patch.object(restore.os, "open", opening), self.assertRaisesRegex(ValueError, "parent"):
            with restore.new_file(owned / "payload", anchor) as stream:
                stream.write(b"owned-only")
        self.assertTrue(swapped)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)
    def test_actual_directory_swap_cannot_chmod_outside(self):
        owned, outside, moved = self.root / "owned", self.root / "outside", self.root / "moved"
        anchor = restore.make_directory(owned, exclusive=True)
        outside.mkdir(mode=0o751)
        original = restore.os.fchmod
        swapped = False
        def change(fd, mode):
            nonlocal swapped
            if not swapped:
                swapped = True
                owned.rename(moved)
                owned.symlink_to(outside, target_is_directory=True)
            return original(fd, mode)
        with mock.patch.object(restore.os, "fchmod", change), self.assertRaisesRegex(ValueError, "replaced"):
            restore.chmod_directory(owned, 0o700, anchor)
        self.assertTrue(swapped)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)
    def test_actual_written_output_is_fully_read_again(self):
        stream, rows = self.tar()
        original = restore.verify_restored
        def corrupt(output, rows, anchor, deadline):
            path = output / "a"
            path.chmod(0o600)
            path.write_bytes(b"wrong original\n")
            path.chmod(0o400)
            return original(output, rows, anchor, deadline)
        with mock.patch.object(restore, "verify_restored", corrupt), self.assertRaisesRegex(ValueError, "restored"):
            self.run_tar(stream, rows)
    def test_actual_output_extra_file_refuses(self):
        stream, rows = self.tar()
        original = restore.verify_restored
        def add(output, rows, anchor, deadline):
            (output / "unrecorded").write_bytes(b"extra")
            return original(output, rows, anchor, deadline)
        with mock.patch.object(restore, "verify_restored", add), self.assertRaisesRegex(ValueError, "namespace"):
            self.run_tar(stream, rows)
    def test_download_writer_uses_held_create_only_file(self):
        owned = self.root / "owned"
        anchor = restore.make_directory(owned, exclusive=True)
        target = restore.DownloadTarget(owned / "archive.zip", anchor)
        with target.open("xb") as stream:
            stream.write(b"complete")
            stream.flush()
            os.fsync(stream.fileno())
        target.chmod(0o400)
        self.assertEqual((owned / "archive.zip").read_bytes(), b"complete")
        self.assertEqual(stat.S_IMODE((owned / "archive.zip").stat().st_mode), 0o400)
        with self.assertRaises(FileExistsError):
            with target.open("xb"):
                pass
    def test_duplicate_json_keys_refuse(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            restore.strict(b'{"id":1,"id":2}')
    def test_fixed_artifact_identity_and_run_refuse(self):
        expected = restore.ARTIFACTS[0]
        meta = {"id": expected["id"], "size_in_bytes": expected["bytes"],
                "digest": "sha256:" + expected["sha256"], "expired": False, "name": expected["name"],
                "workflow_run": {"id": expected["run"], "head_sha": expected["head"],
                                 "repository_id": 1400900949, "head_repository_id": 1400900949}}
        run = {"id": expected["run"], "head_sha": expected["head"], "run_attempt": 1,
               "repository": {"full_name": restore.REPO}, "status": "completed", "conclusion": "cancelled"}
        restore.verify_artifact(meta, run, expected)
        for field, value in (("run_attempt", 2), ("head_sha", "0" * 40), ("conclusion", "success")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                restore.verify_artifact(meta, {**run, field: value}, expected)

class PhaseControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        self.path = self.scripts / "compare_hia_runtime_rust.py"
    def tearDown(self):
        self.tmp.cleanup()
    def monitor(self, raw):
        self.path.write_text(raw)
        log = (self.root / "phase.jsonl").open("xb")
        observer = phase.Monitor(log, (self.root,), time.monotonic() + 60)
        observer.start()
        namespace = {"__file__": str(self.path)}
        try:
            exec(compile(raw, str(self.path), "exec"), namespace)
            return observer, log, namespace
        except BaseException:
            observer.close()
            log.close()
            raise
    def test_actual_local_monitor_preserves_code_object_results_and_arguments(self):
        raw = "def leaf(x):\n return x + 1\n\ndef outer(x):\n return leaf(x) * 2\n"
        observer, stream, ns = self.monitor(raw)
        original = ns["outer"].__code__
        before = marshal.dumps(original)
        try:
            self.assertEqual(ns["outer"](7), 16)
            self.assertIs(ns["outer"].__code__, original)
            self.assertEqual(marshal.dumps(original), before)
        finally:
            observer.close()
            stream.close()
        result = observer.report()
        self.assertEqual(sum(x["calls"] for x in result["totals"].values()), 2)
        self.assertEqual(result["open_calls"], {})
        self.assertIsNone(sys.monitoring.get_tool(phase.MONITOR_ID))
        self.assertEqual(self.path.read_text(), raw)
    def test_recompiled_equal_code_objects_both_receive_events(self):
        raw = "def leaf(x):\n return x + 1\n"
        observer, stream, first = self.monitor(raw)
        second = {"__file__": str(self.path)}
        try:
            exec(compile(raw, str(self.path), "exec"), second)
            self.assertIsNot(first["leaf"].__code__, second["leaf"].__code__)
            self.assertEqual(first["leaf"](4), 5)
            self.assertEqual(second["leaf"](9), 10)
        finally:
            observer.close()
            stream.close()
        self.assertEqual(len(observer.report()["registered"]), 2)
        self.assertEqual(sum(x["calls"] for x in observer.report()["totals"].values()), 2)
        self.assertEqual(observer.report()["open_calls"], {})
    def test_actual_exception_keeps_incomplete_call_and_original_exception(self):
        observer, stream, ns = self.monitor("def failed():\n raise ValueError('original')\n")
        try:
            with self.assertRaisesRegex(ValueError, "^original$"):
                ns["failed"]()
        finally:
            observer.close()
            stream.close()
        self.assertTrue(observer.report()["open_calls"])
        self.assertFalse(observer.report()["totals"])
    def test_generator_not_mislabelled_as_regular_return(self):
        raw = "def generated():\n yield 3\n"
        observer, stream, ns = self.monitor(raw)
        try:
            self.assertEqual(list(ns["generated"]()), [3])
        finally:
            observer.close()
            stream.close()
        self.assertEqual(observer.report()["registered"], [])
    def test_preexisting_monitor_owner_is_not_overwritten(self):
        sys.monitoring.use_tool_id(phase.MONITOR_ID, "existing-owner")
        try:
            with (self.root / "phase.jsonl").open("xb") as stream:
                observer = phase.Monitor(stream, (self.root,), time.monotonic() + 60)
                with self.assertRaisesRegex(ValueError, "already owned"):
                    observer.start()
                self.assertEqual(sys.monitoring.get_tool(phase.MONITOR_ID), "existing-owner")
        finally:
            sys.monitoring.free_tool_id(phase.MONITOR_ID)
    def test_same_expired_deadline_refuses_event_publication(self):
        with (self.root / "phase.jsonl").open("xb") as stream:
            observer = phase.Monitor(stream, (self.root,), time.monotonic() - 1)
            with self.assertRaisesRegex(ValueError, "deadline"):
                observer.emit({"event": "late"})
    def test_event_bound_refuses_extra_records(self):
        with (self.root / "phase.jsonl").open("xb") as stream:
            observer = phase.Monitor(stream, (self.root,), time.monotonic() + 60)
            with mock.patch.object(phase, "MAX_EVENTS", 1):
                observer.emit({"event": "first"})
                with self.assertRaisesRegex(ValueError, "bounded"):
                    observer.emit({"event": "second"})
    def test_actual_source_stat_change_detected_even_when_bytes_restored(self):
        self.path.write_bytes(b"x")
        before = phase.stamps(self.root, ["scripts/compare_hia_runtime_rust.py"])
        self.path.write_bytes(b"y")
        self.path.write_bytes(b"x")
        self.assertNotEqual(phase.stamps(self.root, ["scripts/compare_hia_runtime_rust.py"]), before)
    def test_loaded_code_uses_the_full_bytes_that_were_pinned(self):
        self.path.write_text("VALUE = 17\n")
        expected = phase.pin(self.path.read_bytes())
        original = Path.read_bytes
        changed = False
        def read(path):
            nonlocal changed
            raw = original(path)
            if path == self.path and not changed:
                changed = True
                path.write_text("raise RuntimeError('replacement must not execute')\n")
            return raw
        try:
            with mock.patch.object(Path, "read_bytes", read):
                actual = phase.load_exact(self.path, "private_same_bytes_control", expected)
            self.assertEqual(actual.VALUE, 17)
            self.assertTrue(changed)
        finally:
            self.path.write_text("VALUE = 17\n")
    def test_fixed_original_entry_arguments_have_full_identity(self):
        work = Path("/home/runner/work/hepta-runtime/hepta-runtime")
        temp = Path("/home/runner/work/_temp")
        argv = phase.arguments(work, temp, temp / "github-output")
        self.assertEqual(argv[0], str(work / "runtime/.github/scripts/hia_native_observer_pipeline.py"))
        self.assertEqual(argv[argv.index("--entry")+1], "original")
        self.assertIn("47239181793-1", argv)
        self.assertEqual(argv[argv.index("--shell-real-os-profile")+1], "hepta.runtime.shell-real-os-esrch.v1")
        self.assertEqual(argv.count("--shell-real-os-profile"), 1)
        self.assertEqual(argv[argv.index("--hepta")+1], str(work / "compiler"))
        self.assertEqual(argv[argv.index("--output")+1], str(temp / "hia-runtime-native"))

if __name__ == "__main__":
    unittest.main(verbosity=2)

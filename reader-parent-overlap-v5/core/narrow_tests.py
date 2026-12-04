"""Retain complete raw receipts for six actual parent/reader failure controls."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("overlap_boundary_source", ROOT / "test_parent_overlap.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)
m = original.m
EVIDENCE = Path(os.environ["HIA_OVERLAP_BOUNDARY_EVIDENCE"])


class RetainedFailureControls(original.ParentOverlapControls):
    def tearDown(self):
        try:
            selected = EVIDENCE / self._testMethodName
            selected.mkdir(mode=0o700)
            before = {}
            for path in sorted(self.root.rglob("*")):
                info = path.lstat()
                relative = path.relative_to(self.root).as_posix()
                if stat.S_ISDIR(info.st_mode):
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise AssertionError("unexpected nonregular control evidence")
                raw = m.read_regular(path, limit=64 << 20)
                self.assertEqual(m.identity(info), m.identity(path.lstat()))
                before[relative] = {"pin": m.pin(raw), "identity": list(m.identity(info))}
            archive = selected / "raw-control.zip"
            with archive.open("xb") as stream:
                with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as out:
                    for relative, row in before.items():
                        raw = m.read_regular(self.root / relative, limit=64 << 20)
                        self.assertEqual(m.pin(raw), row["pin"])
                        self.assertEqual(list(m.identity((self.root / relative).lstat())), row["identity"])
                        out.writestr(relative, raw)
                stream.flush()
                os.fsync(stream.fileno())
            members = {}
            with zipfile.ZipFile(archive) as incoming:
                self.assertEqual(incoming.namelist(), list(before))
                for info in incoming.infolist():
                    raw = incoming.read(info)
                    self.assertEqual(m.pin(raw), before[info.filename]["pin"])
                    members[info.filename] = {"pin": m.pin(raw), "crc32": info.CRC}
            report = {"test": self._testMethodName, "raw_archive": m.pin(archive.read_bytes()),
                      "original_owned_files": before, "complete_zip_members": members,
                      "remaining_actual_direct_children": sorted(m.descendants()),
                      "source_control_only": True, "original900_qualified": False}
            self.assertEqual(report["remaining_actual_direct_children"], [])
            with (selected / "readback.json").open("xb") as stream:
                stream.write(m.encoded(report)); stream.flush(); os.fsync(stream.fileno())
        finally:
            super().tearDown()


METHODS = (
    "test_child_exit_during_parent_exception_save_keeps_original_failure",
    "test_parent_failure_reaps_already_started_workers",
    "test_child_failure_inside_handled_parent_error_refuses_next_statement",
    "test_same_deadline_covers_parent_materialization_and_workers",
    "test_child_exit_during_terminal_encoding_keeps_latched_parent_error",
    "test_each_handler_restore_failure_keeps_parent_error_and_attempts_remaining_restores",
)
suite = unittest.TestSuite(RetainedFailureControls(name) for name in METHODS)
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)

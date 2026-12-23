"""Complete traversal controls on private fixture directories."""
import argparse
import errno
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).absolute().parent))
import live_input_common as common


class SourceWalkControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="declared-source-walk-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.raw = b"complete source fixture\n"
        (self.root / "source.py").write_bytes(self.raw)
        (self.root / "source.py").chmod(0o600)
        self.rows = [{"path": "source.py", "mode": "100644",
                      "blob": common.git_blob(self.raw), "bytes": len(self.raw)}]

    def snapshot(self):
        return common.source_snapshot(self.root, self.rows,
            common.git_tree(self.rows), time.monotonic() + 3)

    def test_complete_readable_nested_inventory_keeps_all_original_rows(self):
        (self.root / "nested").mkdir(mode=0o700)
        data = b"second complete source\n"
        (self.root / "nested/file.py").write_bytes(data)
        (self.root / "nested/file.py").chmod(0o600)
        self.rows.append({"path": "nested/file.py", "mode": "100644",
                          "blob": common.git_blob(data), "bytes": len(data)})
        self.rows.sort(key=lambda row: row["path"])
        observed = self.snapshot()
        self.assertEqual([{k: row[k] for k in ("path", "mode", "blob", "bytes")}
                          for row in observed], self.rows)
        self.assertEqual([row["sha256"] for row in observed],
                         [common.digest(data), common.digest(self.raw)])
        (self.root / "nested/untracked.py").write_bytes(b"extra source")
        with self.assertRaisesRegex(ValueError, "complete source file inventory differs"):
            self.snapshot()

    def test_real_unreadable_extra_directory_cannot_hide_untracked_source(self):
        blocked = self.root / "untracked"
        blocked.mkdir(mode=0o700)
        hidden = blocked / "hidden.py"
        hidden.write_bytes(b"untracked source must not disappear")
        before = common.pin(hidden.read_bytes())
        blocked.chmod(0)
        try:
            # A missing kernel denial is a failed precondition, never a skipped test.
            with self.assertRaises(PermissionError):
                with os.scandir(blocked) as scan:
                    list(scan)
            with self.assertRaises(PermissionError):
                self.snapshot()
        finally:
            blocked.chmod(0o700)
        self.assertEqual(common.pin(hidden.read_bytes()), before)
        self.assertEqual((self.root / "source.py").read_bytes(), self.raw)

    def test_scanner_failure_preserves_the_original_operating_system_error(self):
        blocked = self.root / "untracked"
        blocked.mkdir(mode=0o700)
        (blocked / "hidden.py").write_bytes(b"untracked")
        original = OSError(errno.EIO, "fixture scanner I/O failure", str(blocked))
        scandir = os.scandir
        visited = []
        def fail_one(path):
            if os.fspath(path) == str(blocked):
                visited.append(path)
                raise original
            return scandir(path)
        with mock.patch.object(os, "scandir", side_effect=fail_one):
            with self.assertRaises(OSError) as caught:
                self.snapshot()
        self.assertIs(caught.exception, original)
        self.assertEqual(len(visited), 1)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(SourceWalkControls))
    report = {"schema": "hepta.declared-live.complete-source-walk-controls.v1",
        "passed": result.wasSuccessful() and not result.skipped, "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "skips": len(result.skipped),
        "private_files_only": True, "runtime_executed": False, "native_executed": False,
        "live_qualified": False}
    common.write_new(args.output, common.wire(report), 0o600)
    print(common.wire(report).decode(), end="")
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()

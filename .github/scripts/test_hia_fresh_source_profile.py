"""Finite source-loader refusals; no complete-source timing or native build."""
from pathlib import Path
import hashlib
import os
import py_compile
import tempfile
import types
import unittest

PATH = Path(__file__).absolute().with_name("profile_hia_fresh_source_snapshot.py")
subject = types.ModuleType("fresh_source_profile_controls")
subject.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), subject.__dict__)


class CapturedSourceControls(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory(prefix="hia-source-profile-controls-")
        self.root = Path(self.holder.name).resolve()
        self.path = self.root / "observer.py"
        self.raw = b"answer = 42\n" + b"#" * 96 + b"\n"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o644)
        self.pin = (len(self.raw), hashlib.sha256(self.raw).hexdigest())

    def tearDown(self):
        self.holder.cleanup()

    def test_valid_timestamp_pyc_is_not_executed(self):
        initial = self.path.stat()
        evil = b"raise RuntimeError('foreign bytecode executed')\n"
        evil += b"#" * (len(self.raw) - len(evil) - 1) + b"\n"
        self.path.write_bytes(evil)
        os.utime(self.path, ns=(initial.st_atime_ns, initial.st_mtime_ns))
        py_compile.compile(str(self.path), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
        self.path.write_bytes(self.raw)
        os.utime(self.path, ns=(initial.st_atime_ns, initial.st_mtime_ns))
        value, _ = subject.captured(self.path, self.pin, "actual_source")
        self.assertEqual(value.answer, 42)

    def test_wrong_full_source_is_refused_before_execution(self):
        marker = self.root / "effect"
        raw = ("open(%r, 'w').write('executed')\n" % str(marker)).encode()
        self.path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "whole executable"):
            subject.captured(self.path, self.pin, "wrong_source")
        self.assertFalse(marker.exists())

    def test_valid_bytes_wrong_mode_and_symlink_are_refused(self):
        self.path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "mode differs"):
            subject.captured(self.path, self.pin, "wrong_mode")
        self.path.chmod(0o644)
        link = self.root / "linked.py"
        link.symlink_to(self.path.name)
        with self.assertRaisesRegex(ValueError, "ordinary source"):
            subject.captured(link, self.pin, "linked_source")

    def test_terminal_same_bytes_replacement_is_refused(self):
        _, before = subject.captured(self.path, self.pin, "original")
        replacement = self.root / "replacement"
        replacement.write_bytes(self.raw)
        replacement.chmod(0o644)
        os.utime(replacement, ns=(self.path.stat().st_atime_ns, self.path.stat().st_mtime_ns))
        replacement.replace(self.path)
        with self.assertRaisesRegex(ValueError, "observer source changed"):
            subject.recheck([(self.path, before)])


if __name__ == "__main__":
    unittest.main(verbosity=2)

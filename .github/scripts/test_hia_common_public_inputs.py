"""Finite wheel and filesystem controls; no transport or product qualification."""
from pathlib import Path
import hashlib
import os
import tempfile
import types
import unittest
import warnings
import zipfile
from unittest import mock

SOURCE = Path(__file__).with_name("hia_common_public_inputs.py")
M = types.ModuleType("exact_public_input_controls")
M.__file__ = str(SOURCE)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), M.__dict__)
META = b"Metadata-Version: 2.1\nName: setuptools\nVersion: 78.1.1\n\n"


class WheelControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "setuptools-78.1.1-py3-none-any.whl"

    def tearDown(self):
        self.tmp.cleanup()

    def wheel(self, members):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.path, "w", compression=zipfile.ZIP_STORED) as z:
                for name, raw in members:
                    z.writestr(name, raw)
        return self.path

    def test_nested_vendor_metadata_does_not_own_the_wheel(self):
        self.wheel([
            ("setuptools-78.1.1.dist-info/METADATA", META),
            ("setuptools/_vendor/packaging-24.2.dist-info/METADATA",
             b"Name: packaging\nVersion: 24.2\n\n"),
            ("setuptools/_vendor/wheel-0.43.0.dist-info/METADATA",
             b"Name: wheel\nVersion: 0.43.0\n\n"),
        ])
        name, row = M.wheel_record(self.path)
        self.assertEqual((name, row["version"]), ("setuptools", "78.1.1"))
        self.assertEqual(row["root_metadata"], "setuptools-78.1.1.dist-info/METADATA")
        self.assertEqual(row["sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(row["bytes"], self.path.stat().st_size)

    def test_missing_root_metadata_is_refused(self):
        self.wheel([("setuptools/_vendor/a.dist-info/METADATA", META)])
        with self.assertRaisesRegex(ValueError, "one root"):
            M.wheel_record(self.path)

    def test_two_root_metadata_records_are_refused(self):
        self.wheel([("setuptools-78.1.1.dist-info/METADATA", META),
                    ("other-1.dist-info/METADATA", META)])
        with self.assertRaisesRegex(ValueError, "one root"):
            M.wheel_record(self.path)

    def test_duplicate_exact_root_member_is_refused(self):
        self.wheel([("setuptools-78.1.1.dist-info/METADATA", META)] * 2)
        with self.assertRaisesRegex(ValueError, "one root"):
            M.wheel_record(self.path)

    def test_duplicate_or_missing_identity_headers_are_refused(self):
        for raw in (META.replace(b"Name: setuptools", b"Name: setuptools\nName: other"),
                    META.replace(b"Version: 78.1.1\n", b""),
                    META.replace(b"Name: setuptools", b"Name: ")):
            with self.subTest(raw=raw):
                self.wheel([("setuptools-78.1.1.dist-info/METADATA", raw)])
                with self.assertRaisesRegex(ValueError, "nonempty"):
                    M.wheel_record(self.path)

    def test_corrupt_vendor_bytes_remain_refused(self):
        marker = b"UNIQUE_COMPLETE_VENDOR_BYTES_TO_CORRUPT"
        self.wheel([("setuptools-78.1.1.dist-info/METADATA", META),
                    ("setuptools/_vendor/anything.bin", marker)])
        raw = self.path.read_bytes()
        self.assertEqual(raw.count(marker), 1)
        self.path.write_bytes(raw.replace(marker, b"X" + marker[1:]))
        with self.assertRaises(zipfile.BadZipFile):
            M.wheel_record(self.path)

    def test_corrupt_root_metadata_remains_refused(self):
        self.wheel([("setuptools-78.1.1.dist-info/METADATA", META)])
        raw = self.path.read_bytes()
        self.assertEqual(raw.count(META), 1)
        self.path.write_bytes(raw.replace(META, b"X" + META[1:]))
        with self.assertRaises(zipfile.BadZipFile):
            M.wheel_record(self.path)

    def test_valid_archive_replacement_after_read_is_refused(self):
        self.wheel([("setuptools-78.1.1.dist-info/METADATA", META)])
        original = M.identity
        calls = []
        def changed(path, **kw):
            if calls:
                with path.open("ab") as stream:
                    stream.write(b"valid ZIP trailing bytes are still changed bytes")
            calls.append(1)
            return original(path, **kw)
        with mock.patch.object(M, "identity", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "wheel changed"):
                M.wheel_record(self.path)
        self.assertEqual(len(calls), 2)


class FilesystemControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "ordinary"
        self.path.write_bytes(b"complete original bytes")

    def tearDown(self):
        self.tmp.cleanup()

    def test_original_complete_bytes_and_git_blob(self):
        row = M.identity(self.path, git_blob=True)
        raw = self.path.read_bytes()
        self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(row["git_blob"],
                         hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

    def test_symlink_refusal(self):
        link = self.root / "link"
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            M.identity(link)

    def test_hardlink_refusal(self):
        os.link(self.path, self.root / "alias")
        with self.assertRaisesRegex(ValueError, "unaliased"):
            M.identity(self.path)

    def test_complete_name_inventory(self):
        self.assertEqual(M.snapshot(self.root)["directories"]["."]["names"], ["ordinary"])

    def test_directory_link_refusal(self):
        (self.root / "alias").symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "directory link"):
            M.snapshot(self.root)

    def test_mode_drift_remains_visible(self):
        before = M.snapshot(self.root)
        self.path.chmod(0o400)
        self.assertNotEqual(M.snapshot(self.root), before)

    def test_new_file_remains_visible(self):
        before = M.snapshot(self.root)
        (self.root / "new").write_bytes(b"new")
        self.assertNotEqual(M.snapshot(self.root), before)

    def test_path_replacement_remains_visible(self):
        before = M.snapshot(self.root)
        replacement = self.root / "replacement"
        replacement.write_bytes(self.path.read_bytes())
        replacement.chmod(self.path.stat().st_mode & 0o777)
        replacement.replace(self.path)
        self.assertNotEqual(M.snapshot(self.root), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)

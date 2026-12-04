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



class SourceSnapshotControls(unittest.TestCase):
    """Small real files, explicitly not Git/source or product qualification."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.sources = {}
        for label, (_, commit, tree) in M.SOURCES.items():
            folder = self.root / label
            folder.mkdir()
            path = folder / "source.py"
            path.write_bytes(b"complete tracked source bytes")
            path.chmod(0o644)
            self.sources[label] = {"commit": commit, "tree": tree,
                "tracked": {"source.py": M.identity(path, git_blob=True)}}
        self.path = self.root / "runtime/source.py"

    def tearDown(self):
        self.tmp.cleanup()

    def test_complete_captured_files_join_actual_snapshot(self):
        self.assertEqual(M.bind_source_snapshot(self.sources, M.snapshot(self.root)), 2)

    def test_missing_captured_source_is_refused(self):
        self.path.unlink()
        with self.assertRaisesRegex(ValueError, "missing from payload"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_changed_complete_bytes_are_refused(self):
        self.path.write_bytes(b"complete altered source bytes")
        with self.assertRaisesRegex(ValueError, "changed between"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_same_bytes_replacement_is_refused(self):
        replacement = self.root / "replacement"
        replacement.write_bytes(self.path.read_bytes())
        replacement.chmod(0o644)
        replacement.replace(self.path)
        with self.assertRaisesRegex(ValueError, "changed between"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_mode_change_is_refused(self):
        self.path.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "changed between"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_bytes_restored_after_write_are_still_refused(self):
        original = self.path.read_bytes()
        self.path.write_bytes(b"temporary distinct bytes")
        self.path.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "changed between"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_wrong_source_tuple_is_refused(self):
        self.sources["runtime"]["commit"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "tuple"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_source_label_change_is_refused(self):
        self.sources["other"] = self.sources.pop("hepta")
        with self.assertRaisesRegex(ValueError, "labels"):
            M.bind_source_snapshot(self.sources, M.snapshot(self.root))

    def test_exact_integer_physical_fields_cannot_be_rounded(self):
        before = M.snapshot(self.root)
        before["files"]["runtime/source.py"]["physical"][-1] += 1
        with self.assertRaisesRegex(ValueError, "changed between"):
            M.bind_source_snapshot(self.sources, before)

if __name__ == "__main__":
    unittest.main(verbosity=2)

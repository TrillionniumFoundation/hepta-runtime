"""Refuse changes to the complete, explicitly selected original public71 source."""
from pathlib import Path
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import hia_native_batch_public_source as source


class Public71SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="hia-public71-source-")
        cls.output = Path(cls.temporary.name)
        cls.view = source.materialize(cls.output)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_complete_original_bytes_modes_and_git_blobs(self):
        custody = source.receipt()
        self.assertEqual(custody["source_count"], 1252)
        self.assertEqual(custody["source_bytes"], 35931386)
        self.assertEqual(custody["original_commit"], source.COMMIT)
        self.assertTrue(custody["complete_source_and_git_blob_bytes_verified"])
        self.assertFalse(custody["current_public271_qualified"])
        self.assertFalse(custody["original_public58_replaced"])
        self.assertFalse(custody["whole_runtime_replaced"])
        self.assertEqual(source.verify_materialized(self.view), custody)
        self.assertEqual(source.materialize(self.output), self.view)

    def test_complete_physical_byte_change_is_refused(self):
        path = self.view / "native/runtime_mcp.hepta"
        original = path.read_bytes()
        try:
            path.write_bytes(original + b"\0")
            with self.assertRaises(ValueError):
                source.verify_materialized(self.view)
            with self.assertRaises(ValueError):
                source.materialize(self.output)
        finally:
            path.write_bytes(original)
        source.verify_materialized(self.view)

    def test_physical_mode_change_is_refused(self):
        path = self.view / "native/runtime_mcp.hepta"
        original = path.stat().st_mode & 0o777
        try:
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "mode differs"):
                source.verify_materialized(self.view)
        finally:
            path.chmod(original)

    def test_file_symlink_is_refused_without_reading_alias(self):
        path = self.view / "native/runtime_mcp.hepta"
        saved = self.output / "saved-native-source"
        path.rename(saved)
        try:
            path.symlink_to(saved)
            with self.assertRaisesRegex(ValueError, "redirected source file"):
                source.verify_materialized(self.view)
        finally:
            path.unlink()
            saved.rename(path)

    def test_hardlink_alias_is_refused(self):
        path = self.view / "native/runtime_mcp.hepta"
        alias = self.output / "hardlink-alias"
        os.link(path, alias)
        try:
            with self.assertRaisesRegex(ValueError, "singly owned"):
                source.verify_materialized(self.view)
        finally:
            alias.unlink()

    def test_unknown_physical_source_is_refused(self):
        extra = self.view / "unregistered-source"
        extra.write_bytes(b"not in the complete source domain")
        try:
            with self.assertRaisesRegex(ValueError, "unknown physical source"):
                source.verify_materialized(self.view)
        finally:
            extra.unlink()

    def test_unknown_physical_directory_is_refused(self):
        extra = self.view / "unregistered-directory"
        extra.mkdir()
        try:
            with self.assertRaisesRegex(ValueError, "physical source inventory"):
                source.verify_materialized(self.view)
        finally:
            extra.rmdir()

    def fixture_copy(self, name):
        root = self.output / name
        shutil.copytree(ROOT / source.RELATIVE, root / source.RELATIVE)
        return root

    def test_full_archive_bytes_and_mode_are_fixed(self):
        root = self.fixture_copy("changed-archive")
        archive = root / source.RELATIVE / "source.tar.gz"
        original = archive.read_bytes()
        changed = bytearray(original)
        changed[len(changed) // 2] ^= 1
        archive.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "source archive changed"):
            source.receipt(root)
        archive.write_bytes(original)
        archive.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "mode differs"):
            source.receipt(root)

    def test_resigned_manifest_cannot_replace_original_endpoint(self):
        root = self.fixture_copy("changed-manifest")
        manifest = root / source.RELATIVE / "SOURCE.json"
        value = json.loads(manifest.read_bytes())
        value["original_commit"] = "0" * 40
        manifest.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
        with self.assertRaisesRegex(ValueError, "fixed source inventory changed"):
            source.receipt(root)

    def test_output_parent_redirection_is_refused(self):
        outside = self.output / "outside"
        outside.mkdir()
        alias = self.output / "output-alias"
        alias.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "redirected directory"):
            source.materialize(alias)
        self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()

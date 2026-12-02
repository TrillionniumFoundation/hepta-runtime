#!/usr/bin/env python3
"""Exercise current Git owner custody without installing any Debian package."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("original_binutils_controls", HERE / "test_hia_native_binutils_custody.py")
original = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(original)
custody = original.custody


class CurrentSourceCustodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original.PackageCustodyTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        original.PackageCustodyTests.tearDownClass()

    def setUp(self):
        self.fixture = original.PackageCustodyTests("test_complete_real_debian_package_and_three_tool_payloads")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.source = Path(self.fixture.temp.name) / "source"
        owner = self.source / custody.SELF
        owner.parent.mkdir(parents=True)
        shutil.copyfile(HERE / "hia_native_binutils_custody.py", owner)
        owner.chmod(0o644)
        self.git("init", "--quiet")
        self.git("add", custody.SELF)
        self.git("commit", "--quiet", "-m", "Complete package-owner source fixture")
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        self.source_pin = custody.source_identity(self.source, self.head)
        self.owner_path = self.root / custody.SOURCE_OWNER
        self.owner_path.write_bytes(original.encode(self.source_pin))
        self.owner_path.chmod(0o644)
        self.capture = copy.deepcopy(self.fixture.capture)
        self.capture["source_head"] = self.head
        self.capture["files"][custody.SOURCE_OWNER] = original.pin(self.owner_path)
        self.reseal()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.source), "-c", "user.name=Fixture",
             "-c", "user.email=fixture@example.invalid", *args],
            stderr=subprocess.PIPE)

    def reseal(self):
        (self.root / "capture.json").write_bytes(original.encode(self.capture))
        files = custody.inventory(self.root)
        files.pop("transport.json", None)
        seal = {"schema": custody.SCHEMA + ".transport", "source_head": self.head,
                "invocation": original.INVOCATION, "prepared_sha256": original.PREPARED,
                "files": files}
        raw = original.encode(seal)
        (self.root / "transport.json").write_bytes(raw)
        self.expected = hashlib.sha256(raw).hexdigest()

    def verify(self, **overrides):
        args = dict(root=self.root, source_head=self.head, invocation=original.INVOCATION,
                    expected_sha256=self.expected, prepared_sha256=original.PREPARED,
                    source=self.source)
        args.update(overrides)
        return custody.verify(**args)

    def test_actual_current_git_owner_and_complete_package_payloads(self):
        result = self.verify()
        self.assertEqual(result["tools"], self.fixture.tools)
        self.assertEqual(result["files"][custody.SOURCE_OWNER], original.pin(self.owner_path))
        self.assertFalse(result["historical_evidence_requalified"])

    def test_owner_bytes_changed_with_equal_size_are_refused(self):
        owner = self.source / custody.SELF
        raw = owner.read_bytes()
        owner.write_bytes(raw.replace(b"Keep one exact", b"Keep two exact", 1))
        self.assertEqual(len(owner.read_bytes()), len(raw))
        with self.assertRaisesRegex(ValueError, "executing package owner"):
            self.verify()

    def test_owner_mode_different_from_current_git_is_refused(self):
        (self.source / custody.SELF).chmod(0o755)
        with self.assertRaisesRegex(ValueError, "Git bytes or mode"):
            self.verify()

    def test_actual_head_change_with_identical_owner_cannot_inherit_capture(self):
        self.git("commit", "--quiet", "--allow-empty", "-m", "Distinct current source")
        with self.assertRaisesRegex(ValueError, "source head or tree"):
            self.verify()

    def test_coherent_artifact_relabel_does_not_replace_current_owner(self):
        changed = copy.deepcopy(self.source_pin)
        changed["owner"]["sha256"] = "0" * 64
        self.owner_path.write_bytes(original.encode(changed))
        self.capture["files"][custody.SOURCE_OWNER] = original.pin(self.owner_path)
        self.reseal()
        with self.assertRaisesRegex(ValueError, "source binding"):
            self.verify()

    def test_coherent_artifact_tree_relabel_is_refused(self):
        changed = copy.deepcopy(self.source_pin)
        changed["tree"] = "0" * 40
        self.owner_path.write_bytes(original.encode(changed))
        self.capture["files"][custody.SOURCE_OWNER] = original.pin(self.owner_path)
        self.reseal()
        with self.assertRaisesRegex(ValueError, "source binding"):
            self.verify()

    def test_missing_source_owner_is_not_optional_for_current_entry(self):
        self.owner_path.unlink()
        del self.capture["files"][custody.SOURCE_OWNER]
        self.reseal()
        with self.assertRaises((ValueError, OSError)):
            self.verify()

    def test_source_owner_cannot_be_ignored_by_legacy_protocol(self):
        with self.assertRaisesRegex(ValueError, "complete binutils input"):
            self.verify(source=None)

    def test_source_parent_symlink_cannot_redirect_owner(self):
        moved = self.source.with_name("moved-source")
        self.source.rename(moved)
        self.source.symlink_to(moved, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.verify()

    def test_active_command_requires_explicit_current_source(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(HERE / "hia_native_binutils_custody.py"),
             "verify", "--artifact", str(self.root), "--source-head", self.head,
             "--invocation", original.INVOCATION, "--prepared-sha256", original.PREPARED,
             "--expected-sha256", self.expected],
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--source", result.stderr)


if __name__ == "__main__":
    unittest.main()

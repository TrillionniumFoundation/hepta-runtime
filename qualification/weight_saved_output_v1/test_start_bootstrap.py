# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bootstrap file/identity controls. No bridge, model or native execution."""
from pathlib import Path
import hashlib
import os
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src/mcp/weight_saved_output/start_bootstrap_v1.py"
ENTRY = ROOT / "qualification/weight_saved_output_v1/bridge_once.py"
MODULE = types.ModuleType("saved_output_bootstrap_test_subject")
MODULE.__file__ = str(SOURCE)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), MODULE.__dict__)


class BootstrapControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="saved-output-start-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.raw = ENTRY.read_bytes()
        self.assertEqual(len(self.raw), MODULE.BRIDGE_BYTES)
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), MODULE.BRIDGE_SHA256)
        self.entry = self.root / "bridge_once.py"
        self.entry.write_bytes(self.raw)

    def test_exact_source_bytes_can_be_read_without_executing(self):
        raw, identity = MODULE.read_entry(self.entry)
        self.assertEqual(raw, self.raw)
        self.assertEqual(identity, MODULE.identity(self.entry.stat()))

    def test_same_length_changed_source_is_rejected(self):
        changed = bytearray(self.raw)
        changed[0] ^= 1
        self.entry.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA"):
            MODULE.read_entry(self.entry)

    def test_wrong_size_is_rejected(self):
        self.entry.write_bytes(self.raw + b"\n")
        with self.assertRaisesRegex(ValueError, "BOOTSTRAP_FILE"):
            MODULE.read_entry(self.entry)

    def test_symlink_file_and_symlink_ancestor_are_rejected(self):
        alias = self.root / "alias.py"
        alias.symlink_to(self.entry)
        with self.assertRaises(ValueError):
            MODULE.read_entry(alias)
        directory = self.root / "alias-directory"
        directory.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            MODULE.read_entry(directory / self.entry.name)

    def test_hardlinked_source_is_rejected(self):
        os.link(self.entry, self.root / "hardlink.py")
        with self.assertRaisesRegex(ValueError, "BOOTSTRAP_FILE"):
            MODULE.read_entry(self.entry)

    def test_named_file_change_during_read_is_rejected(self):
        original_read = os.read
        changed = False

        def mutate_after_read(fd, count):
            nonlocal changed
            value = original_read(fd, count)
            if value and not changed:
                changed = True
                replacement = self.root / "replacement.py"
                replacement.write_bytes(self.raw)
                os.replace(replacement, self.entry)
            return value

        with mock.patch.object(MODULE.os, "read", side_effect=mutate_after_read):
            with self.assertRaisesRegex(ValueError, "STABLE_READ"):
                MODULE.read_entry(self.entry)

    def test_cache_policy_requires_startup_flags_and_absent_exact_prefix(self):
        prefix = self.root / MODULE.CACHE_NAME
        flags = types.SimpleNamespace(isolated=1, no_site=1, dont_write_bytecode=1)
        with mock.patch.object(MODULE.sys, "flags", flags):
            with mock.patch.object(MODULE.sys, "pycache_prefix", str(prefix)):
                MODULE.cache_absent(self.root)
                prefix.symlink_to(self.root / "absent-target")
                with self.assertRaisesRegex(ValueError, "CACHE_EXISTS"):
                    MODULE.cache_absent(self.root)
                prefix.unlink()
            with mock.patch.object(MODULE.sys, "pycache_prefix", None):
                with self.assertRaisesRegex(ValueError, "CACHE_PREFIX"):
                    MODULE.cache_absent(self.root)
        with mock.patch.object(MODULE.sys, "flags", types.SimpleNamespace(
                isolated=0, no_site=1, dont_write_bytecode=1)):
            with self.assertRaisesRegex(ValueError, "PYTHON_FLAGS"):
                MODULE.cache_absent(self.root)


if __name__ == "__main__":
    unittest.main()

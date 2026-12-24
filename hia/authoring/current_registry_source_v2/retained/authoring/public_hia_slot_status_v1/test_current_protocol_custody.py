#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual source-custody controls; no native images or target entries are loaded."""
from __future__ import annotations
import hashlib
from pathlib import Path
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent

def local_module(name, filename):
    module = types.ModuleType(name)
    path = HERE / filename
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module

executor = local_module("_protocol_custody_test_executor", "current_protocol_executor.py")
qualifier = local_module("_protocol_custody_test_qualifier", "qualify_current_protocol.py")

class CapturedSourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "selected.py"
        self.name = "_protocol_custody_case_" + self._testMethodName

    def tearDown(self):
        sys.modules.pop(self.name, None)
        self.tmp.cleanup()

    def capture(self, source):
        self.path.write_bytes(source)
        return qualifier.read_initial(self.path, 65536)

    def test_path_replacement_never_executes_replacement(self):
        original = b"VALUE = 17\n"
        raw, identity = self.capture(original)
        marker = self.root / "replacement-executed"
        replacement = self.root / "replacement.py"
        replacement.write_text("from pathlib import Path\nPath(" + repr(str(marker)) +
                               ").write_text('executed')\nVALUE = 99\n")
        replacement.replace(self.path)
        module = executor.imported(self.name, self.path, raw)
        self.assertEqual(module.VALUE, 17)
        self.assertFalse(marker.exists())
        self.assertEqual(hashlib.sha256(raw).digest(), hashlib.sha256(original).digest())
        with self.assertRaisesRegex(ValueError, "grew past its bound|source required|custody changed"):
            qualifier.recheck_initial([(self.path, raw, identity)])

    def test_removed_path_still_executes_only_captured_bytes(self):
        raw, identity = self.capture(b"VALUE = 23\n")
        self.path.unlink()
        module = executor.imported(self.name, self.path, raw)
        self.assertEqual(module.VALUE, 23)
        with self.assertRaises(FileNotFoundError):
            qualifier.recheck_initial([(self.path, raw, identity)])

    def test_dataclass_and_source_name_keep_normal_module_identity(self):
        raw, identity = self.capture(
            b"from __future__ import annotations\n"
            b"from dataclasses import dataclass\n"
            b"@dataclass\nclass Record:\n    value: int\n")
        module = executor.imported(self.name, self.path, raw)
        self.assertIs(sys.modules[self.name], module)
        self.assertEqual(module.Record(31).value, 31)
        self.assertEqual(module.Record.__module__, self.name)
        self.assertEqual(module.__file__, str(self.path))
        qualifier.recheck_initial([(self.path, raw, identity)])

    def test_failed_source_does_not_leave_half_initialized_module(self):
        raw, _identity = self.capture(b"VALUE = 17\nraise RuntimeError('retained failure')\n")
        with self.assertRaisesRegex(RuntimeError, "retained failure"):
            executor.imported(self.name, self.path, raw)
        self.assertNotIn(self.name, sys.modules)

    def test_reusing_module_name_cannot_replace_an_admitted_module(self):
        raw, _identity = self.capture(b"VALUE = 17\n")
        module = executor.imported(self.name, self.path, raw)
        with self.assertRaisesRegex(ValueError, "fresh private module"):
            executor.imported(self.name, self.path, b"VALUE = 99\n")
        self.assertIs(sys.modules[self.name], module)
        self.assertEqual(module.VALUE, 17)

if __name__ == "__main__":
    unittest.main(verbosity=2)

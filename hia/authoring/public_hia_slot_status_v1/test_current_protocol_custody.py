#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual source-custody controls; no native images or target entries are loaded."""
from __future__ import annotations
import hashlib
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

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


class ExplicitSelectionTests(unittest.TestCase):
    def arguments(self):
        args = []
        for name in ("compiler-root", "baseline", "generations", "drivers", "runtime",
                     "source-selection", "components", "packer", "output"):
            args.extend(("--" + name, "/explicit/" + name))
        for index, name in enumerate(("components-sha256", "packer-report-sha256",
                "baseline-report-sha256", "generations-report-sha256", "source-selection-sha256"), 1):
            args.extend(("--" + name, str(index) * 64))
        args.extend(("--compiler-commit", "a" * 40))
        return args

    def test_independent_current_lineage_is_explicit(self):
        selected = qualifier.parse_args(self.arguments())
        self.assertEqual(selected.baseline_report_sha256, "3" * 64)
        self.assertEqual(selected.generations_report_sha256, "4" * 64)
        self.assertEqual(selected.source_selection_sha256, "5" * 64)
        self.assertEqual(selected.compiler_commit, "a" * 40)

    def test_no_silent_historical_lineage_fallback(self):
        for flag in ("--baseline-report-sha256", "--generations-report-sha256",
                     "--source-selection-sha256", "--compiler-commit"):
            with self.subTest(flag=flag):
                args = self.arguments()
                start = args.index(flag)
                del args[start:start + 2]
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    qualifier.parse_args(args)

    def test_report_digest_and_commit_prefixes_are_rejected(self):
        for flag, invalid in (("--baseline-report-sha256", "3" * 63),
                              ("--generations-report-sha256", "G" * 64),
                              ("--source-selection-sha256", "5" * 64 + "\n"),
                              ("--compiler-commit", "05d830f8")):
            with self.subTest(flag=flag):
                args = self.arguments()
                args[args.index(flag) + 1] = invalid
                with self.assertRaisesRegex(ValueError, "explicit complete"):
                    qualifier.parse_args(args)

    def test_driver_pins_cover_actual_complete_current_files(self):
        drivers = HERE.parents[1] / "scripts/service_current_g3"
        self.assertEqual({path.name for path in drivers.glob("*.py")}, set(qualifier.DRIVERS))
        for name, expected in qualifier.DRIVERS.items():
            with self.subTest(name=name):
                self.assertEqual(qualifier.pin((drivers / name).read_bytes()), expected)


class CompilerRevisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.startswith("GIT_")}
        self.environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
            GIT_AUTHOR_NAME="HIA source test", GIT_COMMITTER_NAME="HIA source test",
            GIT_AUTHOR_EMAIL="hia-test@example.invalid", GIT_COMMITTER_EMAIL="hia-test@example.invalid")
        self.git("init", "-q")
        self.source = self.root / "source.hepta"
        self.source.write_text("complete source fixture\n")
        self.git("add", "source.hepta")
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "source fixture")
        self.commit = self.git("rev-parse", "HEAD").strip().decode("ascii")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *arguments):
        result = subprocess.run(["git", "-C", str(self.root), *arguments],
            env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=10, check=True)
        return result.stdout

    def test_actual_current_revision_is_admitted(self):
        qualifier.check_compiler_revision(self.root, self.commit)

    def test_another_declared_revision_is_refused(self):
        with self.assertRaisesRegex(ValueError, "actual compiler commit differs"):
            qualifier.check_compiler_revision(self.root, "0" * 40)

    def test_unstaged_source_change_is_refused(self):
        self.source.write_text("changed source fixture\n")
        with self.assertRaisesRegex(ValueError, "tracked source differs"):
            qualifier.check_compiler_revision(self.root, self.commit)

    def test_staged_source_change_is_refused(self):
        self.source.write_text("changed staged fixture\n")
        self.git("add", "source.hepta")
        with self.assertRaisesRegex(ValueError, "tracked source differs"):
            qualifier.check_compiler_revision(self.root, self.commit)

    def test_changed_index_with_restored_worktree_is_refused(self):
        original = self.source.read_bytes()
        self.source.write_text("staged change with restored worktree\n")
        self.git("add", "source.hepta")
        self.source.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "tracked source differs"):
            qualifier.check_compiler_revision(self.root, self.commit)

    def test_repository_subdirectory_is_not_a_compiler_root(self):
        subdirectory = self.root / "nested"
        subdirectory.mkdir()
        with self.assertRaisesRegex(ValueError, "exact repository root"):
            qualifier.check_compiler_revision(subdirectory, self.commit)

    def test_ambient_git_repository_selectors_do_not_redirect_checks(self):
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.root / "missing.git"),
                                          "GIT_WORK_TREE": str(self.root / "missing-work-tree")}):
            qualifier.check_compiler_revision(self.root, self.commit)

if __name__ == "__main__":
    unittest.main(verbosity=2)

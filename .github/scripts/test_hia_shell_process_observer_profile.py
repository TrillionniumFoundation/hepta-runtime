# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite source and selection controls, not a native six-case qualification."""
from __future__ import annotations

import ast
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation
import hia_shell_process_observer_profile as profile

ROOT = Path(__file__).resolve().parents[2]


class SourceSelection(unittest.TestCase):
    def setUp(self):
        self.owner = tempfile.TemporaryDirectory()
        self.addCleanup(self.owner.cleanup)
        self.root = Path(self.owner.name).resolve()
        self.source = self.root / "original"
        (self.source / "tests/hia_native").mkdir(parents=True)
        (self.source / "scripts").mkdir()
        for name in (profile.OBSERVER, profile.CASES):
            (self.source / name).write_bytes((ROOT / name).read_bytes())
        (self.source / "scripts/other.py").write_bytes(b"original = True\n")
        self.inventory = preparation.snapshot(self.source)
        self.private = self.root / "selected"
        self.selection = profile.Selection(self.source, self.private, self.inventory, create=True)

    def rewrite(self, name, raw):
        path = self.private / name
        path.chmod(0o600)
        path.write_bytes(raw)
        path.chmod(0o400)

    def command(self):
        return [sys.executable, "-I", "-B", str(self.source / profile.OBSERVER),
                "--native-manifest", "/original/native.json", "--output", "/original/transport"]

    def qualification(self):
        untouched = object()
        command = self.command()
        return types.SimpleNamespace(
            ROOT=self.source,
            shell_process_test_commands=lambda output, report: {
                "shell_process_transport.py": command.copy(), "other.py": ["original", "other"]},
            _shell_test_module=lambda name: untouched,
            sentinel=untouched)

    def test_complete_successor_and_original_full_inverse(self):
        old = (ROOT / profile.OBSERVER).read_bytes()
        new = profile.successor(old)
        self.assertEqual(profile.pin(old), profile.ORIGINAL)
        self.assertEqual(profile.pin(new), profile.SUCCESSOR)
        self.assertEqual(new.replace(profile.AFTER, profile.BEFORE), old)
        self.assertEqual(len(new) - len(old), 22)
        self.assertEqual(ast.dump(ast.parse(new.replace(profile.AFTER, profile.BEFORE))),
                         ast.dump(ast.parse(old)))
        self.assertEqual(self.selection.verify()["original_case_count"], 6)

    def test_no_change_to_all_other_arguments_or_original_command(self):
        old = self.command()
        before = old.copy()
        new = self.selection.command(old, timeout_seconds=180)
        self.assertEqual(old, before)
        self.assertEqual(new[:3] + new[4:], old[:3] + old[4:])
        self.assertEqual(new[3], str(self.private / profile.OBSERVER))
        self.assertEqual(self.selection.module().source_pins(), {
            profile.OBSERVER: {"size": profile.SUCCESSOR[0], "sha256": profile.SUCCESSOR[1]},
            profile.CASES: {"size": profile.CASE_PIN[0], "sha256": profile.CASE_PIN[1]}})

    def test_wrong_command_and_budget_refuse(self):
        for value in (179, 181, True, 180.0):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.selection.command(self.command(), timeout_seconds=value)
        for field, value in ((1, "-B"), (2, "-I"), (3, "/other/observer.py")):
            command = self.command()
            command[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.selection.command(command, timeout_seconds=180)

    def test_source_inventory_cannot_be_partial(self):
        partial = dict(self.inventory)
        partial.pop("scripts/other.py")
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.root / "second", partial, create=True)

    def test_source_inventory_requires_exact_json_types(self):
        partial = json.loads(profile.encoded(self.inventory))
        partial["scripts/other.py"]["mode"] = float(partial["scripts/other.py"]["mode"])
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.root / "second", partial, create=True)

    def test_all_original_source_is_read_again_after_selection(self):
        (self.source / "scripts/other.py").write_bytes(b"original = False\n")
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_original_namespace_addition_is_not_ignored(self):
        (self.source / "scripts/new.py").write_bytes(b"new = True\n")
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_private_observer_changes_refuse(self):
        self.rewrite(profile.OBSERVER, (self.private / profile.OBSERVER).read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_same_bytes_rewrite_still_refuses_identity(self):
        raw = (self.private / profile.OBSERVER).read_bytes()
        self.rewrite(profile.OBSERVER, raw)
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_cases_changes_refuse(self):
        self.rewrite(profile.CASES, (self.private / profile.CASES).read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_extra_private_file_refuses(self):
        (self.private / "extra.py").write_bytes(b"pass\n")
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_private_mode_change_refuses_at_reopen(self):
        (self.private / profile.OBSERVER).chmod(0o600)
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.private, self.inventory, create=False)

    def test_profile_claim_escalation_refuses(self):
        row = json.loads((self.private / profile.RECEIPT).read_bytes())
        row["whole_pipeline_qualified"] = True
        self.rewrite(profile.RECEIPT, profile.encoded(row))
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.private, self.inventory, create=False)

    def test_duplicate_profile_field_refuses(self):
        raw = (self.private / profile.RECEIPT).read_bytes()
        altered = raw.rstrip()[:-1] + b',"schema":"' + profile.PROFILE.encode() + b'"}\n'
        self.rewrite(profile.RECEIPT, altered)
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.private, self.inventory, create=False)

    def test_symlink_leaf_refuses(self):
        target = self.private / profile.OBSERVER
        raw = target.read_bytes()
        original = self.root / "borrowed.py"
        original.write_bytes(raw)
        target.unlink()
        target.symlink_to(original)
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_hardlink_leaf_refuses(self):
        os.link(self.private / profile.OBSERVER, self.root / "second-link.py")
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_ancestor_alias_refuses(self):
        directory = self.private / "tests"
        original = self.private / "tests-original"
        directory.rename(original)
        directory.symlink_to(original, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_fifo_replacement_refuses_without_open_wait(self):
        target = self.private / profile.OBSERVER
        target.unlink()
        os.mkfifo(target, 0o400)
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_existing_private_path_never_rewritten(self):
        before = (self.private / profile.RECEIPT).read_bytes()
        with self.assertRaises(FileExistsError):
            profile.Selection(self.source, self.private, self.inventory, create=True)
        self.assertEqual((self.private / profile.RECEIPT).read_bytes(), before)

    def test_reopen_keeps_the_same_profile_and_full_inventory(self):
        reopened = profile.Selection(self.source, self.private, self.inventory, create=False)
        self.assertEqual(reopened.verify(), self.selection.verify())
        self.assertTrue(all(reopened.description[key] is False for key in
            ("whole_pipeline_qualified", "historical_pass_relabelled", "production_activated")))

    def test_binding_selects_execution_and_same_evidence_module(self):
        qualification = self.qualification()
        commands, modules = qualification.shell_process_test_commands, qualification._shell_test_module
        with self.selection.bind(qualification):
            selected = qualification.shell_process_test_commands(None, {})
            self.assertEqual(selected["shell_process_transport.py"][3], str(self.private / profile.OBSERVER))
            self.assertEqual(selected["other.py"], ["original", "other"])
            self.assertIs(qualification._shell_test_module("other.py"), qualification.sentinel)
            self.assertEqual(qualification._shell_test_module("shell_process_transport.py").SOURCE,
                             self.private / profile.OBSERVER)
        self.assertIs(qualification.shell_process_test_commands, commands)
        self.assertIs(qualification._shell_test_module, modules)

    def test_binding_restores_original_methods_after_failure(self):
        qualification = self.qualification()
        commands, modules = qualification.shell_process_test_commands, qualification._shell_test_module
        with self.assertRaisesRegex(RuntimeError, "original failure"):
            with self.selection.bind(qualification):
                raise RuntimeError("original failure")
        self.assertIs(qualification.shell_process_test_commands, commands)
        self.assertIs(qualification._shell_test_module, modules)

    def test_binding_refuses_other_original_root(self):
        qualification = self.qualification()
        qualification.ROOT = self.root
        with self.assertRaises(ValueError):
            with self.selection.bind(qualification):
                pass

    def test_only_missing_and_esrch_are_terminal_absence(self):
        module = self.selection.module()
        for failure in (FileNotFoundError(errno.ENOENT, "gone"), ProcessLookupError(errno.ESRCH, "gone")):
            with self.subTest(failure=failure), mock.patch.object(module.Path, "read_text", side_effect=failure):
                self.assertIsNone(module.process_identity(123))
        for failure in (PermissionError(errno.EACCES, "denied"), OSError(errno.EIO, "I/O"),
                        OSError(errno.EINVAL, "invalid")):
            with self.subTest(failure=failure), mock.patch.object(module.Path, "read_text", side_effect=failure):
                with self.assertRaises(type(failure)):
                    module.process_identity(123)


if __name__ == "__main__":
    unittest.main()

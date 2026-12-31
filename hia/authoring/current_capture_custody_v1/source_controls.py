#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source refusal controls, with no native or installed execution."""
from __future__ import annotations

import ast
from contextlib import contextmanager
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HERE = "authoring/current_capture_custody_v1/"


def module(name, path):
    raw = path.read_bytes()
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return result


class CurrentCaptureCustodyControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Put the physical fixture on the source filesystem, not a RAM-backed
        # system temporary directory. Every file is an independent ordinary copy.
        cls.temporary = tempfile.TemporaryDirectory(prefix="current-capture-custody-",
                                                     dir=ROOT.parent.parent)
        cls.base = Path(cls.temporary.name)
        cls.source = cls.base / "source"
        shutil.copytree(ROOT, cls.source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.author = module("current_capture_custody_source_under_test", cls.source / HERE / "integrate_source.py")
        cls.api = cls.author.api_at(cls.source)
        cls.original = cls.api.decode((cls.source / HERE / "retained/native/runtime_mcp_sources.json").read_bytes())
        cls.reviewed = cls.api.decode((cls.source / HERE / "INPUTS.json").read_bytes())
        cls.verified = cls.author.generate(cls.source)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @contextmanager
    def changed(self, name, body=None, mode=None):
        path = self.source / name
        before, old_mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        try:
            if body is not None:
                path.write_bytes(body)
            if mode is not None:
                path.chmod(mode)
            yield path
        finally:
            path.write_bytes(before)
            path.chmod(old_mode)

    def rejects(self):
        with self.assertRaises((ValueError, FileNotFoundError, KeyError, TypeError)):
            self.author.generate(self.source)

    def test_complete_replay_keeps_original_registration_and_false_qualification(self):
        result = self.author.generate(self.source)
        current = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(result, self.verified)
        self.assertEqual(result["predecessor_source_count"], 3345)
        self.assertEqual(result["current_source_count"], self.reviewed["current_source_count"])
        for name in ("source_registration", "current_layout", "current_catalog_validator"):
            self.assertEqual(current[name], self.original[name])
        for name in self.author.FALSE_FLAGS:
            self.assertIs(result[name], False)

    def test_all_complete_retained_bodies_are_required(self):
        for name in self.author.RETAINED:
            selected = HERE + "retained/" + name
            with self.subTest(name=name), self.changed(selected, (self.source / selected).read_bytes() + b"\n"):
                self.rejects()

    def test_current_compiler_and_worker_inputs_are_not_replaced_by_new_hashes(self):
        for name in (*self.author.CHANGED, *self.author.ADDED, self.author.REVIEWED_README, "native/atomic_write_packer.hepta"):
            with self.subTest(name=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()

    def test_actual_input_modes_and_symlink_are_refused(self):
        name = self.author.CHANGED[0]
        for mode in (0o600, 0o755):
            with self.subTest(mode=mode), self.changed(name, mode=mode):
                self.rejects()
        path = self.source / name
        raw = path.read_bytes()
        replacement = self.base / "original-g3.py"
        replacement.write_bytes(raw)
        path.unlink()
        try:
            path.symlink_to(replacement)
            self.rejects()
        finally:
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)

    def test_reviewed_manifest_is_complete_and_duplicate_json_is_refused(self):
        path = self.source / self.author.INPUTS
        original = path.read_bytes()
        for mutated in (original + b"\n", b'{"files":{},"files":{}}\n'):
            with self.subTest(raw=mutated[:60]), self.changed(self.author.INPUTS, mutated):
                self.rejects()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.api.decode(b'{"one":1,"one":2}')
        native_path = self.source / self.author.NATIVE_MANIFEST
        native = self.api.decode(native_path.read_bytes())
        first = next(iter(native["files"]))
        altered = copy.deepcopy(native)
        altered["files"][first]["git_blob"] = "0" * 40
        changed = self.api.encode(altered)
        with self.changed(self.author.NATIVE_MANIFEST, changed), patch.object(
                self.author, "NATIVE_PIN", self.author.pin(changed)):
            with self.assertRaisesRegex(ValueError, "complete predecessor native Git tree differs"):
                self.author.generate(self.source)


    def test_all_whole_program_inverses_preserve_every_old_byte(self):
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        self.assertEqual(set(relation["programs"]), set(self.author.CHANGED))
        for name, row in relation["programs"].items():
            old = (self.source / HERE / "retained" / name).read_bytes()
            current = (self.source / name).read_bytes()
            rebuilt, proof = self.author.replace(old, row["changes"])
            self.assertEqual(rebuilt, current)
            self.assertEqual(proof, {**row, "prior": self.author.pin(old), "current": self.author.pin(current)})
            self.assertEqual(row["changes"], [[old.decode(), current.decode()]])

    def test_extra_and_missing_binding_member_are_rejected(self):
        path = self.source / self.author.BINDING
        original = self.api.decode(path.read_bytes())
        for mutation in ("extra", "missing"):
            current = copy.deepcopy(original)
            if mutation == "extra":
                current["sources"]["unreviewed.py"] = {"bytes": 0, "sha256": "0" * 64}
            else:
                del current["sources"][self.author.CHANGED[0]]
            with self.subTest(mutation=mutation), self.changed(self.author.BINDING, self.api.encode(current)):
                self.rejects()

    def test_map_additions_and_qualification_flags_are_not_blindly_rehashed(self):
        path = self.source / self.author.MAP
        original = self.api.decode(path.read_bytes())
        for mutation in ("new_hash", "qualification", "missing_native"):
            current = copy.deepcopy(original)
            if mutation == "new_hash":
                current["additions"][self.author.CHANGED[0]]["sha256"] = "0" * 64
            elif mutation == "qualification":
                current["production_activated"] = True
            else:
                current["native_implementation_additions"].pop()
            with self.subTest(mutation=mutation), self.changed(self.author.MAP, self.api.encode(current)):
                self.rejects()

    def test_original_source_owner_is_changed_only_at_its_explicit_map_pin(self):
        path = self.source / self.author.OWNER
        old = (self.source / HERE / "retained" / self.author.OWNER).read_bytes()
        mapping = (self.source / self.author.MAP).read_bytes()
        before = "MAP_PIN = " + repr(self.author.pin((self.source / HERE / "retained" / self.author.MAP).read_bytes())) + "\n"
        after = "MAP_PIN = " + repr(self.author.pin(mapping)) + "\n"
        expected, _ = self.author.replace(old, [[before, after]])
        self.assertEqual(path.read_bytes(), expected)
        with self.changed(self.author.OWNER, expected + b"\n"):
            self.rejects()

    def test_preparation_keeps_all_original_profiles_and_function_bodies(self):
        old = (self.source / HERE / "retained" / self.author.PREPARE).read_bytes()
        new = (self.source / self.author.PREPARE).read_bytes()
        functions = lambda raw: {node.name: ast.dump(node, include_attributes=False)
                                for node in ast.parse(raw).body
                                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(old), functions(new))
        def profiles(raw):
            node, = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == "NATIVE_PUBLIC_PROFILES"
                             for target in node.targets)]
            self.assertIsInstance(node.value, ast.Dict)
            self.assertTrue(all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                for key in node.value.keys))
            names = [key.value for key in node.value.keys]
            self.assertEqual(len(names), len(set(names)))
            # Original profiles contain named constants as well as literals.
            # Compare their complete expression trees without evaluating or
            # rewriting the original source, including each constant reference.
            return {key.value: ast.dump(value, include_attributes=False)
                    for key, value in zip(node.value.keys, node.value.values, strict=True)}
        before, after = profiles(old), profiles(new)
        self.assertEqual(set(after) - set(before), {self.author.PROFILE})
        self.assertEqual({name: after[name] for name in before}, before)
        self.assertEqual((self.source / self.author.MIGRATION).read_bytes(),
                         (self.source / HERE / "retained" / self.author.MIGRATION).read_bytes())

    def test_original_physical_readers_keep_1554_1539_and_296_domains(self):
        prepare = module("current_service_original_preparation", self.source / self.author.PREPARE)
        restored, excluded, report = prepare.historical_native_graph(self.source)
        self.assertEqual(report["public_extension_prior_source_count"], 1554)
        self.assertEqual(report["complete_prior_bound_sources"], 1539)
        self.assertEqual(report["historical_input_native_sources"], 296)
        self.assertIs(report["complete_prior_source_bytes_and_modes_checked"], True)
        self.assertIs(report["historical_admission_only"], True)
        self.assertIs(report["current_product_qualified"], False)
        self.assertTrue(restored)
        self.assertTrue(excluded)
        unknown = self.source / "native/unreviewed-current-service-control.S"
        unknown.write_bytes(b"unreviewed current native source\n")
        try:
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()

    def test_whole_predecessor_binding_and_map_inverses_are_byte_identical(self):
        capture = self.author.Capture(self.source, self.api)
        old = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        mapping = self.api.decode((self.source / self.author.MAP).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(self.author.inverse_mapping(self.api, old, mapping, relation), old[self.author.MAP])
        self.assertEqual(self.author.inverse_binding(self.api, old, binding, relation), old[self.author.BINDING])
        capture.recheck()

    def test_path_replacement_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        selected = self.author.CHANGED[0]
        path = self.source / selected
        raw = path.read_bytes()
        changed = False
        def loader(root, name, captured=None):
            nonlocal changed
            value = original_module(root, name, captured)
            if name == self.author.OWNER:
                verify = value.verify_current
                def observe_then_replace(candidate):
                    nonlocal changed
                    report = verify(candidate)
                    replacement = self.base / "changed-after-owner.md"
                    replacement.write_bytes(raw + b"changed after actual admission\n")
                    replacement.chmod(0o644)
                    os.replace(replacement, path)
                    changed = True
                    return report
                value.verify_current = observe_then_replace
            return value
        try:
            with patch.object(self.author, "api_at", return_value=api), patch.object(api, "module", side_effect=loader):
                with self.assertRaisesRegex(ValueError, "captured source changed after admission"):
                    self.author.generate(self.source)
            self.assertTrue(changed)
        finally:
            path.write_bytes(raw)
            path.chmod(0o644)


    def test_unchanged_original_python_remains_in_custody_after_owner(self):
        selected = "scripts/author_constructor_fast.py"
        self.assertIn(selected, self.original["sources"])
        self.assertNotIn(selected, (*self.author.CHANGED, self.author.OWNER,
                                    self.author.MAP, self.author.REGISTRY,
                                    self.author.BASE_API, self.author.PREDECESSOR_AUTHOR))
        self.assertFalse(selected.startswith("native/"))
        path = self.source / selected
        raw, original_mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        self.assertEqual(self.author.pin(raw), self.original["sources"][selected])
        for mutation in ("same_inode_bytes", "replacement_identical_bytes", "mode"):
            with self.subTest(mutation=mutation):
                api = self.author.api_at(self.source)
                original_module = api.module
                changed = []
                replacement = self.base / ("unchanged-after-owner-" + mutation + ".py")

                def loader(root, name, captured=None):
                    value = original_module(root, name, captured)
                    if name == self.author.OWNER:
                        verify = value.verify_current

                        def observe_then_replace(candidate):
                            report = verify(candidate)
                            before_inode = path.stat().st_ino
                            if mutation == "same_inode_bytes":
                                path.write_bytes(raw + b"changed after original owner admission\n")
                                self.assertEqual(path.stat().st_ino, before_inode)
                            elif mutation == "replacement_identical_bytes":
                                replacement.write_bytes(raw)
                                replacement.chmod(original_mode)
                                self.assertNotEqual(replacement.stat().st_ino, before_inode)
                                os.replace(replacement, path)
                                self.assertEqual(path.read_bytes(), raw)
                            else:
                                path.chmod(0o755 if original_mode == 0o644 else 0o644)
                                self.assertEqual(path.stat().st_ino, before_inode)
                                self.assertEqual(path.read_bytes(), raw)
                            changed.append(mutation)
                            return report

                        value.verify_current = observe_then_replace
                    return value

                try:
                    with patch.object(self.author, "api_at", return_value=api), patch.object(
                            api, "module", side_effect=loader):
                        with self.assertRaisesRegex(ValueError, "captured source changed after admission"):
                            self.author.generate(self.source)
                    self.assertEqual(changed, [mutation])
                finally:
                    replacement.unlink(missing_ok=True)
                    path.write_bytes(raw)
                    path.chmod(original_mode)


    def test_complete_3345_source_predecessor_replays_unchanged_source_closure_author(self):
        previous = self.base / "complete-predecessor-3345"
        report = self.author.materialize_predecessor(self.source, previous)
        self.assertEqual(report["status"], "COMPLETE_PREDECESSOR_SOURCE_REPLAY_PASS")
        self.assertEqual(report["source_count"], 3345)
        self.assertIs(report["native_qualified"], False)
        self.assertIs(report["historical_qualification_transferred"], False)
        native = self.api.decode((self.source / self.author.NATIVE_MANIFEST).read_bytes())
        self.assertEqual(report["native_file_count"], 618)
        self.assertEqual(report["native_directory_tree"], self.author.NATIVE_TREE)
        self.assertEqual({"native/" + name for name in self.api.inventory(previous / "native")},
                         set(native["files"]))
        for name, expected in native["files"].items():
            raw, identity = self.api.physical(previous / name)
            self.assertEqual(self.api.record(raw, stat.S_IMODE(identity["st_mode"])), expected)
        for name in self.author.RETAINED:
            retained = self.source / HERE / "retained" / name
            self.assertEqual((previous / name).read_bytes(), retained.read_bytes())
            self.assertEqual(stat.S_IMODE((previous / name).stat().st_mode),
                             stat.S_IMODE(retained.stat().st_mode))


    def test_current_and_retained_compiler_modes_remain_pinned(self):
        name = self.author.CHANGED[0]
        for selected, expected, rejected in ((name, 0o644, 0o755),
                (HERE + "retained/" + name, 0o644, 0o755)):
            with self.subTest(path=selected):
                self.assertEqual(stat.S_IMODE((self.source / selected).stat().st_mode), expected)
                with self.changed(selected, mode=rejected):
                    self.rejects()


    def test_native_namespace_added_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        unknown = self.source / "native/unreviewed-after-source-owner.S"
        observed = []

        def loader(root, name, captured=None):
            value = original_module(root, name, captured)
            if name == self.author.OWNER:
                verify = value.verify_current

                def observe_then_add(candidate):
                    report = verify(candidate)
                    unknown.write_bytes(b"unreviewed native member after admission\n")
                    unknown.chmod(0o644)
                    observed.append("added after real owner verification")
                    return report

                value.verify_current = observe_then_add
            return value

        try:
            with patch.object(self.author, "api_at", return_value=api), patch.object(
                    api, "module", side_effect=loader):
                with self.assertRaisesRegex(ValueError, "complete native physical namespace differs"):
                    self.author.generate(self.source)
            self.assertEqual(observed, ["added after real owner verification"])
        finally:
            if unknown.exists():
                unknown.unlink()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentCaptureCustodyControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 16 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)


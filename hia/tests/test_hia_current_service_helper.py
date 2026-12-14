# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current helper source custody and complete original guard controls.

These source controls do not claim native execution. The separate component
command must compile all eight images and run every retained native gate.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_current_member_compiler as current
import public_current_service_helper as helper


def put(root, name, raw):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o644)
    return path


class WholeAuthorControls(unittest.TestCase):
    def test_all_four_whole_original_sources_have_exact_inverse_and_guards(self):
        relation = json.loads((ROOT / helper.RELATION).read_bytes())
        for name in (helper.ACTOR, helper.HELPER, helper.POLICY, helper.OBSERVATION):
            with self.subTest(name=name):
                source, proof = helper.derive(ROOT, name)
                original = (ROOT / name).read_bytes()
                inverse = source
                for row in reversed(relation["derivations"][name]["changes"]):
                    self.assertEqual(inverse.count(row["after"]), 1)
                    inverse = inverse.replace(row["after"], row["before"])
                self.assertEqual(inverse.encode(), original)
                self.assertTrue(proof["whole_original_source_inverse_exact"])
                for kind in (ast.Assert, ast.Raise):
                    self.assertEqual(helper.guard_nodes(original, kind), helper.guard_nodes(source, kind))

    def test_derivation_does_not_modify_any_original_author(self):
        names = (helper.ACTOR, helper.HELPER, helper.POLICY, helper.OBSERVATION)
        before = {name: (ROOT / name).read_bytes() for name in names}
        for name in names:
            helper.derive(ROOT, name)
        self.assertEqual(before, {name: (ROOT / name).read_bytes() for name in names})

    def test_original_guard_mutation_is_rejected_before_source_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            put(root, helper.RELATION, (ROOT / helper.RELATION).read_bytes())
            raw = (ROOT / helper.ACTOR).read_bytes()
            self.assertIn(b"assert restored == original[name]", raw)
            put(root, helper.ACTOR, raw.replace(b"assert restored == original[name]", b"assert True"))
            with self.assertRaisesRegex(ValueError, "complete original helper author differs"):
                helper.module_from(root, helper.ACTOR)

    def test_modified_derivation_recipe_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = (ROOT / helper.RELATION).read_bytes()
            put(root, helper.RELATION, raw + b" ")
            with self.assertRaisesRegex(ValueError, "author relation differs"):
                helper.derive(root, helper.ACTOR)

    def test_unknown_constructor_cannot_enter_the_derivation_domain(self):
        with self.assertRaisesRegex(ValueError, "unknown original helper author"):
            helper.derive(ROOT, "authoring/service_status/qualify_helper.py")

    def test_current_constructors_have_no_legacy_compiler_construction(self):
        for name in (helper.ACTOR, helper.HELPER):
            with self.subTest(name=name):
                source, _ = helper.derive(ROOT, name)
                tree = ast.parse(source)
                calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
                self.assertFalse(any(isinstance(node.func, ast.Name) and node.func.id == "NativeBuild"
                                     for node in calls))
                self.assertIn('"native"', source)
                self.assertNotIn('bootstrap.json', source)

    def test_policy_qualification_uses_only_actual_current_manifest_openers(self):
        for name, count in ((helper.POLICY, 2), (helper.OBSERVATION, 1)):
            with self.subTest(name=name):
                source, _ = helper.derive(ROOT, name)
                calls = [node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)]
                self.assertFalse(any(isinstance(node.func, ast.Name) and node.func.id == "NativeModule"
                                     for node in calls))
                self.assertEqual(sum(isinstance(node.func, ast.Attribute) and node.func.attr == "open_module"
                                     for node in calls), count)

    def test_original_native_stage_and_observer_timeouts_are_unchanged(self):
        def timeouts(source):
            return [ast.dump(keyword.value, include_attributes=False)
                    for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
                    for keyword in node.keywords if keyword.arg == "timeout"]
        for name in (helper.ACTOR, helper.HELPER, helper.POLICY, helper.OBSERVATION):
            with self.subTest(name=name):
                source, _ = helper.derive(ROOT, name)
                self.assertEqual(timeouts(source), timeouts((ROOT / name).read_bytes()))
        tree = ast.parse((ROOT / helper.SELF).read_bytes())
        stages = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name) and node.func.id == "execute"]
        self.assertEqual(len(stages), 2)
        self.assertTrue(all(isinstance(node.args[-1], ast.Constant) and node.args[-1].value == 600
                            for node in stages))


class BoundInputControls(unittest.TestCase):
    def test_duck_typed_compiler_is_rejected_before_any_input_is_read(self):
        fake = types.SimpleNamespace(runtime=ROOT, _recheck=mock.Mock())
        with mock.patch.object(helper, "read") as read:
            with self.assertRaisesRegex(ValueError, "admitted current Runtime compiler"):
                helper.captured_inputs(ROOT, fake)
            read.assert_not_called()
        fake._recheck.assert_not_called()

    def test_missing_complete_source_binding_cannot_start_a_helper_build(self):
        owner = object.__new__(current.CurrentPublicCompiler)
        owner.runtime, owner.binding = ROOT, {"sources": {}}
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(owner, "_recheck") as recheck:
            folder = Path(temporary)
            with self.assertRaisesRegex(ValueError, "input is not source-bound"):
                helper.build_current_service_helper(ROOT, owner, folder)
            self.assertEqual(list(folder.iterdir()), [])
            recheck.assert_called_once()

    def test_subprocess_arguments_keep_exact_admitted_compiler_tuples(self):
        fake = types.SimpleNamespace(hepta=ROOT / "current-hepta", runtime=ROOT,
            _core=types.SimpleNamespace(cold=ROOT / "original-cold.json",
                profile_path=ROOT / "native/current_hia_compiler_d5e29598.json"),
            expected_runtime={"commit": "a" * 40, "tree": "b" * 40},
            expected_hepta={"commit": "c" * 40, "tree": "d" * 40})
        arguments = helper.options(fake)
        values = dict(zip(arguments[::2], arguments[1::2]))
        self.assertEqual(values, {"--hepta": str(fake.hepta), "--cold": str(fake._core.cold),
            "--compiler-profile": "native/current_hia_compiler_d5e29598.json",
            "--expected-runtime-commit": "a" * 40, "--expected-runtime-tree": "b" * 40,
            "--expected-hepta-commit": "c" * 40, "--expected-hepta-tree": "d" * 40})

    def test_copied_executable_inputs_and_reference_domain_are_complete(self):
        self.assertEqual(len(helper.COPIES), 14)
        self.assertEqual(len(set(helper.COPIES.values())), 14)
        self.assertEqual(helper.COPIES[helper.REFERENCE], "reference_service_inspect.py")
        self.assertEqual(helper.COPIES[helper.OBSERVATION], "qualify_observation.py")
        self.assertEqual(sum(name.endswith(".hepta") for name in helper.COPIES), 4)
        self.assertIn("authoring/service_status/qualify_helper.py", helper.COPIES)


if __name__ == "__main__":
    unittest.main()

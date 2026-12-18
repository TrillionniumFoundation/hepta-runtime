# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual isolated child bootstrap guards; synthetic import owners, no HIA calls."""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_current_member_compiler as current
import public_current_service_helper_g3 as helper
import public_hia_service_build as executor

KEYS = ("HIA_COMPILER_MODULE_V4_OUTPUT", "HIA_COMPILER_MODULE_V5_OUTPUT")
FROZEN = ROOT / "authoring/current_service_helper_environment_v1/original/compile_workspace_03b2.py"
FROZEN_SHA = "fe49c706c58edb35cb7f0aa0b3c290f7f76daf829a80a897513489e32bb39232"


def bootstrap_command(output):
    raw = FROZEN.read_bytes()
    if len(raw) != 25469 or hashlib.sha256(raw).hexdigest() != FROZEN_SHA:
        raise ValueError("complete frozen workspace source changed")
    # Execute the entire original program and bootstrap with synthetic imported
    # owners. No native compiler, module mapping or target entry executes here.
    program = "import json,os,sys,types\nfrom pathlib import Path\nmodules={}\n"
    program += "for name in ('hepta','hepta.hia_module_import_scope','hepta.hia_native_helpers','native_transport_v5','experiments','experiments.hia_compiler_modules_v5_workspace'):\n"
    program += "    modules[name]=types.ModuleType(name);sys.modules[name]=modules[name]\n"
    program += "modules['hepta.hia_module_import_scope'].select_repository_namespaces=lambda:None\n"
    program += "modules['hepta.hia_module_import_scope'].check_repository_imports=lambda:None\n"
    program += "modules['hepta.hia_native_helpers'].native_helpers_scope_active=lambda:False\n"
    program += "modules['experiments.hia_compiler_modules_v5_workspace'].owner_selection=object()\n"
    program += "modules['experiments.hia_compiler_modules_v5_workspace'].pipeline=object()\n"
    program += "owner=types.ModuleType('retained_workspace_bootstrap_control')\n"
    program += "owner.__file__=" + repr(str(FROZEN)) + "\n"
    program += "exec(compile(" + repr(raw) + ",owner.__file__,'exec',dont_inherit=True),owner.__dict__)\n"
    program += "owner.bootstrap(Path(" + repr(str(output)) + "))\n"
    program += "print(json.dumps({name:os.environ.get(name) for name in " + repr(KEYS) + "}))\n"
    return [sys.executable, "-I", "-B", "-c", program]


class HelperChildEnvironmentControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.parent = self.root / "parent-compiler"
        self.parent.mkdir()
        self.owner = current.CurrentPublicCompiler.__new__(current.CurrentPublicCompiler)
        self.owner._v2 = True
        self.owner._core = types.SimpleNamespace(area=self.parent)
        self.owner._recheck = mock.Mock()
        self.environment = {"PATH": os.defpath, "OTHER_CONTROL": "preserved",
                            **{key: str(self.parent) for key in KEYS}}

    def test_original_bootstrap_refuses_the_actual_inherited_parent_output(self):
        result = subprocess.run(bootstrap_command(self.root / "actor-compiler"),
            env=self.environment, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"foreign experiment output selection", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_each_child_selects_its_own_output_with_the_unchanged_bootstrap(self):
        with mock.patch.dict(os.environ, self.environment, clear=True):
            for name in ("actor-compiler", "helper-compiler"):
                output = self.root / name
                environment = helper.stage_environment(self.owner)
                result = subprocess.run(bootstrap_command(output), env=environment,
                    capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {key: str(output) for key in KEYS})
                self.assertEqual(dict(os.environ), self.environment)
        self.assertEqual(self.owner._recheck.call_count, 2)

    def test_only_the_two_owned_values_are_removed_from_a_private_copy(self):
        with mock.patch.dict(os.environ, self.environment, clear=True):
            environment = helper.stage_environment(self.owner)
            self.assertEqual(environment, {"PATH": os.defpath, "OTHER_CONTROL": "preserved"})
            environment["OTHER_CONTROL"] = "child-only"
            self.assertEqual(dict(os.environ), self.environment)
            self.assertEqual(helper.stage_environment(self.owner)["OTHER_CONTROL"], "preserved")

    def test_ambient_native_selectors_remain_refusals(self):
        for key in ("HEPTA_HIA_NATIVE", "HEPTA_HIA_UNRECOGNIZED"):
            with self.subTest(key=key):
                with mock.patch.dict(os.environ, {**self.environment, key: "selected"}, clear=True):
                    with self.assertRaisesRegex(ValueError, "ambient native selectors"):
                        helper.stage_environment(self.owner)

    def test_missing_parent_output_selection_is_not_silently_accepted(self):
        for absent in ((KEYS[0],), (KEYS[1],), KEYS):
            with self.subTest(absent=absent):
                selected = {k: v for k, v in self.environment.items() if k not in absent}
                with mock.patch.dict(os.environ, selected, clear=True):
                    with self.assertRaisesRegex(ValueError, "parent output selection differs"):
                        helper.stage_environment(self.owner)

    def test_foreign_parent_output_selection_is_not_removed(self):
        for key in KEYS:
            with self.subTest(key=key):
                environment = {**self.environment, key: str(self.root / "foreign")}
                with mock.patch.dict(os.environ, environment, clear=True):
                    with self.assertRaisesRegex(ValueError, "parent output selection differs"):
                        helper.stage_environment(self.owner)
                    self.assertEqual(dict(os.environ), environment)

    def test_noncurrent_and_duck_typed_owners_cannot_derive_child_environment(self):
        self.owner._v2 = False
        fake = types.SimpleNamespace(_v2=True, _core=self.owner._core, _recheck=mock.Mock())
        for owner in (self.owner, fake):
            with self.assertRaisesRegex(ValueError, "admitted G3 parent"):
                helper.stage_environment(owner)
            owner._recheck.assert_not_called()

    def test_current_parent_source_must_still_pass_live_recheck(self):
        self.owner._recheck.side_effect = ValueError("controlled parent source drift")
        with mock.patch.dict(os.environ, self.environment, clear=True):
            with self.assertRaisesRegex(ValueError, "parent source drift"):
                helper.stage_environment(self.owner)
            self.assertEqual(dict(os.environ), self.environment)

    def test_original_executor_passes_explicit_environment_to_real_child(self):
        with mock.patch.dict(os.environ, self.environment, clear=True):
            output = self.root / "actual-executor-child"
            report = executor.execute(self.root, "child", bootstrap_command(output), ROOT, 10,
                                      env=helper.stage_environment(self.owner))
            self.assertEqual(dict(os.environ), self.environment)
        self.assertEqual(report["returncode"], 0)
        self.assertFalse(report["timed_out"])
        self.assertEqual(json.loads((self.root / "child.stdout").read_bytes()),
                         {key: str(output) for key in KEYS})

    def test_legacy_executor_default_keeps_its_original_environment_inheritance(self):
        command = [sys.executable, "-I", "-B", "-c",
                   "import os;print(os.environ['OTHER_CONTROL'])"]
        with mock.patch.dict(os.environ, self.environment, clear=True):
            report = executor.execute(self.root, "legacy", command, ROOT, 10)
        self.assertEqual(report["returncode"], 0)
        self.assertEqual((self.root / "legacy.stdout").read_bytes(), b"preserved\n")

    def test_both_ordinary_and_candidate_stages_keep_two_600_second_calls(self):
        for name in (helper.SELF, "authoring/current_service_helper_g3/qualify_service_helper_images_g3.py"):
            with self.subTest(name=name):
                calls = [n for n in ast.walk(ast.parse((ROOT / name).read_bytes()))
                         if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                         and n.func.id == "execute"]
                self.assertEqual([n.args[-1].value for n in calls], [600, 600])
                self.assertTrue(all(len(n.keywords) == 1 and n.keywords[0].arg == "env"
                                    for n in calls))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HelperChildEnvironmentControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if expected == result.testsRun == 11 and result.wasSuccessful()
                     and not result.skipped and not result.expectedFailures
                     and not result.unexpectedSuccesses else 1)

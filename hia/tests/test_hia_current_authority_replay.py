# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original qualifier preservation; no compiler or native execution."""
from __future__ import annotations
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'authoring/current_authority_g3/run_authority.py'
spec = importlib.util.spec_from_file_location('current_authority_replay_controls', PATH)
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


class AuthorityReplayControls(unittest.TestCase):
    def source(self, role):
        name = 'qualify_images.py' if role == 'serial' else 'qualify_packing.py'
        return (ROOT / 'authoring/current_authority' / name).read_bytes()

    def function(self, raw, name):
        rows = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == name]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_complete_original_sources_are_invertible_and_all_guards_remain(self):
        for role in ('serial', 'packing'):
            with self.subTest(role=role):
                original = self.source(role)
                derived, proof = replay.derive(role, original)
                restored = derived.decode()
                for before, after in reversed(proof['edits']):
                    self.assertEqual(restored.count(after), 1)
                    restored = restored.replace(after, before, 1)
                self.assertEqual(restored.encode(), original)
                guards = lambda raw: [ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(raw))
                                      if isinstance(n, (ast.Assert, ast.Raise))]
                self.assertEqual(guards(derived), guards(original))
                self.assertIs(proof['original_native_counts_and_budgets_unchanged'], True)
                self.assertIs(proof['native_execution_inferred_from_source'], False)

    def test_original_process_and_semantic_method_functions_are_exact(self):
        for role, names in (('serial', ('run_child', 'derive_support', 'capture_inputs')),
                ('packing', ('derive_packer', 'packer_mutations', 'original_functions', 'capture'))):
            original = self.source(role); derived, _ = replay.derive(role, original)
            for name in names:
                with self.subTest(role=role, function=name):
                    self.assertEqual(ast.dump(self.function(original, name), include_attributes=False),
                                     ast.dump(self.function(derived, name), include_attributes=False))

    def test_both_live_qualifiers_remove_single_compiler_and_direct_loader_bypass(self):
        for role in ('serial', 'packing'):
            raw, _ = replay.derive(role, self.source(role))
            function = self.function(raw, 'qualify')
            bad = [n for n in ast.walk(function) if isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name) and n.value.id == 'compiler'
                and n.attr in ('compiler', 'compiler_sha256', '_core', '_loader')]
            self.assertEqual(bad, [])
            bypass = [n.func.id for n in ast.walk(function) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id in ('build_fixture', 'independent_compile')]
            self.assertEqual(bypass, [])
            constructors = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id == 'CurrentPublicCompiler']
            self.assertEqual(len(constructors), 1)
            self.assertTrue({'g3_baseline', 'g3_generations'} <= {v.arg for v in constructors[0].keywords})

    def test_output_claim_precedes_all_current_owner_construction(self):
        for role in ('serial', 'packing'):
            raw, _ = replay.derive(role, self.source(role)); function = self.function(raw, 'qualify')
            calls = [n for n in ast.walk(function) if isinstance(n, ast.Call)]
            claim = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'current_driver_output_claimed']
            mkdir = [n for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == 'mkdir'
                and isinstance(n.func.value, ast.Name) and n.func.value.id == 'output']
            owners = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'CurrentPublicCompiler']
            self.assertEqual(len(claim), 1); self.assertEqual(len(mkdir), 1)
            self.assertLess(mkdir[0].lineno, claim[0].lineno)
            self.assertLess(claim[0].lineno, owners[0].lineno)
            self.assertNotIn('exist_ok', {v.arg for v in mkdir[0].keywords})

    def test_modified_original_or_unknown_role_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'original authority qualifier differs'):
            replay.derive('serial', self.source('serial') + b'\n')
        with self.assertRaisesRegex(ValueError, 'serial and packing'):
            replay.derive('other', self.source('serial'))

    def test_cached_module_is_refused_before_source_execution(self):
        name = '_authority_replay_cached_control'
        substitute = types.ModuleType(name)
        with mock.patch.dict(sys.modules, {name: substitute}):
            with self.assertRaisesRegex(ValueError, 'already loaded'):
                replay.captured(name, PATH, b'raise AssertionError("must not execute")')
            self.assertIs(sys.modules[name], substitute)

    def test_failed_captured_execution_cleans_only_its_own_registration(self):
        name = '_authority_replay_failed_control'
        with self.assertRaisesRegex(RuntimeError, 'controlled source failure'):
            replay.captured(name, PATH, b'raise RuntimeError("controlled source failure")')
        self.assertNotIn(name, sys.modules)

    def test_actual_isolated_entrypoint_help(self):
        result = subprocess.run([sys.executable, '-I', '-B', str(PATH), '--help'],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--g3-baseline', result.stdout)
        self.assertIn('--g3-generations', result.stdout)
        self.assertIn('--role {serial,packing}', result.stdout)


if __name__ == '__main__':
    unittest.main()

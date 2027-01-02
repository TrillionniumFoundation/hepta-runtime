# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole-source predecessor and refusal controls for the digest successor."""
import ast
import json
from pathlib import Path
import types
import unittest
ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
def load(name, path):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module
inverse = load('_complete_digest_inverse_controls', HERE / 'source_inverse.py')
class SourceDigestInverseControls(unittest.TestCase):
    def test_all_four_production_sources_replay_both_directions(self):
        self.assertEqual(len(inverse.PRODUCTION), 4)
        for name, row in inverse.PRODUCTION.items():
            current = (ROOT / name).read_bytes()
            original = inverse.restore(name, current)
            self.assertEqual(inverse.identity(original), row['before'])
            text = original.decode()
            for before, after in row['edits']:
                self.assertEqual(text.count(before), 1)
                text = text.replace(before, after, 1)
            self.assertEqual(text.encode(), current)
    def test_unknown_mutable_changed_missing_and_repeated_edits_refuse(self):
        for records in (inverse.PRODUCTION, inverse.CONTROLS, inverse.METADATA):
            for name, row in records.items():
                raw = (ROOT / name).read_bytes()
                before, after = row['edits'][-1]
                for bad in (bytearray(raw), raw + b'\n', inverse.restore(name, raw),
                            raw.replace(after.encode(), b'', 1),
                            raw.replace(after.encode(), after.encode() * 2, 1)):
                    with self.subTest(name=name, kind=type(bad).__name__, size=len(bad)):
                        with self.assertRaises(ValueError):
                            inverse.restore(name, bad)
        for name in ('unknown.py', None, b'scripts/public_hia_service_g3.py'):
            with self.assertRaises(ValueError):
                inverse.restore(name, b'')
    def test_all_existing_control_modules_restore_complete_predecessors(self):
        self.assertEqual(len(inverse.CONTROLS), 7)
        for name, row in inverse.CONTROLS.items():
            raw = (ROOT / name).read_bytes()
            original = inverse.restore(name, raw)
            before = {n.name for c in ast.parse(original).body if isinstance(c, ast.ClassDef)
                      for n in c.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test')}
            after = {n.name for c in ast.parse(raw).body if isinstance(c, ast.ClassDef)
                     for n in c.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test')}
            self.assertEqual(before, after)
            self.assertEqual(inverse.identity(original), row['before'])
    def test_1419_dispatch_metadata_restores_the_complete_original(self):
        self.assertEqual(len(inverse.METADATA), 1)
        name = 'authoring/current_service_1419_v1/SOURCE_ADAPTERS.json'
        current = (ROOT / name).read_bytes()
        original = inverse.restore(name, current)
        self.assertEqual(inverse.identity(original), {'bytes': 83712, 'sha256': '241e738fc2208a43c8e3f649eb46279a4e55e593d5b7c996c016bea834e32f60'})
        before, after = json.loads(original), json.loads(current)
        dispatch = after['compiler_dispatch']
        changes = inverse.PRODUCTION['scripts/public_hia_service_compiler.py']['edits']
        self.assertEqual(dispatch['changes'][-len(changes):], changes)
        dispatch['changes'] = dispatch['changes'][:-len(changes)]
        dispatch['current'] = before['compiler_dispatch']['current']
        self.assertEqual(after, before)
        self.assertFalse(after['native_execution_qualified'])
        self.assertFalse(after['production_activated'])
        self.assertFalse(after['whole_runtime_replaced'])
    def test_registry_author_and_complete_input_metadata_restore_f551(self):
        registry = load('_digest_registry_source_controls', ROOT / 'authoring/current_registry_source_v2/source_controls.py')
        source = (ROOT / 'authoring/current_registry_source_v2/integrate_source.py').read_text()
        raw = (ROOT / 'authoring/current_registry_source_v2/INPUTS.json').read_bytes()
        old_source, old_inputs = registry.inverse_source_byte_author(source, self, raw)
        self.assertEqual(inverse.identity(old_source.encode()), {'bytes': 52426, 'sha256': 'd0a0cdc76818f00e81241f950e23c1a48f2aced82b5e895d982741b02a3c2599'})
        self.assertEqual(inverse.identity(old_inputs), {'bytes': 147060, 'sha256': 'dece3e82bd8afdb77e514776a9c5133164ab1ee6c39ffc23541a66bed3ecd991'})
        for changed_source, changed_inputs in ((source + '\n', raw), (source, raw + b'\n'), (source, bytearray(raw))):
            with self.assertRaises((AssertionError, ValueError, TypeError)):
                registry.inverse_source_byte_author(changed_source, self, changed_inputs)
    def test_all_twenty_nine_real_file_control_bodies_are_unchanged(self):
        source = (HERE / 'source_controls.py').read_text()
        methods = {n.name: ast.get_source_segment(source, n)
                   for c in ast.parse(source).body if isinstance(c, ast.ClassDef)
                   for n in c.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test')}
        self.assertEqual(len(methods), 29)
        encoded = json.dumps(methods, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(inverse.identity(encoded), {'bytes': 17182, 'sha256': 'eba7e099283eb3b21b722955abdda3f311a6ef8d8b473752671b4d9c58acd177'})
if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(SourceDigestInverseControls))
    raise SystemExit(0 if result.testsRun == 6 and result.wasSuccessful() and not (
        result.skipped or result.expectedFailures or result.unexpectedSuccesses) else 1)

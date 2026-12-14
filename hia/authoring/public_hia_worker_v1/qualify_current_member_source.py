#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Mechanical current-member bridge controls; no substitute for native cold gates."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import types
import unittest


def load(path):
    raw = path.read_bytes()
    value = types.ModuleType('_captured_current_member_source_controls')
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    return value, raw


def assignment(raw, name):
    nodes = {n.targets[0].id: n.value for n in ast.parse(raw).body
             if isinstance(n, ast.Assign) and len(n.targets) == 1
             and isinstance(n.targets[0], ast.Name)}
    if name not in nodes:
        raise ValueError('exact original assignment required: ' + name)
    values = {node.id: assignment(raw, node.id) for node in ast.walk(nodes[name])
              if isinstance(node, ast.Name)}
    return eval(compile(ast.Expression(nodes[name]), '<original-capacity-declaration>', 'eval'),
                {'__builtins__': {}}, values)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bridge', required=True, type=Path)
    p.add_argument('--runtime', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    module, source = load(a.bridge)
    captured = {name: (a.runtime / name).read_bytes() for name in (
        *module.LEGACY_PINS, module.SOURCE_RELATION, module.LEGACY_BUILD_FIXTURE)}
    relation = json.loads(captured[module.SOURCE_RELATION])
    replacement = relation['replacement_files'][module.LEGACY_BUILD]
    originals = {name: captured[name] for name in module.LEGACY_PINS}
    originals[module.LEGACY_BUILD] = module.restore_builder(captured[module.LEGACY_BUILD],
        captured[module.LEGACY_BUILD_FIXTURE], replacement)
    for name, raw in originals.items():
        if module.pin(raw) != module.LEGACY_PINS[name]:
            raise ValueError('complete original source differs: ' + name)
    loader = originals[module.LEGACY_LOADER]
    current = 'f66983d12272b84e296554135e2b40dc64bba64c'
    base = {
        'schema': 'hepta.runtime.native-module.v1', 'abi': module.ABI,
        'target': 'linux-x86_64', 'qualification': 'original_native_cold_admission',
        'standalone': None, 'buffer_profile': 'history.v1',
        **dict(zip(module.CAPACITIES, module.BUFFER_PROFILES['history.v1'])),
        'compiler_commit': current, 'compiler_sha256': 'a' * 64,
        'source': 'program.hepta', 'source_sha256': 'b' * 64,
        'image': 'program.flat', 'image_sha256': 'c' * 64,
        'retained_test_receipt': {'nested': ['must remain identical', 3]},
    }

    class Controls(unittest.TestCase):
        def test_complete_builder_inverse_retains_current_generation_checks(self):
            self.assertEqual(originals[module.LEGACY_BUILD], captured[module.LEGACY_BUILD_FIXTURE])
            self.assertNotEqual(originals[module.LEGACY_BUILD], captured[module.LEGACY_BUILD])
            self.assertIn(b'cached bootstrap differs from the pinned compiler generation',
                          captured[module.LEGACY_BUILD])
            self.assertIn(b'native fixed point differs from the pinned compiler generation',
                          captured[module.LEGACY_BUILD])

        def test_changed_original_or_current_builder_is_refused(self):
            old, current = originals[module.LEGACY_BUILD], captured[module.LEGACY_BUILD]
            for before, after in ((old + b'\n', current), (old, current + b'\n')):
                with self.subTest(original=before is old), self.assertRaises(ValueError):
                    module.restore_builder(after, before, replacement)

        def test_altered_builder_relation_is_refused(self):
            old, current = originals[module.LEGACY_BUILD], captured[module.LEGACY_BUILD]
            for key, value in (
                ('fixture', 'scripts/hia_native_build.py'), ('prior', module.pin(current)),
                ('current', module.pin(old)), ('changes', []),
                ('changes', [['missing original anchor', 'unrelated replacement']]),
                ('changes', replacement['changes'] + [replacement['changes'][0]])):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    changed = copy.deepcopy(replacement)
                    changed[key] = value
                    module.restore_builder(current, old, changed)

        def test_current_builder_cannot_replace_its_historical_fixture(self):
            with self.assertRaises(ValueError):
                module.restore_builder(captured[module.LEGACY_BUILD],
                                       captured[module.LEGACY_BUILD], replacement)

        def test_both_complete_original_capacity_domains(self):
            for raw in originals.values():
                self.assertEqual(assignment(raw, 'BUFFER_PROFILES'), module.BUFFER_PROFILES)
            self.assertEqual(len(module.BUFFER_PROFILES), 7)

        def test_complete_loader_program_inverse(self):
            changed, proof = module.rebase_loader(loader, current)
            self.assertTrue(proof['complete_original_loader_inverse_exact'])
            self.assertTrue(proof['all_original_capacity_source_image_sealing_and_guard_checks_retained'])
            self.assertEqual(changed.replace(current.encode(), module.LEGACY_COMMIT.encode()), loader)
            self.assertEqual(proof['original'], module.pin(loader))

        def test_loader_extra_mutation_is_refused(self):
            with self.assertRaises(ValueError):
                module.rebase_loader(loader + b'\n', current)

        def test_existing_or_malformed_current_identity_is_refused(self):
            for value in (None, 7, '', 'f' * 39, 'F' * 40, module.LEGACY_COMMIT):
                with self.subTest(identity=value), self.assertRaises(ValueError):
                    module.rebase_loader(loader, value)

        def test_all_seven_manifest_projections_keep_whole_inverse(self):
            for name, capacities in module.BUFFER_PROFILES.items():
                with self.subTest(profile=name):
                    before = copy.deepcopy(base)
                    projected = module.project_manifest(base, name)
                    self.assertEqual(base, before)
                    self.assertEqual(tuple(projected[k] for k in module.CAPACITIES), capacities)
                    inverse = copy.deepcopy(projected)
                    for key in ('buffer_profile', *module.CAPACITIES):
                        inverse[key] = base[key]
                    self.assertEqual(inverse, base)
                    projected['retained_test_receipt']['nested'].append('external mutation')
                    self.assertEqual(base, before)

        def test_wrong_native_identity_declarations_are_refused(self):
            for key, value in (
                ('schema', 'other'), ('abi', 'other'), ('target', 'other'),
                ('qualification', 'synthetic'), ('standalone', 'fixture'),
                ('buffer_profile', 'standard'), ('input_capacity', 1),
                ('output_capacity', 1), ('workspace_capacity', 1),
            ):
                with self.subTest(field=key), self.assertRaises(ValueError):
                    module.project_manifest(dict(base, **{key: value}), 'standard')

        def test_unknown_profile_is_refused(self):
            for name in (None, 1, '', 'standard.v2', 'history.v2'):
                with self.subTest(profile=name), self.assertRaises(ValueError):
                    module.project_manifest(base, name)

        def test_duplicate_json_fields_are_refused(self):
            with self.assertRaises(ValueError):
                json.loads('{"source":1,"source":2}', object_pairs_hook=module.unique)

        def test_source_read_refuses_symlink_hardlink_and_nonfile(self):
            import os
            with tempfile.TemporaryDirectory(prefix='hia-current-member-source-') as d:
                root = Path(d)
                source = root / 'source'
                source.write_bytes(b'captured source')
                self.assertEqual(module.read(source), b'captured source')
                alias = root / 'alias'
                alias.symlink_to(source)
                with self.assertRaises(ValueError):
                    module.read(alias)
                alias.unlink()
                os.link(source, alias)
                with self.assertRaises(ValueError):
                    module.read(source)
                with self.assertRaises(ValueError):
                    module.read(root)

    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    if a.bridge.read_bytes() != source or any((a.runtime / n).read_bytes() != b for n, b in captured.items()):
        raise ValueError('source controls changed during execution')
    report = {
        'schema': 'hepta.runtime.current-public-member-source-controls.v1',
        'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skipped': len(result.skipped), 'passed': result.wasSuccessful(),
        'bridge': module.pin(source), 'whole_original_sources': {n: module.pin(b) for n, b in originals.items()},
        'current_builder': module.pin(captured[module.LEGACY_BUILD]),
        'complete_original_builder_inverse_exact': True,
        'native_cold_admission_executed': False, 'native_compilation_executed': False,
        'native_behavior_qualified': False, 'public_graph_qualified': False,
        'manifest_examples_are_mechanical_test_data_only': True,
    }
    with a.output.open('x') as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()

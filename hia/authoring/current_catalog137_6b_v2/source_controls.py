#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current-input controls plus all 23 unchanged source/process controls."""
from __future__ import annotations
import argparse
import ast
import copy
import io
import json
from pathlib import Path
import sys
import types
import unittest

HERE = Path(__file__).resolve().parent


def module(name, path):
    raw = path.read_bytes()
    selected = types.ModuleType(name)
    selected.__file__ = str(path)
    sys.modules[name] = selected
    exec(compile(raw, str(path), 'exec', dont_inherit=True), selected.__dict__)
    return selected


Q = module('_current_6b_policy', HERE / 'qualify_current.py')
PRIOR = module('_retained_23_controls', HERE / 'native_source_controls.py')
AUTHOR = None
CAPTURED = {}
NAMES_RAW = None
ORIGINAL_QUALIFIER = None


class CurrentInputControls(unittest.TestCase):
    def test_actual_current_inputs_reprove_unchanged_classification(self):
        value = Q.current_classification_inputs(AUTHOR, CAPTURED, NAMES_RAW)
        self.assertEqual(value['actual_metadata_target'], {'commit': Q.TARGET, 'tree': Q.TREE})
        self.assertEqual(value['classification_origin'], Q.CLASSIFICATION_TARGET)
        self.assertTrue(value['unchanged_bound_HIA_program'])
        self.assertFalse(value['tool_declaration_schemas_reused'])
        self.assertNotEqual(Q.TARGET, Q.CLASSIFICATION_TARGET)

    def test_each_whole_current_input_is_required(self):
        for name in CAPTURED:
            with self.subTest(name=name):
                changed = dict(CAPTURED)
                changed[name] += b'\n'
                with self.assertRaises(ValueError):
                    Q.current_classification_inputs(AUTHOR, changed, NAMES_RAW)

    def test_missing_and_extra_author_inputs_are_refused(self):
        changed = dict(CAPTURED)
        del changed[next(iter(changed))]
        with self.assertRaises(ValueError):
            Q.current_classification_inputs(AUTHOR, changed, NAMES_RAW)
        changed = dict(CAPTURED, unexpected=b'complete bytes')
        with self.assertRaises(ValueError):
            Q.current_classification_inputs(AUTHOR, changed, NAMES_RAW)

    def test_current_input_override_domain_is_closed(self):
        original = Q.CURRENT_INPUTS
        try:
            for changed in (dict(original, unrelated={'bytes': 0, 'sha256': '0' * 64}),
                            {name: value for name, value in original.items() if not name.endswith('server.rs')}):
                Q.CURRENT_INPUTS = changed
                with self.assertRaises(ValueError):
                    Q.current_classification_inputs(AUTHOR, CAPTURED, NAMES_RAW)
        finally:
            Q.CURRENT_INPUTS = original

    def test_historical_catalog_pin_does_not_admit_current_catalog(self):
        original = Q.CURRENT_INPUTS
        name = 'src/mcp/hia_tool_catalog.json'
        try:
            Q.CURRENT_INPUTS = copy.deepcopy(original)
            size, digest = AUTHOR.PINS[name]
            Q.CURRENT_INPUTS[name] = {'bytes': size, 'sha256': digest}
            with self.assertRaises(ValueError):
                Q.current_classification_inputs(AUTHOR, CAPTURED, NAMES_RAW)
        finally:
            Q.CURRENT_INPUTS = original

    def test_current_catalog_cannot_retag_historical_classification(self):
        names = Q.parse(NAMES_RAW)
        names['target_commit'] = Q.TARGET
        with self.assertRaises(ValueError):
            Q.current_classification_inputs(AUTHOR, CAPTURED, Q.encode(names))
        with self.assertRaises(ValueError):
            Q.declaration_asset(PRIOR.observations(), names)

    def test_changed_classification_bytes_are_refused(self):
        for field in ('tool_names', 'runtime_tool_names', 'hia_tool_names', 'weight_tool_names'):
            names = Q.parse(NAMES_RAW)
            names[field].pop()
            with self.assertRaises(ValueError):
                Q.current_classification_inputs(AUTHOR, CAPTURED, Q.encode(names))
        with self.assertRaises(ValueError):
            Q.current_classification_inputs(AUTHOR, CAPTURED, NAMES_RAW + b'\n')

    def test_historical_metadata_observation_is_refused(self):
        observations = PRIOR.observations()
        for value in observations.values():
            value['target_commit'] = Q.CLASSIFICATION_TARGET
        with self.assertRaises(ValueError):
            Q.declaration_asset(observations, Q.parse(NAMES_RAW))

    def test_whole_previous_qualifier_inverse_is_exact(self):
        inverse = Q.parse((HERE / 'SOURCE_INVERSE.json').read_bytes())['files']['qualify_current.py']
        current = (HERE / 'qualify_current.py').read_bytes()
        self.assertEqual(Q.pin(current), inverse['current'])
        text = current.decode()
        for before, after in reversed(inverse['edits']):
            self.assertEqual(text.count(after), 1)
            text = text.replace(after, before, 1)
        self.assertEqual(text.encode(), ORIGINAL_QUALIFIER)
        self.assertEqual(Q.pin(text.encode()), inverse['original'])

    def test_original_native_and_supervisor_functions_stay_whole(self):
        functions = lambda raw: {node.name: ast.dump(node) for node in ast.parse(raw).body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        previous = functions(ORIGINAL_QUALIFIER)
        current = functions((HERE / 'qualify_current.py').read_bytes())
        self.assertEqual(set(current) - set(previous), {'current_classification_inputs'})
        for name in previous:
            if name not in ('worker', 'declaration_asset', 'supervise'):
                self.assertEqual(previous[name], current[name], name)
        old_worker = next(node for node in ast.parse(ORIGINAL_QUALIFIER).body if isinstance(node, ast.FunctionDef) and node.name == 'worker')
        new_worker = next(node for node in ast.parse((HERE / 'qualify_current.py').read_bytes()).body if isinstance(node, ast.FunctionDef) and node.name == 'worker')
        nested = lambda root: {node.name: ast.dump(node) for node in ast.walk(root) if isinstance(node, ast.FunctionDef) and node is not root}
        self.assertEqual(nested(old_worker), nested(new_worker))

    def test_original_observer_body_only_changes_actual_target(self):
        inverse = Q.parse((HERE / 'SOURCE_INVERSE.json').read_bytes())['files']['reference/observer.rs']
        self.assertEqual(len(inverse['edits']), 1)
        before, after = inverse['edits'][0]
        self.assertEqual(before.replace(Q.CLASSIFICATION_TARGET, Q.TARGET), after)
        self.assertIn('ServerHandler::list_tools', (HERE / 'reference/observer.rs').read_text())
        self.assertIn('ServerHandler::get_info', (HERE / 'reference/observer.rs').read_text())

    def test_reference_package_has_exact_complete_sources(self):
        reference = HERE / 'reference'
        package = Q.parse((reference / 'source_manifest.json').read_bytes())
        self.assertEqual(set(package), {'capture_current137.py', 'main.rs', 'observer.rs'})
        for name, expected in package.items():
            self.assertEqual(Q.pin((reference / name).read_bytes()), expected)
        parsed = ast.parse((reference / 'capture_current137.py').read_bytes())
        calls = [node for node in ast.walk(parsed) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'run']
        self.assertIn(1800, [node.args[-1].value for node in calls if isinstance(node.args[-1], ast.Constant)])


def strict_result(result, expected):
    return (type(expected) is int and expected > 0 and result.wasSuccessful()
        and result.testsRun == expected and not (result.skipped or result.expectedFailures or result.unexpectedSuccesses))


def main():
    global AUTHOR, CAPTURED, NAMES_RAW, ORIGINAL_QUALIFIER
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    old = runtime / 'authoring/current_catalog137_v1'
    AUTHOR = module('_retained_classification_author', old / 'author_policy.py')
    CAPTURED = {name: (runtime.parent / name).read_bytes() for name in AUTHOR.PINS}
    NAMES_RAW = (runtime / Q.NAMES).read_bytes()
    ORIGINAL_QUALIFIER = (old / 'qualify_current.py').read_bytes()
    PRIOR.NAMES = Q.parse(NAMES_RAW)
    PRIOR.ORIGINALS = {name: (runtime / Q.OLD / name).read_bytes() for name in
        ('reference/verify.py', 'qualify_catalog_policy.py', 'read_catalog.py', 'qualify_controls.py')}
    suite = unittest.TestSuite((
        unittest.defaultTestLoader.loadTestsFromTestCase(PRIOR.NativeSourceControls),
        unittest.defaultTestLoader.loadTestsFromTestCase(CurrentInputControls)))
    expected = suite.countTestCases()
    Q.require(expected == 35, 'all original 23 and new 12 source controls required')
    args.output.mkdir(mode=0o700)
    with (args.output / 'source-controls.stderr').open('w') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    passed = strict_result(result, expected)
    report = {'schema': 'hepta.runtime.current137-6b-source-controls.v2', 'passed': passed,
        'expected': expected, 'tests_run': result.testsRun, 'failures': len(result.failures),
        'errors': len(result.errors), 'skipped': len(result.skipped),
        'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses),
        'actual_native_calls': 0, 'actual_Rust_observations': 0,
        'historical_classification': Q.CLASSIFICATION_TARGET, 'actual_metadata_target': Q.TARGET,
        'source': Q.pin((HERE / 'qualify_current.py').read_bytes())}
    (args.output / 'SOURCE_CONTROLS.json').write_bytes(Q.encode(report))
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if passed else 1)


if __name__ == '__main__':
    main()

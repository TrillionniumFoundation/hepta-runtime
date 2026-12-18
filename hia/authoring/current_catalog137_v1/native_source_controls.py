#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source, custody and real subprocess deadline controls; no HIA entries."""
from __future__ import annotations

import argparse
import ast
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
RAW = (HERE / 'qualify_current.py').read_bytes()
Q = types.ModuleType('_catalog137_native_source_controls')
Q.__file__ = str(HERE / 'qualify_current.py')
exec(compile(RAW, Q.__file__, 'exec', dont_inherit=True), Q.__dict__)
ORIGINALS = {}
NAMES = None


def observations():
    base = {'target_commit': Q.TARGET,
        'raw_tool_wires': [json.dumps({'name': name, 'inputSchema': {'type': 'object'}}) for name in NAMES['tool_names']],
        **{key: copy.deepcopy(NAMES[key]) for key in ('runtime_tool_names', 'hia_tool_names', 'weight_tool_names')}}
    return {profile: copy.deepcopy(base) for profile in ('disabled', *(str(i) for i in range(8)))}


class NativeSourceControls(unittest.TestCase):
    def test_all_original_sources_reverse_exactly(self):
        derived, inverse = Q.derive(ORIGINALS)
        self.assertEqual(set(derived), set(ORIGINALS))
        for name, raw in derived.items():
            text = raw.decode()
            for before, after in reversed(inverse[name]['edits']):
                self.assertEqual(text.count(after), 1)
                text = text.replace(after, before, 1)
            self.assertEqual(text.encode(), ORIGINALS[name])
            self.assertTrue(inverse[name]['whole_original_source_inverse_exact'])

    def test_unchanged_403_control_source(self):
        derived, inverse = Q.derive(ORIGINALS)
        self.assertEqual(derived['qualify_controls.py'], ORIGINALS['qualify_controls.py'])
        self.assertEqual(inverse['qualify_controls.py']['edits'], [])

    def test_parser_and_native_call_functions_unchanged(self):
        derived, _ = Q.derive(ORIGINALS)
        original = ast.parse(ORIGINALS['qualify_catalog_policy.py'])
        current = ast.parse(derived['qualify_catalog_policy.py'])
        functions = lambda tree: {node.name: ast.dump(node) for node in tree.body if isinstance(node, ast.FunctionDef)}
        before, after = functions(original), functions(current)
        self.assertEqual(before.keys(), after.keys())
        for name in before:
            if name != 'run':
                self.assertEqual(before[name], after[name], name)

    def test_full_mutable_buffer_reader_functions_unchanged(self):
        derived, _ = Q.derive(ORIGINALS)
        originals = {node.name: ast.dump(node) for node in ast.parse(ORIGINALS['read_catalog.py']).body
                     if isinstance(node, ast.FunctionDef)}
        current = {node.name: ast.dump(node) for node in ast.parse(derived['read_catalog.py']).body
                   if isinstance(node, ast.FunctionDef)}
        for name in ('read_call', 'policy_calls', 'controls_check', 'evidence_controls_check'):
            self.assertEqual(originals[name], current[name])

    def test_original_native_budgets_and_complete_counts(self):
        self.assertEqual(Q.TIMEOUTS, {'reference-readback': 180, 'native-build': 300,
            'native-matrix': 180, 'native-controls': 180, 'complete-readback': 180})
        self.assertEqual(137 * 3 + 18 * 5, 501)
        self.assertEqual(501 + 403, 904)
        self.assertEqual([row[2] for row in Q.SOURCES], ['standard', 'serde-json.v1', 'serde-json.v1'])

    def test_actual_observation_domain_is_complete(self):
        value = Q.declaration_asset(observations(), NAMES)
        self.assertEqual(len(value['raw_tool_wires']), 137)
        self.assertEqual(value['hia_tool_names'], NAMES['hia_tool_names'])
        self.assertNotIn('list_cases', value)
        self.assertNotIn('result_wire', value)

    def test_actual_metadata_disagreement_is_refused(self):
        observed = observations()
        observed['7']['raw_tool_wires'][0] += ' '
        with self.assertRaises(ValueError):
            Q.declaration_asset(observed, NAMES)

    def test_observed_classification_disagreement_is_refused(self):
        observed = observations()
        for value in observed.values():
            value['hia_tool_names'].remove('hia_slot_status')
        with self.assertRaises(ValueError):
            Q.declaration_asset(observed, NAMES)

    def test_missing_or_extra_profile_is_refused(self):
        for key in ('disabled', '7'):
            observed = observations()
            del observed[key]
            with self.assertRaises(ValueError):
                Q.declaration_asset(observed, NAMES)
        observed = observations()
        observed['8'] = observed['7']
        with self.assertRaises(ValueError):
            Q.declaration_asset(observed, NAMES)

    def test_corrupt_original_transform_is_refused(self):
        changed = dict(ORIGINALS)
        changed['read_catalog.py'] = changed['read_catalog.py'].replace(b'== (216,119,17,18,90,498)', b'== (216,119,17,18,90,497)')
        with self.assertRaises(ValueError):
            Q.derive(changed)

    def test_original_capture_rechecks_raw_and_inode(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'source'
            path.write_bytes(b'complete source\n')
            capture = Q.Capture()
            self.assertEqual(capture.take(path), b'complete source\n')
            capture.recheck()
            replacement = Path(folder) / 'replacement'
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
            with self.assertRaises(ValueError):
                capture.recheck()
            with self.assertRaises(ValueError):
                capture.take(path)

    def test_late_byte_change_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'source'
            path.write_bytes(b'complete source\n')
            capture = Q.Capture()
            capture.take(path)
            path.write_bytes(b'changed source\n')
            with self.assertRaises(ValueError):
                capture.recheck()

    def test_special_files_never_enter_complete_reader(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            source.write_bytes(b'input')
            alias = root / 'alias'
            alias.symlink_to(source)
            with self.assertRaises(ValueError):
                Q.physical(alias)
            alias.unlink()
            os.link(source, alias)
            with self.assertRaises(ValueError):
                Q.physical(source)
            alias.unlink()
            source.unlink()
            os.mkfifo(source)
            with patch.object(Q.os, 'open', side_effect=AssertionError('must refuse before FIFO open')):
                with self.assertRaises(ValueError):
                    Q.physical(source)

    def test_duplicate_and_nonfinite_json_refused(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(ValueError):
                Q.parse(raw)

    def test_captured_import_rejects_wrong_path(self):
        source = types.ModuleType('_original')
        source.value = 7
        imports = Q.captured_import(source, Path('/fixed/verify.py'))
        with self.assertRaises(ValueError):
            imports.util.spec_from_file_location('_wrong', Path('/other/verify.py'))
        spec = imports.util.spec_from_file_location('_right', Path('/fixed/verify.py'))
        selected = imports.util.module_from_spec(spec)
        spec.loader.exec_module(selected)
        self.assertEqual(selected.value, 7)

    def test_captured_source_survives_actual_path_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'source.py'
            path.write_bytes(b'value = 7\n')
            raw, _ = Q.physical(path)
            replacement = Path(folder) / 'replacement.py'
            replacement.write_bytes(b'raise RuntimeError("replacement executed")\n')
            replacement.replace(path)
            name = '_catalog137_actual_captured_control'
            try:
                module = Q.source_module(name, path, raw)
                self.assertEqual(module.value, 7)
            finally:
                sys.modules.pop(name, None)

    def test_failed_captured_module_is_removed(self):
        name = '_catalog137_failed_captured_control'
        with self.assertRaises(RuntimeError):
            Q.source_module(name, Path('/fixed/failure.py'), b'raise RuntimeError("original failure")\n')
        self.assertNotIn(name, sys.modules)

    def test_child_bootstrap_executes_captured_bytes_after_path_removal(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'entry.py'
            original = b'import json\nprint(json.dumps({"marker":__hia_current137_executed_source_sha256__,"value":7}))\n'
            path.write_bytes(original)
            entry = Q.captured_entry(path, original)
            path.unlink()
            run = subprocess.run([sys.executable, '-I', '-B', '-c', entry], capture_output=True, timeout=5)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(Q.parse(run.stdout), {'marker': Q.pin(original)['sha256'], 'value': 7})

    def test_unselected_entry_is_refused_before_output_or_process(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'never-created'
            with patch.object(Q, 'admitted_entry', side_effect=ValueError('unselected source')), \
                    patch.object(Q.subprocess, 'Popen', side_effect=AssertionError('must not launch')):
                with self.assertRaises(ValueError):
                    Q.supervise(types.SimpleNamespace(output=out))
            self.assertFalse(out.exists())

    def test_all_modules_close_despite_original_close_error(self):
        calls = []
        def broken():
            calls.append('broken')
            raise RuntimeError('original close failed')
        modules = [types.SimpleNamespace(close=lambda: calls.append('first')),
                   types.SimpleNamespace(close=broken),
                   types.SimpleNamespace(close=lambda: calls.append('last'))]
        with self.assertRaises(BaseExceptionGroup) as caught:
            Q.close_modules(modules)
        self.assertEqual(calls, ['last', 'broken', 'first'])
        self.assertEqual(len(caught.exception.exceptions), 1)

    def run_child_control(self, code, budgets=None):
        original = subprocess.Popen
        children = []
        def launch(command, **kwargs):
            write_fd = kwargs['pass_fds'][0]
            process = original([sys.executable, '-I', '-B', '-c', code, str(write_fd)], **kwargs)
            children.append(process)
            return process
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'qualification'
            selected = budgets or Q.TIMEOUTS
            with patch.object(Q.subprocess, 'Popen', side_effect=launch), patch.dict(Q.TIMEOUTS, selected, clear=True), \
                    patch.object(Q, 'admitted_entry', return_value=('source control fixture', Q.pin(b'fixture'))):
                with self.assertRaises(ValueError):
                    Q.supervise(types.SimpleNamespace(output=out))
            report = Q.parse((out / 'PROCESS.json').read_bytes())
            self.assertEqual(report['status'], 'FAIL')
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
            return report, children[0].pid

    def test_actual_hung_child_is_killed_and_reaped(self):
        code = 'import os,sys,time,json\nf=os.fdopen(int(sys.argv[1]),"w",buffering=1)\nf.write(json.dumps({"event":"start","phase":"reference-readback","timeout_seconds":0.15})+"\\n")\nf.flush()\ntime.sleep(5)\n'
        budgets = dict(Q.TIMEOUTS, **{'reference-readback': 0.15})
        report, pid = self.run_child_control(code, budgets)
        self.assertEqual(report['exit_code'], -9)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_zero_exit_without_complete_phases_is_refused(self):
        report, _ = self.run_child_control('import os,sys\nos.close(int(sys.argv[1]))\n')
        self.assertIn('complete native phase inventory required', report['error'])

    def test_changed_original_phase_budget_is_refused(self):
        code = 'import os,sys,json\nf=os.fdopen(int(sys.argv[1]),"w",buffering=1)\nf.write(json.dumps({"event":"start","phase":"reference-readback","timeout_seconds":181})+"\\n")\nf.close()\n'
        report, _ = self.run_child_control(code)
        self.assertIn('original phase order or budget differs', report['error'])


def main():
    global NAMES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    for name in ('reference/verify.py', 'qualify_catalog_policy.py', 'read_catalog.py', 'qualify_controls.py'):
        ORIGINALS[name] = (args.runtime / Q.OLD / name).read_bytes()
    NAMES = Q.parse((args.runtime / Q.NAMES).read_bytes())
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NativeSourceControls)
    expected = suite.countTestCases()
    Q.require(expected == 23, 'complete 23 source/process control inventory required')
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = result.wasSuccessful() and result.testsRun == expected and not (result.skipped or result.expectedFailures or result.unexpectedSuccesses)
    report = {'schema': 'hepta.runtime.current137-native-source-controls.v1', 'passed': passed,
        'expected': expected, 'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skipped': len(result.skipped), 'expected_failures': len(result.expectedFailures),
        'unexpected_successes': len(result.unexpectedSuccesses), 'HIA_target_calls': 0,
        'source': Q.pin(RAW), 'originals': {name: Q.pin(raw) for name, raw in ORIGINALS.items()}}
    args.output.write_bytes(Q.encode(report))
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if passed else 1)


if __name__ == '__main__':
    main()

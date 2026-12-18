#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('_ordinary_slot_qualification_controlled', HERE / 'qualify.py')
q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(q)


class ActualCustodyTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.root = Path(self.area.name).resolve()
        self.path = self.root / 'source.py'
        self.path.write_bytes(b"print('captured original')\n")

    def tearDown(self):
        self.area.cleanup()

    def test_same_bytes_new_inode_rejected(self):
        owner = q.Capture(); raw = owner.take(self.path)
        replacement = self.root / 'replacement'
        replacement.write_bytes(raw)
        replacement.replace(self.path)
        with self.assertRaises(ValueError): owner.recheck()

    def test_repeated_take_cannot_replace_original(self):
        owner = q.Capture(); owner.take(self.path)
        self.path.write_bytes(b'changed\n')
        with self.assertRaises(ValueError): owner.take(self.path)

    def test_symlink_rejected(self):
        link = self.root / 'link'
        link.symlink_to(self.path)
        with self.assertRaises(ValueError): q.physical(link)

    def test_fifo_rejected_without_writer(self):
        path = self.root / 'fifo'
        os.mkfifo(path)
        with self.assertRaises(ValueError): q.physical(path)

    def test_wrong_pin_rejected(self):
        with self.assertRaises(ValueError): q.Capture().take(self.path, {'bytes': 1, 'sha256': '0' * 64})

    def test_captured_entry_survives_replaced_path(self):
        raw = self.path.read_bytes()
        command = q.captured_command(self.path, raw)
        self.path.write_bytes(b"raise RuntimeError('replacement must not execute')\n")
        done = subprocess.run([sys.executable, '-I', '-B', '-c', command], capture_output=True, timeout=10)
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b'captured original\n', b''))

    def test_captured_entry_survives_deleted_path(self):
        raw = self.path.read_bytes()
        command = q.captured_command(self.path, raw)
        self.path.unlink()
        done = subprocess.run([sys.executable, '-I', '-B', '-c', command], capture_output=True, timeout=10)
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b'captured original\n', b''))


class CompleteWireTests(unittest.TestCase):
    def wire(self, response=None):
        response = response or {'status': 'completed', 'result': {'present': False}}
        return {'ok': True, 'result': {'wire_json': json.dumps({'structuredContent': response,
            'content': [{'type': 'text', 'text': json.dumps(response)}],
            'isError': response['status'] in ('unknown', 'rejected')})}}

    def altered(self, change):
        value = self.wire()
        wire = json.loads(value['result']['wire_json'])
        change(wire)
        value['result']['wire_json'] = json.dumps(wire)
        return value

    def test_complete_wire_accepts_original_text_and_structure(self):
        response, raw = q.checked_wire(self.wire())
        self.assertIs(response['result']['present'], False)
        self.assertIsInstance(raw, bytes)

    def test_rejected_domain_requires_error_bit(self):
        response, _ = q.checked_wire(self.wire({'status': 'rejected', 'error': {'code': 'E_HIA_LEASE'}}))
        self.assertEqual(response['status'], 'rejected')

    def test_actual_validator_rejection_not_success(self):
        with self.assertRaises(ValueError): q.checked_wire({'ok': False, 'error': 'exact original validator refusal'})

    def test_text_bool_integer_difference_rejected(self):
        value = self.altered(lambda wire: wire['content'][0].update(text=json.dumps({'status': 'completed', 'result': {'present': 0}})))
        with self.assertRaises(ValueError): q.checked_wire(value)

    def test_missing_error_bit_rejected(self):
        value = self.altered(lambda wire: wire.pop('isError'))
        with self.assertRaises(ValueError): q.checked_wire(value)

    def test_second_text_block_rejected(self):
        value = self.altered(lambda wire: wire['content'].append({'type': 'text', 'text': 'foreign'}))
        with self.assertRaises(ValueError): q.checked_wire(value)


def main():
    output = Path(sys.argv[1])
    output.mkdir(parents=True, exist_ok=False)
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    expected = suite.countTestCases()
    with (output / 'source-controls.stderr').open('w') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    passed = (expected == 13 and result.testsRun == expected and not result.failures and not result.errors
              and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    report = {'schema': 'hepta.runtime.slot-result-provider-source-controls.v1',
        'status': 'SOURCE_ONLY_PASS' if passed else 'FAIL', 'expected_tests': expected,
        'testsRun': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skips': len(result.skipped), 'expectedFailures': len(result.expectedFailures),
        'unexpectedSuccesses': len(result.unexpectedSuccesses), 'Rust_compiles': 0,
        'HIA_target_calls': 0, 'ordinary_Worker_calls': 0, 'production_activated': False}
    (output / 'SOURCE_CONTROLS.json').write_bytes(q.encode(report))
    print(json.dumps(report), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())

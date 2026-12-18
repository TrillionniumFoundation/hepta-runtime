#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite source and protocol controls; this runner executes no HIA image."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time
import types
import unittest


def module(name, path):
    raw = path.read_bytes()
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


class Workspace(dict):
    def __len__(self):
        return 4096 + (100 << 20)


class SourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = (RUNTIME / AUTHOR.OLD_PSEUDO).read_bytes()
        cls.current, cls.relation = AUTHOR.derive_pseudo(cls.old)
        cls.names = AUTHOR.parse((RUNTIME / AUTHOR.NAMES).read_bytes())
        cls.constants = AUTHOR.parse((RUNTIME / AUTHOR.OLD_COMPOSITION).read_bytes())['constants']
        cls.current_namespace = cls.namespace(cls.current)
        cls.old_namespace = cls.namespace(cls.old)

    @classmethod
    def namespace(cls, raw):
        def put(buffer, offset, value):
            buffer[offset] = value
        def grow(output, kind, size):
            output[:32] = b'HGRWS002' + struct.pack('<3Q', kind, size, 0)
            return 0xffffffd0
        ns = dict(cls.constants, readbuf=object, mutbuf=object, u32=int, u64=int,
            length=len, load=lambda b, n: struct.unpack_from('<Q', b, n)[0],
            get=lambda b, n: b.get(n, 0), put=put, grow=grow)
        exec(compile(raw, '<captured-catalog-protocol>', 'exec', dont_inherit=True), ns)
        return ns

    def invoke(self, profile, flags=1, modern=0, namespace=None, workspace=None, stage=0, returned=0):
        query = b'HRMCD002' + struct.pack('<4Q', 7, modern, flags, profile)
        source = b'HFCAPQ01' + struct.pack('<3Q', stage, len(query), returned) + query
        output = bytearray(b'\xa7' * 64)
        work = Workspace() if workspace is None else workspace
        result = (namespace or self.current_namespace)['entry'](source, output, work)
        return result, bytes(output), work

    def observations(self):
        tools = [json.dumps({'name': name, 'description': 'source-only control',
                  'inputSchema': {'type': 'object'}}, separators=(',', ':'))
                 for name in self.names['tool_names']]
        baseline = {'target_commit': AUTHOR.TARGET[0], 'raw_tool_wires': tools,
            **{key: self.names[key] for key in ('runtime_tool_names', 'weight_tool_names', 'hia_tool_names')}}
        return {key: copy.deepcopy(baseline) for key in ('disabled', *(str(i) for i in range(8)))}

    def test_full_original_pseudo_inverse_exact(self):
        raw = self.current.decode()
        for before, after in reversed(AUTHOR.PSEUDO_EDITS):
            raw = raw.replace(after, before, 1)
        self.assertEqual(raw.encode(), self.old)
        self.assertEqual(len(self.relation['edits']), 3)

    def test_historical_pseudo_still_accepts_original_profiles(self):
        for profile in (11, 136):
            self.assertEqual(self.invoke(profile, namespace=self.old_namespace)[0], 0xffffffb1)

    def test_new_presence_profile12_has_only_original_presence_flag_domain(self):
        for flags in (0, 1):
            self.assertEqual(self.invoke(12, flags)[0], 0xffffffb1)
        for flags in (2, 3, 15, 16):
            self.assertEqual(self.invoke(12, flags)[:2], (0xffffffff, b'\xa7' * 64))

    def test_new_complete_profile137_retains_all_nine_flag_shapes(self):
        for flags in (0, *range(1, 16, 2)):
            for modern in (0, 1):
                self.assertEqual(self.invoke(137, flags, modern)[0], 0xffffffb1)

    def test_new_complete_profile137_rejects_invalid_flag_shapes(self):
        for flags in (2, 4, 6, 8, 10, 12, 14, 16, 0xffffffffffffffff):
            code, output, workspace = self.invoke(137, flags)
            self.assertEqual((code, output, dict(workspace)), (0xffffffff, b'\xa7' * 64, {}))

    def test_old_catalog_profiles_are_not_relabelled(self):
        for profile in (11, 136, 0, 0xffffffffffffffff):
            code, output, workspace = self.invoke(profile)
            self.assertEqual((code, output, dict(workspace)), (0xffffffff, b'\xa7' * 64, {}))

    def test_invalid_modern_refuses_before_publication(self):
        for profile in (12, 137):
            self.assertEqual(self.invoke(profile, modern=2)[:2], (0xffffffff, b'\xa7' * 64))

    def test_original_non_catalog_fallback_is_unchanged(self):
        source = b'HFCAPQ01' + struct.pack('<3Q', 0, 24, 0) + b'HRMCD002' + struct.pack('<2Q', 8, 1)
        for ns in (self.old_namespace, self.current_namespace):
            output, workspace = bytearray(b'\xa7' * 64), Workspace()
            self.assertEqual(ns['entry'](source, output, workspace), 0xffffffb2)
            self.assertEqual((bytes(output), dict(workspace)), (b'\xa7' * 64, {}))

    def test_short_workspace_keeps_original_exact_growth(self):
        output = bytearray(b'\xa7' * 64)
        source = b'HFCAPQ01' + struct.pack('<3Q', 0, 40, 0) + b'HRMCD002' + struct.pack('<4Q', 7, 0, 1, 137)
        work = bytearray(b'\x59' * 128)
        self.assertEqual(self.current_namespace['entry'](source, output, work), 0xffffffd0)
        self.assertEqual(output, b'HGRWS002' + struct.pack('<3Q', 1, self.constants['TOTAL'], 0) + b'\xa7' * 32)
        self.assertEqual(work, b'\x59' * 128)

    def test_child_count138_rejects_with_entire_state_unchanged(self):
        w = Workspace({0: 2, 8: 2, 16: 0, 72: 1, 80: 0,
            self.constants['REPLY']: self.constants['POLICY_REPLY'],
            self.constants['REPLY'] + 24: 0,
            self.constants['REPLY'] + 32: 138})
        before = dict(w)
        self.assertEqual(self.invoke(137, workspace=w, stage=1, returned=64)[:2], (0xffffffff, b'\xa7' * 64))
        self.assertEqual(dict(w), before)

    def test_original_pseudo_comment_or_guard_drift_is_rejected(self):
        for raw in (self.old + b'\n', self.old.replace(b'code < 64', b'code < 63', 1)):
            with self.assertRaises(ValueError):
                AUTHOR.derive_pseudo(raw)

    def test_complete_declarations_preserve_each_original_json_byte(self):
        observations = self.observations()
        raw, asset = AUTHOR.declarations_from_observations(WITNESS, observations, self.names)
        self.assertEqual(raw, ('[' + ','.join(observations['disabled']['raw_tool_wires']) + ']').encode())
        self.assertEqual((len(AUTHOR.parse(raw)), len(asset['hia_tool_names'])), (137, 12))

    def test_missing_actual_observation_is_rejected(self):
        observations = self.observations(); del observations['7']
        with self.assertRaises(ValueError):
            AUTHOR.declarations_from_observations(WITNESS, observations, self.names)

    def test_schema_byte_drift_between_observed_profiles_is_rejected(self):
        observations = self.observations(); observations['3']['raw_tool_wires'][0] += ' '
        with self.assertRaises(ValueError):
            AUTHOR.declarations_from_observations(WITNESS, observations, self.names)

    def test_duplicate_actual_tool_name_is_rejected(self):
        observations = self.observations()
        for row in observations.values():
            row['raw_tool_wires'][-1] = row['raw_tool_wires'][0]
        with self.assertRaises(ValueError):
            AUTHOR.declarations_from_observations(WITNESS, observations, self.names)

    def test_wrong_runtime_metadata_identity_is_rejected(self):
        observations = self.observations(); observations['5']['target_commit'] = '0' * 40
        with self.assertRaises(ValueError):
            AUTHOR.declarations_from_observations(WITNESS, observations, self.names)

    def test_hia_slot_status_cannot_be_omitted_from_current_domain(self):
        names = copy.deepcopy(self.names); names['hia_tool_names'].remove('hia_slot_status')
        observations = self.observations()
        for row in observations.values():
            row['hia_tool_names'] = names['hia_tool_names']
        with self.assertRaises(ValueError):
            AUTHOR.declarations_from_observations(WITNESS, observations, names)

    def test_metadata_order_is_not_repaired_by_sorting(self):
        observations = self.observations()
        for row in observations.values():
            row['raw_tool_wires'].reverse()
        with self.assertRaises(ValueError):
            AUTHOR.declarations_from_observations(WITNESS, observations, self.names)

    def test_duplicate_json_member_is_rejected(self):
        with self.assertRaises(ValueError):
            AUTHOR.parse('{"name":"first","name":"second"}')

    def test_nonfinite_json_is_rejected(self):
        for raw in ('NaN', 'Infinity', '-Infinity'):
            with self.assertRaises(ValueError):
                AUTHOR.parse(raw)


def run():
    global AUTHOR, WITNESS, RUNTIME
    p = argparse.ArgumentParser()
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--witness', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    RUNTIME = args.runtime.resolve(strict=True)
    AUTHOR = module('_catalog137_composition_author_controls', Path(__file__).with_name('author_pipeline.py'))
    witness = args.witness.resolve(strict=True)
    if AUTHOR.pin(witness.read_bytes()) != AUTHOR.REFERENCE_SOURCE_PIN:
        raise ValueError('actual complete source witness differs')
    WITNESS = module('_catalog137_original_metadata_controls', witness)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SourceControls)
    expected = suite.countTestCases()
    started = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    accepted = (expected == 20 and result.testsRun == expected and result.wasSuccessful()
                and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    report = {'schema': 'hepta.runtime.current137-composition-source-controls.v1',
        'status': 'PASS' if accepted else 'FAIL', 'expected_tests': expected, 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses),
        'seconds': time.monotonic() - started, 'actual_HIA_entry_calls': 0,
        'native_qualified': False, 'old_profiles_relabelled': False}
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'SOURCE_CONTROLS.json').write_bytes(AUTHOR.encode(report))
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if accepted else 1)


if __name__ == '__main__':
    run()

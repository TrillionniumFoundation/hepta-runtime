# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Deterministic collect() data integration controls; zero native executions.

Only the two native-producing modules and their explicit constants are replaced
by named data fixtures. The complete collector, actual Git source inventory,
all eight member records, every qualification row, file reads and final output
custody run normally. No fixture binary is executable machine code.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

COLLECTOR = Path(os.environ.get('HIA_LEGACY_COLLECTOR_UNDER_TEST',
    str(Path(__file__).with_name('build_legacy_baseline.py')))).resolve(strict=True)


def load_collector():
    spec = importlib.util.spec_from_file_location('_legacy_collect_data_control', COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CompleteDataFixture:
    """Every consumed original field is explicit, wholly synthetic test data."""
    def __init__(self, base, collector):
        self.c = collector
        self.runtime, self.hepta = base / 'runtime', base / 'hepta'
        self.runtime.mkdir(); self.hepta.mkdir()
        self.generation = b'NONEXECUTABLE DATA: legacy generation fixture\n'
        self.helper = b'NONEXECUTABLE DATA: service helper fixture\n'
        self.reference = b'# Explicit test-only reference fixture. Never executed.\n'
        self.identity = {'commit': '1' * 40, 'tree': '2' * 40, 'files': {'fixture': collector.pin(self.generation)['sha256']}}
        self.calls = {'bootstrap': 0, 'constructor': 0, 'recheck': 0, 'qualification': 0, 'native': 0}
        sources = {'scripts/hia_native_build.py': b'# Mock module: no native execution.\n',
                   'scripts/public_hia_service_build.py': b'# Mock module: no native execution.\n',
                   collector.REFERENCE_PATH: self.reference}
        for layout in collector.LAYOUTS.values():
            for stem in layout.values():
                sources['native/' + stem + '.hepta'] = ('DATA FIXTURE SOURCE ' + stem + '\n').encode()
        for name, raw in sources.items():
            self.put_bytes(self.runtime / name, raw)
        self.sources = sources
        subprocess.run(['git', 'init', '-q', str(self.runtime)], check=True)
        subprocess.run(['git', '-C', str(self.runtime), 'add', '.'], check=True)
        subprocess.run(['git', '-C', str(self.runtime), '-c', 'user.name=HIA data control', '-c',
            'user.email=hia-data-control@invalid', 'commit', '-qm', 'complete source fixture'], check=True)
        self.expected = {key: collector.git(self.runtime, 'rev-parse', arg).decode().strip()
                         for key, arg in [('commit', 'HEAD'), ('tree', 'HEAD^{tree}')]}
        self.native = types.ModuleType('hia_native_build')
        self.native.__file__ = str(self.runtime / 'scripts/hia_native_build.py')
        self.native.HEPTA_COMMIT, self.native.HEPTA_TREE = self.identity['commit'], self.identity['tree']
        self.native.HEPTA_GENERATION_SHA256 = collector.pin(self.generation)['sha256']
        fixture = self

        class DataNativeBuild:
            def __init__(self, hepta, output):
                self.hepta, self.root = hepta, output
                self.identity = fixture.identity
                self.root.mkdir(parents=True)

            def bootstrap(self):
                fixture.calls['bootstrap'] += 1
                root = self.root / 'bootstrap'; root.mkdir()
                for name in ('B1', 'B2', 'B3'):
                    fixture.put_bytes(root / (name + '.image.bin'), fixture.generation)
                fixture.put_json(root / 'bootstrap.json', {
                    'schema': 'hepta.runtime.native-bootstrap.v1', 'dependency': self.identity,
                    'qualification': 'development_fixed_point', 'matching_source_cold_qualified': False,
                    'generation_sha256': fixture.native.HEPTA_GENERATION_SHA256,
                    'generation_receipts': [{'label': name, 'data_fixture_only': True} for name in ('B1','B2','B3')],
                    'seed_receipt': {'data_fixture_only': True}, 'data_fixture_only': True})
                fixture.put_bytes(root / 'seed.stdout.log', b'DATA FIXTURE ONLY\n')
                fixture.put_bytes(root / 'seed.stderr.log', b'')
                return root / 'B3.image.bin'

            def _recheck(self):
                fixture.calls['recheck'] += 1

        self.native.NativeBuild = DataNativeBuild
        self.retained = types.ModuleType('public_hia_service_build')
        self.retained.__file__ = str(self.runtime / 'scripts/public_hia_service_build.py')
        self.retained.build_linux_helper = self.construct

    @staticmethod
    def put_bytes(path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def put_json(self, path, value):
        self.put_bytes(path, self.c.encode(value))

    def construct(self, runtime, build, output):
        self.calls['constructor'] += 1
        area = output / 'public-service-helper-fresh'; area.mkdir()
        result = {'schema': 'hepta.runtime.public-service-helper.fresh-source-build.v1',
            'status': 'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', 'fresh_module_compiles': 8,
            'runtime_hia_image_instances': 8, 'compiler_image_sha256': self.native.HEPTA_GENERATION_SHA256,
            'public_route_qualified': False, 'darwin_qualified': False, 'data_fixture_only': True,
            'source_inputs': {name: self.c.pin(raw) for name, raw in self.sources.items()}, 'processes': []}
        module_paths = {}
        for part, layout in self.c.LAYOUTS.items():
            directory = area / part; directory.mkdir()
            bootstrap = directory / 'build/bootstrap'; bootstrap.mkdir(parents=True)
            for name in ('B1.image.bin','B2.image.bin','B3.image.bin','bootstrap.json'):
                shutil.copyfile(build.root / 'bootstrap' / name, bootstrap / name)
            members = {}
            for label, stem in layout.items():
                name = ('service-probe-' if part == 'actor' else 'service-status-') + label
                folder = directory / 'build/modules' / name; folder.mkdir(parents=True)
                source = self.sources['native/' + stem + '.hepta']
                image = ('NONEXECUTABLE DATA IMAGE ' + name + '\n').encode()
                self.put_bytes(folder / (name + '.hepta'), source)
                self.put_bytes(folder / 'module.image.bin', image)
                self.put_bytes(directory / (label + '.bin'), image)
                manifest = {'schema': 'hepta.runtime.native-module.v1', 'name': name,
                    'compiler_commit': self.identity['commit'], 'compiler_sha256': self.native.HEPTA_GENERATION_SHA256,
                    'source': name + '.hepta', 'source_sha256': self.c.pin(source)['sha256'],
                    'image': 'module.image.bin', 'image_sha256': self.c.pin(image)['sha256'],
                    'standalone': None, 'buffer_profile': 'history.v1', 'data_fixture_only': True}
                self.put_json(folder / 'manifest.json', manifest)
                self.put_json(folder / 'build.json', {'compiler_dependency': self.identity, 'data_fixture_only': True})
                module_paths[part + '/' + label] = folder / 'manifest.json'
                members[label] = {'source': self.c.pin(source), 'image': self.c.pin(image),
                                  'manifest': self.c.short_pin(folder / 'manifest.json')}
            details = {'members': members, 'whole_original_inverse_exact': True,
                       'runtime_dependencies': [], 'semantic_python_fallback': False, 'data_fixture_only': True}
            self.put_json(directory / 'BUILD.json', details); result[part] = details
            self.put_bytes(area / (part + '.stdout'), self.c.encode(details))
            self.put_bytes(area / (part + '.stderr'), b'')
            process = {'timeout_seconds': 600, 'returncode': 0, 'timed_out': False,
                'stdout': self.c.short_pin(area / (part + '.stdout')),
                'stderr': self.c.short_pin(area / (part + '.stderr')), 'data_fixture_only': True}
            result['processes'].append(process)
            self.put_json(area / (part + '.process.json'), process)
        binary = area / 'helper/service-status-helper'
        self.put_bytes(binary, self.helper); result['executable'] = self.c.pin(self.helper)
        self.qualifications(area / 'helper', module_paths, result['helper']['members'])
        self.put_json(area / 'BUILD.json', result)
        return binary, result

    def qualifications(self, helper, paths, members):
        c = self.c
        policy_rows = [{'case': str(i), 'actual': i, 'expected': i, 'exact': True} for i in range(328)]
        self.put_json(helper / 'policy/observations.json', policy_rows)
        self.put_json(helper / 'policy/RESULT.json', {'cases': 328, 'exact': True,
            'native_image_executed': True, 'semantic_fallback': False, 'public_route_qualified': False,
            'observations_sha256': c.short_pin(helper / 'policy/observations.json')['sha256'],
            'command_manifest': c.short_pin(paths['helper/command'])['sha256'],
            'controller_manifest': c.short_pin(paths['helper/controller'])['sha256'], 'data_fixture_only': True})
        observed = [{'case': str(i), 'actual_utf8': '{"v":' + str(i) + '}', 'expected': {'v': i},
                     'exact_value': True, 'exact_canonical': True} for i in range(490)]
        controls = [{'case': 'invalid-' + str(i), 'returned': 0xffffffff} for i in range(31)]
        controls += [{'case': 'capacity', 'returned': 0xfffffffe} for _ in range(5)]
        for name, rows in [('observations.jsonl', observed), ('controls.jsonl', controls)]:
            self.put_bytes(helper / 'observation' / name, b''.join((json.dumps(row) + '\n').encode() for row in rows))
        self.put_json(helper / 'observation/RESULT.json', {'exact_original_observations': 490,
            'admission_controls': 36, 'passed': True, 'native_image_executed': True,
            'semantic_python_fallback': False, 'public_route_qualified': False,
            'original_sha256': c.REFERENCE['sha256'],
            'manifest_sha256': c.short_pin(paths['helper/observation'])['sha256'],
            'native_image_sha256': members['observation']['image']['sha256'],
            'source_sha256': members['observation']['source']['sha256'],
            'files': {name: c.short_pin(helper / 'observation' / name)
                      for name in ('observations.jsonl', 'controls.jsonl')}, 'data_fixture_only': True})
        for i in range(12):
            raw = ('{"v":' + str(i) + '}').encode().hex()
            self.put_json(helper / 'actual' / ('case-' + str(i) + '.json'), {'case': str(i),
                'exact_value': True, 'exact_canonical': True, 'original_return': 0, 'native_return': 0,
                'native_stdout_hex': raw, 'original_stdout_hex': raw, 'data_fixture_only': True})
        self.put_json(helper / 'actual/invalid.json', [{'returncode': 64, 'stdout_hex': ''} for _ in range(4)])
        lifecycle = {'native_return': 130, 'original_child_gone': True, 'data_fixture_only': True}
        self.put_json(helper / 'actual/cancel.json', lifecycle)
        self.put_json(helper / 'actual/output-owner-closed.json', lifecycle)
        self.put_json(helper / 'actual/RESULT.json', {'original_differentials': 12, 'invalid_requests': 4,
            'all_exact_values': True, 'all_exact_canonical': True, 'actual_systemctl_executed': True,
            'dynamic_capture': True, 'application_capture_byte_cap': None,
            'native_image_executed': True, 'semantic_python_fallback': False, 'public_route_qualified': False,
            'pins': {'helper': c.HELPER['sha256'], 'original': c.REFERENCE['sha256']},
            'cancellation': lifecycle, 'output_owner_closed': lifecycle, 'data_fixture_only': True})


class CollectRawCustodyIntegrationTests(unittest.TestCase):
    def run_fixture(self, change):
        collector = load_collector()
        self.assertTrue(hasattr(collector, 'inventory_unchanged'), 'run against the complete R3 collector')
        with tempfile.TemporaryDirectory(prefix='hia-data-only-collect-') as directory:
            base = Path(directory).resolve()
            fixture = CompleteDataFixture(base, collector)
            args = types.SimpleNamespace(runtime=fixture.runtime, hepta=fixture.hepta, output=base / 'output',
                expected_runtime_commit=fixture.expected['commit'], expected_runtime_tree=fixture.expected['tree'])
            original_validator = collector.validate_qualifications
            mutated = {}

            def complete_semantics_then_change(helper):
                # The actual complete semantic reader runs, with an explicit
                # test-data executable identity, before deterministic injection.
                result = original_validator(helper, expected_helper_pin=collector.HELPER)
                fixture.calls['qualification'] += 1
                if change == 'same-size':
                    path = helper / 'policy/observations.json'
                    before = path.read_bytes()
                    after = before.replace(b'"actual": 0,', b'"actual": 9,', 1)
                    self.assertEqual(len(before), len(after)); self.assertNotEqual(before, after)
                    path.write_bytes(after)
                    mutated.update(before=collector.pin(before), after=collector.pin(after))
                elif change == 'extra-file':
                    path = helper / 'actual/undeclared-observation.bin'
                    self.assertFalse(path.exists()); path.write_bytes(b'DATA ONLY\n')
                    mutated['extra'] = str(path)
                else:
                    self.assertIsNone(change)
                return result

            ordinary_run = subprocess.run

            def git_only(command, *a, **kw):
                # A mistaken switch to a real compiler/target cannot execute.
                self.assertEqual(Path(command[0]).name, 'git', 'native execution is forbidden in this fixture')
                return ordinary_run(command, *a, **kw)

            previous_path, previous_bytecode = sys.path[:], sys.dont_write_bytecode
            try:
                with mock.patch.dict(sys.modules, {'hia_native_build': fixture.native,
                                                  'public_hia_service_build': fixture.retained}), \
                     mock.patch.object(collector, 'LEGACY', {key: fixture.identity[key] for key in ('commit','tree')}), \
                     mock.patch.object(collector, 'GENERATION', fixture.native.HEPTA_GENERATION_SHA256), \
                     mock.patch.object(collector, 'HELPER', collector.pin(fixture.helper)), \
                     mock.patch.object(collector, 'REFERENCE', collector.pin(fixture.reference)), \
                     mock.patch.object(collector, 'validate_qualifications', complete_semantics_then_change), \
                     mock.patch.object(collector.platform, 'system', return_value='Linux'), \
                     mock.patch.object(collector.platform, 'machine', return_value='x86_64'), \
                     mock.patch.object(collector.subprocess, 'run', side_effect=git_only):
                    if change is None:
                        result = collector.collect(args)
                        self.assertIs(result['passed'], True)
                    else:
                        with self.assertRaisesRegex(ValueError, 'complete raw baseline outputs changed during validation'):
                            collector.collect(args)
            finally:
                sys.path[:] = previous_path
                sys.dont_write_bytecode = previous_bytecode
            report = collector.document(args.output / 'BASELINE.json')
            self.assertEqual(fixture.calls['bootstrap'], 1)
            self.assertEqual(fixture.calls['constructor'], 1)
            self.assertEqual(fixture.calls['qualification'], 1)
            self.assertGreaterEqual(fixture.calls['recheck'], 1)
            self.assertEqual(fixture.calls['native'], 0)
            self.assertEqual(report['passed'], change is None)
            self.assertEqual((args.output / 'runtime-source.before.json').read_bytes(),
                             (args.output / 'runtime-source.after.json').read_bytes())
            if change is None:
                inventory = collector.document(args.output / 'RAW_OUTPUTS.json')
                self.assertIn('runtime-source.after.json', inventory['files'])
                self.assertNotIn('RAW_OUTPUTS.json', inventory['files'])
                self.assertNotIn('BASELINE.json', inventory['files'])
                self.assertEqual(len(report['original_manifests']), 8)
                self.assertEqual(set(report['qualifications']), {'policy','observation','actual'})
                self.assertTrue(report['construction']['data_fixture_only'])
            else:
                self.assertFalse((args.output / 'RAW_OUTPUTS.json').exists())
                self.assertNotIn('raw_output_inventory', report)
                self.assertIn('complete raw baseline outputs changed', report['error'])
            if change == 'same-size':
                self.assertEqual(mutated['before']['bytes'], mutated['after']['bytes'])
                self.assertNotEqual(mutated['before']['sha256'], mutated['after']['sha256'])

    def test_only_declared_source_after_file_can_be_added(self):
        self.run_fixture(None)

    def test_same_size_raw_change_after_semantics_refuses_and_reports_false(self):
        self.run_fixture('same-size')

    def test_undeclared_file_after_semantics_refuses_and_reports_false(self):
        self.run_fixture('extra-file')


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not (result.wasSuccessful() and result.testsRun == 3 and not result.skipped
                         and not result.expectedFailures and not result.unexpectedSuccesses))

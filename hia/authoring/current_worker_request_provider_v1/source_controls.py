#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and real-file refusal controls; no HIA image or business entry runs."""
from __future__ import annotations

import argparse
import ast
import base64
import copy
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


component = load('_five_owner_source_component', HERE / 'request_component.py')
prepare = load('_five_owner_source_prepare', HERE / 'prepare.py')
derive = load('_five_owner_source_derive', HERE / 'derive_consumer.py')
original = load('_five_owner_source_original', HERE.parent / 'current_slot_result_provider_v1' / 'qualify.py')


class SourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hia-five-owner-source-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.capture = original.Capture()
        self.source_bytes = {component.SOURCE: b'current complete request source',
                             component.IDENTITY_SOURCE: b'current complete identity source'}
        self.sources = {name: component.pin(raw)['sha256'] for name, raw in self.source_bytes.items()}
        self.sources['other-current-source.hepta'] = '3' * 64
        self.selection = {'compiler_sha256': '4' * 64, 'cold_report_sha256': '5' * 64,
                          'cold_profile': 'original-current-cold', 'source_manifest': self.sources}
        self.request = self.fixture(self.root / 'worker-request', component.REQUEST_COMPONENT)
        self.identity = self.fixture(self.root / 'identity', component.IDENTITY_COMPONENT)

    def fixture(self, root, selected):
        root.mkdir()
        source, schema, build_schema, selector, profile_required = selected
        image = b'not executable; physical source control only'
        (root / 'image.bin').write_bytes(image)
        manifest = {'schema': schema, 'source_sha256': self.sources[source], 'image_path': 'image.bin',
                    'image_sha256': component.pin(image)['sha256'], 'compiler_sha256': '4' * 64}
        receipt = {'status': 'returned', 'abi_status': 0, 'core_u32': len(image), 'source_unchanged': True,
            'forbidden_compiler_modules_loaded': [], 'input_sha256': self.sources[source],
            'input_bytes': len(self.source_bytes[source]), 'artifact_sha256': '4' * 64,
            'format': 'flat-x86-64', 'produced_image': str(root / 'image.bin'),
            'produced_bytes': len(image), 'produced_sha256': component.pin(image)['sha256']}
        build = {'schema': build_schema, 'status': 'NATIVE_CANDIDATE_BUILT', 'manifest': manifest,
            'cold_report_sha256': '5' * 64, 'source_manifest': self.sources,
            'native_compile_receipt': receipt, 'production_activated': False,
            'all_input_equivalence_proved': False, 'whole_stack_rewritten_in_hia': False}
        if profile_required:
            build['profile'] = self.selection['cold_profile']
        else:
            build.update(agent_scalar_identity_application_built=True,
                         whole_agent_protocol_and_persistence_replaced=False)
        (root / 'manifest.json').write_text(json.dumps(manifest))
        (root / 'build.json').write_text(json.dumps(build))
        return root

    def inspect(self, identity=False, capture=None):
        source = component.IDENTITY_SOURCE if identity else component.SOURCE
        method = component.inspect_identity if identity else component.inspect
        return method(capture or self.capture, self.identity if identity else self.request,
                      source_input=component.pin(self.source_bytes[source]), **self.selection)

    def bundle(self):
        request, identity = self.inspect(), self.inspect(True)
        slots = {}
        for index, role in enumerate(('journal', 'slot_ledger', 'slot_result'), 1):
            path = self.root / (role + '.json')
            path.write_text(json.dumps({'retained_original_fixture': role}))
            slots[role] = {'manifest_path': str(path)}
        rows = [(component.SELECTORS[0], identity['identity']['manifest_path'])] + [
            (component.SELECTORS[index], slots[role]['manifest_path'])
            for index, role in enumerate(('journal', 'slot_ledger', 'slot_result'), 1)] + [
            (component.SELECTOR, request['identity']['manifest_path'])]
        value = {'schema': 'hepta.hia.native-helpers.v1', 'target': 'linux-x86_64-lp64',
            'abi': 'hia-byte-six-argument-v1', 'helpers': [{'selector': selector,
                'manifest_path': path, 'manifest_sha256': component.pin(Path(path).read_bytes())['sha256']}
                for selector, path in rows]}
        path = self.root / 'native-helpers.json'
        path.write_text(json.dumps(value))
        return path, value, {'identity': identity, 'slot_identities': slots, 'request': request}

    def test_complete_request_receipt_captures_all_three_original_files(self):
        result = self.inspect()
        self.assertEqual(set(result['files']), {'image', 'manifest', 'build'})
        self.assertEqual(len(self.capture.files), 3)
        self.assertEqual(result['identity']['selector'], component.SELECTOR)
        self.capture.recheck()

    def test_identity_companion_uses_its_own_original_schema(self):
        result = self.inspect(True)
        self.assertEqual(result['identity']['schema'], 'hepta.hia.agent-identity-native.v1')
        with self.assertRaisesRegex(ValueError, 'manifest changed'):
            component.inspect(original.Capture(), self.identity,
                source_input=component.pin(self.source_bytes[component.SOURCE]), **self.selection)

    def test_source_and_cold_scope_cannot_be_transferred(self):
        path = self.request / 'build.json'
        original_raw = path.read_bytes()
        for key, value in (('source_manifest', {**self.sources, 'extra': 'a' * 64}),
                ('cold_report_sha256', '6' * 64), ('profile', 'other'),
                ('production_activated', True), ('all_input_equivalence_proved', True),
                ('whole_stack_rewritten_in_hia', True)):
            changed = json.loads(original_raw); changed[key] = value; path.write_text(json.dumps(changed))
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'matching-source cold'):
                self.inspect(capture=original.Capture())
        path.write_bytes(original_raw)

    def test_boolean_receipt_integers_cannot_pass(self):
        path = self.request / 'build.json'
        saved = json.loads(path.read_bytes())
        for field in ('abi_status', 'core_u32', 'input_bytes', 'produced_bytes'):
            changed = copy.deepcopy(saved); changed['native_compile_receipt'][field] = False
            path.write_text(json.dumps(changed))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'compile receipt changed'):
                self.inspect(capture=original.Capture())

    def test_receipt_source_output_and_compiler_are_independently_bound(self):
        path = self.request / 'build.json'; saved = json.loads(path.read_bytes())
        for field, value in (('input_sha256', '0' * 64), ('input_bytes', 1),
                ('artifact_sha256', '0' * 64), ('produced_image', str(self.identity / 'image.bin')),
                ('produced_sha256', '0' * 64), ('forbidden_compiler_modules_loaded', ['hosted']),
                ('format', 'elf'), ('source_unchanged', False), ('status', 'started')):
            changed = copy.deepcopy(saved); changed['native_compile_receipt'][field] = value
            path.write_text(json.dumps(changed))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'compile receipt changed'):
                self.inspect(capture=original.Capture())

    def test_manifest_image_cannot_escape_component(self):
        path = self.request / 'manifest.json'; value = json.loads(path.read_bytes())
        value['image_path'] = '../identity/image.bin'; path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, 'image leaf'):
            self.inspect()

    def test_duplicate_manifest_fields_are_rejected(self):
        path = self.request / 'manifest.json'; value = path.read_bytes()
        path.write_bytes(b'{"schema":"foreign",' + value[1:])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.inspect()

    def test_nonfinite_build_document_is_rejected(self):
        path = self.request / 'build.json'; value = path.read_bytes()
        path.write_bytes(b'{"extra":NaN,' + value[1:])
        with self.assertRaisesRegex(ValueError, 'nonfinite'):
            self.inspect()

    def test_symlink_and_hardlink_images_are_rejected(self):
        path = self.request / 'image.bin'; path.unlink(); path.symlink_to(self.identity / 'image.bin')
        with self.assertRaisesRegex(ValueError, 'canonical'):
            self.inspect()
        path.unlink(); os.link(self.identity / 'image.bin', path)
        with self.assertRaisesRegex(ValueError, 'single regular'):
            self.inspect(capture=original.Capture())

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFO')
    def test_nonblocking_capture_rejects_fifo_without_a_writer(self):
        path = self.request / 'image.bin'; path.unlink(); os.mkfifo(path)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, 'single regular'):
            self.inspect()
        self.assertLess(time.monotonic() - started, 1)

    def test_same_bytes_new_inode_after_inspection_refuses(self):
        self.inspect(); path = self.request / 'image.bin'
        other = self.root / 'replacement'; other.write_bytes(path.read_bytes()); other.replace(path)
        with self.assertRaisesRegex(ValueError, 'custody changed'):
            self.capture.recheck()

    def test_last_recheck_catches_replacement_during_inspection(self):
        parent = self
        class LateCapture(original.Capture):
            def recheck(self):
                path = parent.request / 'image.bin'
                replacement = parent.root / 'late'; replacement.write_bytes(path.read_bytes()); replacement.replace(path)
                return super().recheck()
        with self.assertRaisesRegex(ValueError, 'custody changed'):
            self.inspect(capture=LateCapture())

    def test_five_helper_bundle_has_exact_request_and_three_slot_selection(self):
        path, _, selected = self.bundle()
        result = component.inspect_bundle(self.capture, path, **selected)
        self.assertEqual(result['helper_count'], 5)
        self.assertEqual(result['selectors'], list(component.SELECTORS))

    def test_omitted_duplicated_or_cross_path_helper_refuses(self):
        path, value, selected = self.bundle()
        changes = [dict(value, helpers=value['helpers'][:-1]), copy.deepcopy(value), copy.deepcopy(value)]
        changes[1]['helpers'][-1]['selector'] = component.SELECTORS[0]
        changes[2]['helpers'][-1]['manifest_path'] = value['helpers'][0]['manifest_path']
        for changed in changes:
            path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'bundle|selection'):
                component.inspect_bundle(original.Capture(), path, **selected)

    def test_bundle_manifest_hash_is_not_an_unchecked_selector(self):
        path, value, selected = self.bundle()
        value['helpers'][-1]['manifest_sha256'] = 'f' * 64
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, 'captured helper manifest'):
            component.inspect_bundle(original.Capture(), path, **selected)

    def test_complete_qualifier_inverse_preserves_actual_business_and_budgets(self):
        before = (derive.ORIGINAL / 'qualify.py').read_bytes()
        current, relation = derive.generate(before, (HERE / 'request_component.py').read_bytes())
        self.assertEqual(current, (HERE / 'qualify.py').read_bytes())
        restored = current
        for old, new in reversed(relation['edits']):
            self.assertEqual(restored.count(new.encode()), 1)
            restored = restored.replace(new.encode(), old.encode(), 1)
        self.assertEqual(restored, before)
        self.assertIn(b"retained_author = author.parent / 'current_slot_result_provider_v1'", current)
        self.assertIn(b"capture.take(retained_author / 'observer.rs')", current)
        self.assertIn(b"capture.take(retained_author / 'main.rs')", current)
        with self.assertRaisesRegex(ValueError, 'original ordinary provider'):
            derive.generate(before.replace(b'timeout=10', b'timeout=11'), b'x')

    def test_captured_code_executes_verified_bytes_after_path_replacement(self):
        path = self.root / 'captured.py'; raw = b'VALUE="original"\n'; path.write_bytes(raw)
        built = compile
        def replace_then_compile(source, filename, mode, **kwargs):
            replacement = self.root / 'other.py'; replacement.write_bytes(b'raise AssertionError("replacement executed")\n')
            replacement.replace(path)
            return built(source, filename, mode, **kwargs)
        name = '_five_owner_capture_negative'
        self.addCleanup(sys.modules.pop, name, None)
        with patch('builtins.compile', side_effect=replace_then_compile):
            module, actual, stamp = prepare.captured_module(name, path, component.pin(raw))
        self.assertEqual(module.VALUE, 'original')
        self.assertEqual(actual, raw)
        self.assertNotEqual(original.physical(path)[1], stamp)

    def test_captured_source_growth_remains_bounded_and_never_executes(self):
        path = self.root / 'growing.py'
        raw = b'VALUE="must not execute"\n'
        path.write_bytes(raw)
        read = os.read
        sizes = []
        def grow_before_read(fd, limit):
            if len(sizes) >= 3:
                raise AssertionError('source reader exceeded the fixed retained-byte bound')
            with path.open('ab') as stream:
                stream.write(b'# growing source\n' * 100)
            value = read(fd, limit)
            sizes.append(len(value))
            return value
        name = '_five_owner_growing_source'
        with patch('os.read', side_effect=grow_before_read):
            with self.assertRaisesRegex(ValueError, 'bytes or identity changed'):
                prepare.captured_module(name, path, component.pin(raw))
        self.assertLessEqual(sum(sizes), len(raw) + 1)
        self.assertNotIn(name, sys.modules)

    def test_preparation_keeps_original_slot_builder_and_limits(self):
        raw = (HERE / 'prepare.py').read_bytes(); tree = ast.parse(raw)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        selected = [node for node in calls if isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'prepare_native_slot_status_components']
        self.assertEqual(len(selected), 1)
        self.assertEqual(ast.literal_eval(selected[0].keywords[0].value), True)
        build = [node for node in calls if isinstance(node.func, ast.Name) and node.func.id == 'build_request']
        self.assertEqual(len(build), 1)
        self.assertEqual(ast.literal_eval(build[0].keywords[0].value), 'worker-request')
        self.assertEqual(prepare.COMPONENT_PIN, component.pin((HERE / 'request_component.py').read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SourceControls)
    expected = suite.countTestCases()
    if expected != 19:
        raise ValueError('complete fixed source-control inventory required')
    began = time.monotonic()
    with (args.output / 'source-controls.stderr').open('w') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    passed = (result.testsRun == expected and result.wasSuccessful() and not result.skipped
              and not result.expectedFailures and not result.unexpectedSuccesses)
    report = {'schema': 'hepta.runtime.five-owner-source-controls.v1',
        'status': 'SOURCE_CONTROLS_PASS' if passed else 'FAIL', 'expected_tests': expected,
        'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skipped': len(result.skipped), 'expected_failures': len(result.expectedFailures),
        'unexpected_successes': len(result.unexpectedSuccesses),
        'seconds': time.monotonic() - began, 'HIA_native_entries': 0,
        'ordinary_worker_qualification_claimed': False,
        'sources': {path.name: component.pin(path.read_bytes()) for path in sorted(HERE.iterdir())
                    if path.is_file()}}
    (args.output / 'REPORT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())

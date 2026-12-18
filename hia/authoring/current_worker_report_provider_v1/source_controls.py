#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source/custody controls only; no HIA image is mapped or invoked."""
from __future__ import annotations
import argparse, ast, base64, json, os, shutil, sys, tempfile, time, types, unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'current_worker_request_provider_v1'

def load(name, path, expected=None):
    raw = path.read_bytes()
    if expected is not None and {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()} != expected:
        raise ValueError('source control input differs')
    module = types.ModuleType(name); module.__file__ = str(path); sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None); raise
    return module

original = load('_report_controls_original', BASE / 'qualify.py',
    {'bytes': 30038, 'sha256': '733d1e98c97e45118044dacf12b42e3fee6878acbd3d4ca80520a91834cc69af'})
reader = load('_report_controls_reader', HERE / 'report_component.py')
deriver = load('_report_controls_deriver', HERE / 'derive_consumer.py')
preparer = load('_report_controls_preparer', HERE / 'prepare.py')
legacy = load('_report_controls_retained', BASE / 'source_controls.py',
    {'bytes': 17513, 'sha256': '92a26c6a0f62438d22c48ecf702d64c372cac85da55defe2b5976e98cc123870'})

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()

class Fixture:
    """Synthetic receipt data, never native evidence."""
    def __init__(self, root):
        self.root = root; root.mkdir()
        self.compiler = 'c' * 64; self.cold = 'd' * 64
        self.inputs = {name: reader.pin(('original HIA ' + name).encode()) for name in reader.SOURCES}
        self.sources = {path: self.inputs[name]['sha256'] for name, path in reader.SOURCES.items()}
        self.sources['independent-original.py'] = 'e' * 64
        self.bundle = {'schema': reader.BUNDLE_SCHEMA}; self.children = {}
        for name in reader.SOURCES:
            directory = root / name; directory.mkdir()
            image = ('finite fixture image ' + name).encode()
            image_path = directory / 'image.bin'; image_path.write_bytes(image)
            manifest = {'schema': reader.SCHEMAS[name], 'source_sha256': self.inputs[name]['sha256'],
                'image_path': image_path.name, 'image_sha256': sha256(image).hexdigest(),
                'compiler_sha256': self.compiler}
            manifest_path = directory / 'manifest.json'; manifest_path.write_bytes(encode(manifest))
            self.bundle[name + '_manifest'] = name + '/manifest.json'
            self.bundle[name + '_manifest_sha256'] = sha256(manifest_path.read_bytes()).hexdigest()
            receipt = {'status': 'returned', 'abi_status': 0, 'core_u32': len(image),
                'source_unchanged': True, 'forbidden_compiler_modules_loaded': [],
                'input_sha256': self.inputs[name]['sha256'], 'input_bytes': self.inputs[name]['bytes'],
                'artifact_sha256': self.compiler, 'format': 'flat-x86-64',
                'produced_image': str(image_path), 'produced_bytes': len(image),
                'produced_sha256': sha256(image).hexdigest()}
            self.children[name] = {'manifest': manifest, 'native_compile_receipt': receipt}
        self.build = {'schema': 'hepta.hia.worker-report-build.v1',
            'scope': 'MATCHING_SOURCE_COLD_BUILD', 'source_manifest': self.sources,
            'compiler_sha256': self.compiler, 'cold_report_sha256': self.cold,
            'children': self.children, 'bundle': self.bundle, 'production_activated': False,
            'request_admission_independently_selected': True, 'unselected_request_admission_is_hosted': True,
            'service_journal_installation_IO_and_runtime_process_owner_remain_foreign': True,
            'whole_worker_native': False}
        self.save()
    def save(self):
        (self.root / 'manifest.json').write_bytes(encode(self.bundle))
        (self.root / 'build.json').write_bytes(encode(self.build))
    def inspect(self, capture=None, **overrides):
        selection = dict(compiler_sha256=self.compiler, cold_report_sha256=self.cold,
                         source_manifest=self.sources, source_inputs=self.inputs)
        selection.update(overrides)
        return reader.inspect(capture or original.Capture(), self.root, **selection)
    def worker(self, capture):
        report = self.inspect(capture)
        path = self.root.parent / ('base-' + self.root.name + '.json')
        path.write_bytes(encode({'synthetic_source_control': True, 'helper_slots': 5}))
        helpers = {'bundle': {'path': str(path), **reader.pin(capture.take(path))}}
        value = {'schema': reader.WORKER_SCHEMA, 'target': 'linux-x86_64-lp64',
            'abi': 'hia-byte-six-argument-v1', 'helpers_bundle': str(path),
            'helpers_bundle_sha256': helpers['bundle']['sha256'],
            'report_bundle': report['bundle']['path'],
            'report_bundle_sha256': report['bundle']['sha256']}
        worker = self.root.parent / ('worker-' + self.root.name + '.json')
        worker.write_bytes(encode(value))
        return worker, helpers, report

class ReportControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='hia-worker-report-source-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(); self.counter = 0
    def fixture(self):
        self.counter += 1
        return Fixture(self.root / ('case-' + str(self.counter)))

    def test_complete_original_companions_and_v2_selection(self):
        fixture = self.fixture(); capture = original.Capture()
        worker, helpers, report = fixture.worker(capture)
        actual = reader.inspect_worker_bundle(capture, worker, helpers=helpers, report=report)
        self.assertEqual(set(report['files']), {'bundle', 'build', 'policy_manifest', 'policy_image', 'wire_manifest', 'wire_image'})
        self.assertEqual(actual['native_images'], 7)
        self.assertEqual(actual['base_helper_count'], 5)
        self.assertEqual(actual['report_companions'], 2)
        capture.recheck()

    def test_cold_compiler_and_complete_source_domain_are_independent(self):
        for change in ({'compiler_sha256': '0'*64}, {'cold_report_sha256': '0'*64},
                       {'source_manifest': {}}, {'source_manifest': {'extra': '0'*64}}):
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError)):
                self.fixture().inspect(**change)

    def test_exact_source_input_members_and_integer_lengths(self):
        for kind in ('missing', 'extra', 'bool'):
            fixture = self.fixture(); values = json.loads(json.dumps(fixture.inputs))
            if kind == 'missing': del values['wire']
            elif kind == 'extra': values['extra'] = values['wire']
            else: values['wire']['bytes'] = True
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                fixture.inspect(source_inputs=values)

    def test_build_scope_and_foreign_owners_cannot_be_relabeled(self):
        for key, value in (('scope', 'DEVELOPMENT_ONLY_NOT_MATCHING_SOURCE_COLD'),
                          ('production_activated', True), ('whole_worker_native', True),
                          ('request_admission_independently_selected', False),
                          ('unselected_request_admission_is_hosted', False),
                          ('service_journal_installation_IO_and_runtime_process_owner_remain_foreign', False)):
            fixture = self.fixture(); fixture.build[key] = value; fixture.save()
            with self.subTest(key=key), self.assertRaises(ValueError): fixture.inspect()

    def test_missing_extra_children_and_build_fields_are_rejected(self):
        for kind in ('missing', 'extra', 'unknown-build'):
            fixture = self.fixture()
            if kind == 'missing': del fixture.children['wire']
            elif kind == 'extra': fixture.children['extra'] = fixture.children['wire']
            else: fixture.build['extra'] = True
            fixture.save()
            with self.subTest(kind=kind), self.assertRaises(ValueError): fixture.inspect()

    def test_child_manifest_cannot_escape_or_select_another_role(self):
        for value in ('../wire/manifest.json', '/tmp/manifest.json', 'wire/manifest.json'):
            fixture = self.fixture(); fixture.bundle['policy_manifest'] = value; fixture.save()
            with self.subTest(value=value), self.assertRaises(ValueError): fixture.inspect()

    def test_receipt_numeric_truthiness_is_rejected_for_both_images(self):
        for role in reader.SOURCES:
            for field in ('abi_status', 'core_u32', 'input_bytes', 'produced_bytes'):
                fixture = self.fixture()
                fixture.children[role]['native_compile_receipt'][field] = True; fixture.save()
                with self.subTest(role=role, field=field), self.assertRaises(ValueError): fixture.inspect()

    def test_receipt_source_image_and_compiler_are_independently_bound(self):
        changes = {'status': 'started', 'source_unchanged': False,
            'forbidden_compiler_modules_loaded': ['foreign-compiler'], 'input_sha256': '0'*64,
            'input_bytes': 9999, 'artifact_sha256': '0'*64, 'format': 'elf',
            'produced_image': '/wrong/original/image.bin', 'produced_bytes': 9999,
            'produced_sha256': '0'*64}
        for role in reader.SOURCES:
            for field, value in changes.items():
                fixture = self.fixture()
                fixture.children[role]['native_compile_receipt'][field] = value; fixture.save()
                with self.subTest(role=role, field=field), self.assertRaises(ValueError): fixture.inspect()

    def test_original_leaf_rejects_fifo_symlink_and_hardlink(self):
        for role in reader.SOURCES:
            for kind in ('fifo', 'symlink', 'hardlink'):
                fixture = self.fixture(); image = fixture.root / role / 'image.bin'
                saved = image.with_name('original.bin'); image.rename(saved)
                if kind == 'fifo': os.mkfifo(image)
                elif kind == 'symlink': image.symlink_to(saved)
                else: os.link(saved, image)
                with self.subTest(role=role, kind=kind), self.assertRaises((ValueError, OSError)):
                    fixture.inspect()

    def test_same_bytes_inode_and_terminal_capture_changes_are_rejected(self):
        for late in (False, True):
            fixture = self.fixture(); image = fixture.root / 'wire/image.bin'
            class Capture(original.Capture):
                def recheck(inner):
                    if late and image.exists() and not image.with_name('saved.bin').exists():
                        raw = image.read_bytes(); image.rename(image.with_name('saved.bin')); image.write_bytes(raw)
                    super().recheck()
            capture = Capture()
            if late:
                with self.assertRaises(ValueError): fixture.inspect(capture)
            else:
                fixture.inspect(capture)
                raw = image.read_bytes(); image.rename(image.with_name('saved.bin')); image.write_bytes(raw)
                with self.assertRaises(ValueError): fixture.inspect(capture)

    def test_v2_exact_domain_and_transitive_paths_cannot_be_substituted(self):
        for field, value in (('schema', 'hepta.hia.native-helpers.v1'), ('target', 'different-target'),
                            ('abi', 'different-ABI'), ('helpers_bundle', '/wrong/base.json'),
                            ('helpers_bundle_sha256', '0'*64), ('report_bundle', '/wrong/report.json'),
                            ('report_bundle_sha256', '0'*64), ('extra', True)):
            fixture = self.fixture(); capture = original.Capture()
            worker, helpers, report = fixture.worker(capture)
            doc = reader.document(worker.read_bytes()); doc[field] = value; worker.write_bytes(encode(doc))
            with self.subTest(field=field), self.assertRaises(ValueError):
                reader.inspect_worker_bundle(capture, worker, helpers=helpers, report=report)
        fixture = self.fixture(); capture = original.Capture()
        worker, helpers, report = fixture.worker(capture)
        source = Path(helpers['bundle']['path']); raw = source.read_bytes()
        source.rename(source.with_suffix('.saved')); source.write_bytes(raw)
        with self.assertRaises(ValueError):
            reader.inspect_worker_bundle(capture, worker, helpers=helpers, report=report)

    def test_whole_original_preparation_and_consumer_inverses(self):
        products = deriver.expected()
        for name in ('prepare.py', 'qualify.py'):
            record_name = ('PREPARATION' if name == 'prepare.py' else 'CONSUMER') + '_SOURCE_INVERSE.json'
            record = json.loads(products[record_name])
            original_raw = (BASE / name).read_bytes()
            self.assertEqual(base64.b64decode(record['before_base64'], validate=True), original_raw)
            restored = (HERE / name).read_bytes()
            for before, after in reversed(record['edits']):
                self.assertEqual(restored.count(after.encode()), 1)
                restored = restored.replace(after.encode(), before.encode(), 1)
            self.assertEqual(restored, original_raw)
            self.assertEqual((HERE / name).read_bytes(), products[name])

    def test_original_business_bodies_and_all_existing_wait_budgets_are_retained(self):
        before, after = [(root / 'qualify.py').read_text() for root in (BASE, HERE)]
        def definitions(raw):
            tree = ast.parse(raw)
            return {node.name: ast.dump(node, include_attributes=False)
                    for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != 'main'}
        self.assertEqual(definitions(before), definitions(after))
        def business(raw):
            return raw.split('        last = {}\n', 1)[1].split('        observer.close(); observer = None\n', 1)[0]
        self.assertEqual(business(before), business(after))
        def preparation_calls(root):
            tree = ast.parse((root / 'prepare.py').read_bytes())
            names = {'prepare_native_slot_status_components', 'run'}
            return [ast.dump(node, include_attributes=False) for node in ast.walk(tree)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in names]
        self.assertEqual(preparation_calls(BASE), preparation_calls(HERE))

    def test_captured_report_source_executes_only_original_bytes(self):
        source = HERE / 'report_component.py'; path = self.root / 'captured.py'
        raw = source.read_bytes(); path.write_bytes(raw); expected = reader.pin(raw)
        name = '_report_captured_source_replacement'
        self.addCleanup(sys.modules.pop, name, None)
        compile_original = compile
        def change_after_capture(code, filename, mode, *args, **kwargs):
            if filename == str(path):
                path.write_text("raise AssertionError('replacement code executed')\n")
            return compile_original(code, filename, mode, *args, **kwargs)
        with patch('builtins.compile', change_after_capture):
            module, captured, _stamp = preparer.captured_module(name, path, expected)
        self.assertEqual(module.SOURCES, reader.SOURCES)
        self.assertEqual(captured, raw)
        with self.assertRaises(ValueError): original.Capture().take(path, expected)

    def test_author_rejects_report_source_change_during_publication(self):
        parent = self.root / 'authors'; parent.mkdir()
        candidate = parent / HERE.name
        baseline = parent / BASE.name
        shutil.copytree(HERE, candidate); shutil.copytree(BASE, baseline)
        original_write = Path.write_bytes; changed = []
        def write(path, raw):
            result = original_write(path, raw)
            if path == candidate / 'qualify.py' and not changed:
                source = candidate / 'report_component.py'
                original_write(source, source.read_bytes() + b'\n# publication drift\n')
                changed.append(True)
            return result
        with patch.object(deriver, 'HERE', candidate), patch.object(deriver, 'ORIGINAL', baseline), \
                patch.object(sys, 'argv', ['derive_consumer.py']), patch.object(Path, 'write_bytes', write):
            with self.assertRaisesRegex(ValueError, 'publication'):
                deriver.main()
        self.assertEqual(changed, [True])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    suite = unittest.TestSuite((unittest.defaultTestLoader.loadTestsFromModule(legacy),
                               unittest.defaultTestLoader.loadTestsFromTestCase(ReportControls)))
    expected = suite.countTestCases()
    if expected != 34:
        raise ValueError('complete 19 retained plus 15 report controls required')
    started = time.monotonic()
    with (args.output / 'source-controls.stderr').open('w') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    passed = (result.wasSuccessful() and result.testsRun == expected > 0
              and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    report = {'schema': 'hepta.runtime.worker-report-source-controls.v1',
        'status': 'SOURCE_CONTROLS_PASS' if passed else 'FAIL',
        'expected_tests': expected, 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses),
        'elapsed_seconds': time.monotonic() - started, 'HIA_native_entries': 0,
        'whole_worker_native': False, 'production_activated': False,
        'source': {name: reader.pin((HERE / name).read_bytes()) for name in
            ('report_component.py', 'derive_consumer.py', 'AUTHOR_EDITS.json', 'prepare.py', 'qualify.py',
             'PREPARATION_SOURCE_INVERSE.json', 'CONSUMER_SOURCE_INVERSE.json', 'source_controls.py')}}
    (args.output / 'REPORT.json').write_bytes(encode(report))
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if passed else 1)


if __name__ == '__main__':
    main()

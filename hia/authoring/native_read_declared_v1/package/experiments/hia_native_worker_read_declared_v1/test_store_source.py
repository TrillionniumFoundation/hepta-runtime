"""Current Store source relation and exact public import boundary controls."""
import hia_native_read_package_context as _package_context
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from hia_native_worker_read_declared_v1 import build_store as build

class DeclaredCoreStoreSourceControls(unittest.TestCase):

    def test_actual_complete_public_imports_and_69_inputs_are_source_only(self):
        script = "\nimport json, os, sys\nsys.path.insert(0, sys.argv[1])\nmutating = {'os.mkdir', 'os.remove', 'os.rmdir', 'os.rename', 'os.link', 'os.symlink',\n            'os.chmod', 'os.chown', 'os.truncate', 'os.utime', 'subprocess.Popen',\n            'os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'mmap.__new__'}\ndef audit(event, args):\n    forbidden = event in mutating\n    if event == 'open':\n        flags = args[2]\n        forbidden = type(flags) is int and bool(flags & (\n            os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))\n    if forbidden:\n        raise RuntimeError('source-only Store preflight attempted ' + event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import build_store\nprint(json.dumps(build_store.preflight(), sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout)
        self.assertTrue(report['passed'] and report['source_after'])
        self.assertEqual(report['core'], build.current.CORE)
        self.assertEqual(report['catalog'], build.current.CATALOG)
        self.assertEqual(report['complete_core_source_files'], len(_package_context.current().core_rows))
        self.assertEqual(report['native_target_entries'], 0)
        self.assertEqual(report['entry_modules'], list(build.ENTRY_MODULES))
        self.assertEqual(set(report['original_function_asts']), set(build.ORIGINAL_FUNCTIONS))
        relation = report['current_input_relation']
        self.assertEqual(len(relation['current_files']), 69)
        self.assertEqual(relation['original_units'], 26)
        self.assertEqual(relation['original_modules'], 4)
        self.assertEqual(relation['original_direct_tests'], list(build.original.DIRECT_TESTS))
        comparison = relation['retained_comparison']
        self.assertEqual(comparison['exact_current_members'], 69)
        self.assertFalse(comparison['historical_receipts_consumed'])
        self.assertFalse(comparison['qualification_transferred'])
        self.assertTrue(all((report[key] is False and relation[key] is False for key in build.FALSE_BOUNDARIES)))

    def test_retained_inventory_cannot_relabel_core_omit_units_or_transfer_qualification(self):
        baseline, _ = build.current.load_manifest()
        original_read = build.admission.read_regular
        manifest_path = build.RETAINED / 'STORE_SOURCE_PINS.json'
        original = json.loads(original_read(manifest_path))
        cases = [('core', build.current.CORE), ('original_units', 25), ('original_modules', 3), ('cold_qualified', True), ('native_store_engine_qualified', True)]
        missing = copy.deepcopy(original['current_files'])
        missing.pop(next(iter(missing)))
        cases.append(('current_files', missing))
        changed = copy.deepcopy(original['current_files'])
        changed[next(iter(changed))]['git_blob'] = '0' * 40
        cases.append(('current_files', changed))
        for key, value in cases:
            mutated = copy.deepcopy(original)
            mutated[key] = value
            raw = build.canonical(mutated)

            def reader(path, *args, **kwargs):
                if Path(path) == manifest_path:
                    return raw
                return original_read(path, *args, **kwargs)
            with self.subTest(field=key), mock.patch.object(build.admission, 'read_regular', reader):
                with self.assertRaises(build.admission.SourceRefused):
                    build.capture_inputs(baseline)

    def test_foreign_public_test_module_is_refused_before_using_its_controls(self):
        importer = build.importlib.import_module

        def foreign(name):
            if name == 'tests.test_hia_agent_store_runtime':
                return types.SimpleNamespace(__file__='/unselected/test_hia_agent_store_runtime.py')
            return importer(name)
        with mock.patch.object(build.importlib, 'import_module', foreign):
            with self.assertRaises(build.admission.SourceRefused):
                build.entry_modules()

class StoreProcessEvidenceSourceControls(unittest.TestCase):
    """Exercise the real nested recorder without executing a native image."""

    def record_three(self, outcome, suffixes, expected):
        from tests import test_hia_agent_store_runtime as original_tests
        from tools import qualify_hia_native_store as qualifier
        original = build.original
        retained_save = original.save
        calls, caught, attempted = ([], [], [])
        sources = [outcome(index) for index in range(3)]

        def process(*args, **kwargs):
            calls.append((args, kwargs))
            result = sources[len(calls) - 1]
            if isinstance(result, BaseException):
                raise result
            return result

        def failing_save(path, raw, *args, **kwargs):
            attempted.append(path.name)
            if path.parent.name == 'processes' and any((path.name.endswith(suffix) for suffix in suffixes)):
                raise OSError(28, 'injected evidence storage exhausted')
            return retained_save(path, raw, *args, **kwargs)

        def exercise():
            try:
                original_tests.subprocess.run(['/source-control/no-native'], input=b'original-request', timeout=3, capture_output=True, check=False, env={'PATH': ''})
            except BaseException as exc:
                caught.append(exc)
                self.assertIsInstance(exc, expected)
                index = len(caught) - 1
                if isinstance(sources[index], BaseException):
                    self.assertIs(exc, sources[index])
                    self.assertTrue(any(('Original Store process evidence:' in note for note in exc.__notes__)))
                else:
                    self.assertIsInstance(exc.__cause__, OSError)
            else:
                self.fail('failed evidence retention unexpectedly returned success')

        def suite(*args):
            self.assertEqual(args[:5], tuple((Path('original-' + str(i)) for i in range(5))))
            return unittest.TestSuite((unittest.FunctionTestCase(exercise) for _ in range(3)))
        with tempfile.TemporaryDirectory(prefix='hia-store-process-evidence-source-') as temporary:
            output = Path(temporary) / 'controls'
            selected = tuple((Path('original-' + str(i)) for i in range(5)))
            transport = types.SimpleNamespace(run=process)
            with mock.patch.object(original_tests, 'subprocess', transport), mock.patch.object(qualifier, 'runtime_suite', suite), mock.patch.object(original, 'save', failing_save):
                report = original.run_direct_tests(selected, output)
                self.assertIs(original_tests.subprocess, transport)
            self.assertEqual(len(calls), 3)
            self.assertEqual(len(caught), 3)
            self.assertEqual(report['run'], 3)
            self.assertEqual(report['errors'], 0)
            self.assertEqual(report['failures'], 0)
            self.assertEqual(report['process_calls'], 3)
            for index, record in enumerate(report['process_records']):
                label = 'call-' + str(index)
                self.assertFalse(record['retention_complete'])
                self.assertEqual(record['timeout_seconds'], 3)
                self.assertIn(label + '.json', attempted)
                if not isinstance(sources[index], OSError):
                    for stream in ('stdout', 'stderr'):
                        name = label + '.' + stream + '.bin'
                        self.assertIn(name, attempted)
                        if not any((name.endswith(suffix) for suffix in suffixes)):
                            raw = (output / 'processes' / name).read_bytes()
                            self.assertEqual(raw, getattr(sources[index], stream))
                            self.assertEqual(record[stream], build.admission.pin(raw))
            return report

    def test_timeout_keeps_original_exception_and_attempts_both_partial_streams(self):

        def outcome(index):
            return subprocess.TimeoutExpired(['/source-control/no-native'], 3, output=b'partial stdout ' + bytes([index]), stderr=b'partial stderr')
        report = self.record_three(outcome, ('.stdout.bin', '.json'), subprocess.TimeoutExpired)
        self.assertTrue(all((row['timed_out'] and (not row['completed']) and (len(row['retention_errors']) == 2) for row in report['process_records'])))

    def test_completed_process_cannot_pass_when_stdout_retention_fails(self):

        def outcome(index):
            return subprocess.CompletedProcess(['/source-control/no-native'], 0, stdout=b'complete stdout ' + bytes([index]), stderr=b'complete stderr')
        report = self.record_three(outcome, ('.stdout.bin',), build.admission.SourceRefused)
        self.assertTrue(all((row['completed'] and (not row['timed_out']) and (row['returncode'] == 0) for row in report['process_records'])))

    def test_launch_error_survives_record_publication_failure(self):
        report = self.record_three(lambda _: OSError(24, 'injected launch EMFILE'), ('.json',), OSError)
        self.assertTrue(all((not row['completed'] and (not row['timed_out']) and (row['retention_errors'][0]['stage'] == 'record-retention') for row in report['process_records'])))
if __name__ == '__main__':
    unittest.main()

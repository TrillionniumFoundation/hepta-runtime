"""Exercise the actual original caller and both physical source profile bindings.

The existing tiny source fixture records calls without starting native or Rust.
Its one filesystem entry now invokes the real selected record wrapper, which
reproduces the observed whole-group alias failure before the dispatcher repair.
"""
from pathlib import Path
from contextlib import ExitStack
import argparse
import ast
import importlib.util
import json
import sys
import types
import unittest
from unittest import mock

HERE = Path(__file__).absolute().parent
WORK = HERE.parent
SOURCE = WORK / 'runtime-bytes-root-review/before'
parser = argparse.ArgumentParser()
parser.add_argument('--dispatcher', type=Path, required=True)
parser.add_argument('--baseline', action='store_true')
args = parser.parse_args()
sys.path.insert(0, str(SOURCE / '.github/scripts'))
spec = importlib.util.spec_from_file_location('hia_native_observer_pipeline', args.dispatcher.absolute())
dispatcher = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = dispatcher
spec.loader.exec_module(dispatcher)
import test_hia_native_observer_pipeline as source_controls
import test_hia_native_view_fixture_profile as view_controls
import hia_native_filesystem_hex_profile as filesystem
import hia_native_view_fixture_profile as view

COMPARISON = WORK / 'runtime-r8-batch-continuation-v1/original/scripts/compare_hia_runtime_rust.py'
TREE = ast.parse(COMPARISON.read_bytes())
NODE = next(node for node in TREE.body if isinstance(node, ast.FunctionDef)
            and node.name == 'compare_filesystem_public')
ACTUAL = ast.Module(body=[ast.ImportFrom(module='__future__', names=[ast.alias(name='annotations')], level=0), NODE],
                    type_ignores=[])
ast.fix_missing_locations(ACTUAL)
OLD = b'def execute_original(root,output,report,rustc,callback,completed): return {"control_only":True}\n'
NEW = b'''def execute_original(root,output,report,rustc,callback,completed):
 command=[sys.executable,"-I","-B",str(Path(root)/"tests/hia_native/test_filesystem_public_original.py")]
 return callback(output,report,name="filesystem-public-original",command=command,timeout=180)
'''
assert source_controls.PIPELINE.count(OLD) == 1
PIPELINE = source_controls.PIPELINE.replace(OLD, NEW)
assert PIPELINE.replace(NEW, OLD) == source_controls.PIPELINE


class CombinedOriginalFilesystemControls(unittest.TestCase):
    def setUp(self):
        self.support = view_controls.TransportBindingControls('runTest')
        with mock.patch.object(source_controls, 'PIPELINE', PIPELINE):
            self.support.setUp()
        self.addCleanup(self.support.doCleanups)
        self.fixture = self.support.fixture
        self.report = {'source_sha256': {name: row['sha256']
                                        for name, row in self.fixture.inventory.items()}, 'checks': []}
        self.saved_report = json.dumps(self.report, sort_keys=True)

    def selected(self):
        return dispatcher.FilesystemBinding(self.fixture.pipeline, self.fixture.source,
            self.fixture.output, self.fixture.inventory, create=False, view_fixture_profile=True)

    def original_caller(self):
        f = self.fixture
        rust = types.ModuleType('compare_hia_runtime_rust')
        rust.__dict__.update(vars(f.q))
        rust.__file__ = str(COMPARISON)
        exec(compile(ACTUAL, str(COMPARISON), 'exec', dont_inherit=True), rust.__dict__)
        sys.modules['compare_hia_runtime_rust'] = rust
        return rust

    def activate(self, binding):
        binding.activate(self.fixture.selection, self.support.selected)
        return self.original_caller()

    def assert_original_record(self, result, root, command):
        f = self.fixture
        self.assertEqual(result[0], root)
        self.assertEqual(result[1][0], f.output)
        self.assertIs(result[1][1], self.report)
        self.assertEqual(result[2], {'name': 'filesystem-public-original', 'command': command, 'timeout': 180})
        self.assertEqual(json.dumps(self.report, sort_keys=True), self.saved_report)

    def test_actual_original_filesystem_caller_uses_held_owner_and_original_budget(self):
        f = self.fixture
        with self.selected() as binding:
            rust = self.activate(binding)
            result = rust.compare_filesystem_public(f.output, self.report, Path('/original/rustc'))
            command = [sys.executable, '-I', '-B', str(f.private / filesystem.CHECKS['filesystem-public-original'])]
            self.assert_original_record(result, f.private, command)
        f.assert_restored()

    def test_unknown_callback_and_forged_wrapped_attribute_are_refused(self):
        f = self.fixture
        called = []
        def unknown(*a, **k):
            called.append((a, k))
        with self.selected() as binding:
            self.activate(binding)
            unknown.__wrapped__ = f.q.record_check
            adapter = sys.modules[filesystem.MODULE]
            with self.assertRaisesRegex(ValueError, 'unselected filesystem record_check alias'):
                adapter.execute_original(f.source, f.output, self.report, Path('/rustc'), unknown, None)
        self.assertEqual(called, [])
        f.assert_restored()

    def test_original_preexisting_callback_remains_accepted(self):
        f = self.fixture
        with self.selected() as binding:
            self.activate(binding)
            adapter = sys.modules[filesystem.MODULE]
            result = adapter.execute_original(f.source, f.output, self.report, Path('/rustc'), f.original_record, None)
            command = [sys.executable, '-I', '-B', str(f.private / filesystem.CHECKS['filesystem-public-original'])]
            self.assert_original_record(result, f.private, command)
        f.assert_restored()

    def test_escaped_execute_after_exit_refuses(self):
        f = self.fixture
        with self.selected() as binding:
            rust = self.activate(binding)
            escaped = sys.modules[filesystem.MODULE].execute_original
            callback = rust.record_check
        with self.assertRaisesRegex(ValueError, 'callback ownership changed'):
            escaped(f.source, f.output, self.report, Path('/rustc'), callback, None)
        f.assert_restored()

    def test_replaced_qualification_or_original_caller_alias_refuses(self):
        f = self.fixture
        with self.selected() as binding:
            rust = self.activate(binding)
            execute = sys.modules[filesystem.MODULE].execute_original
            callback = f.q.record_check
            for owner in (f.q, rust):
                with self.subTest(owner='qualification' if owner is f.q else 'original'):
                    owner.record_check = lambda *_a, **_k: None
                    try:
                        with self.assertRaisesRegex(ValueError, 'alias changed|ownership changed'):
                            execute(f.source, f.output, self.report, Path('/rustc'), callback, None)
                    finally:
                        owner.record_check = callback
        f.assert_restored()

    def test_replaced_adapter_module_or_execute_refuses(self):
        f = self.fixture
        with self.selected() as binding:
            self.activate(binding)
            adapter = sys.modules[filesystem.MODULE]
            execute = adapter.execute_original
            callback = f.q.record_check
            sys.modules[filesystem.MODULE] = types.ModuleType('foreign')
            try:
                with self.assertRaisesRegex(ValueError, 'ownership changed'):
                    execute(f.source, f.output, self.report, Path('/rustc'), callback, None)
            finally:
                sys.modules[filesystem.MODULE] = adapter
            adapter.execute_original = lambda *_a: None
            try:
                with self.assertRaisesRegex(ValueError, 'ownership changed'):
                    execute(f.source, f.output, self.report, Path('/rustc'), callback, None)
            finally:
                adapter.execute_original = execute
        f.assert_restored()

    def test_view_selected_process_keeps_its_original_owner_and_exact_command(self):
        f = self.fixture
        with self.selected() as binding:
            self.activate(binding)
            name = next(iter(view.CHECKS))
            commands = f.q.native_commands(f.output, self.report, [name])
            self.assertEqual(commands[name], self.support.selected.command(name))
            result = f.q.record_check(f.output, self.report, name=name, command=commands[name], timeout=180)
            self.assertEqual(result[0], f.source)
            self.assertIs(result[1][1], self.report)
            self.assertEqual(result[2], {'name': name, 'command': commands[name], 'timeout': 180})
            bad = [sys.executable, '-I', '-B', str(f.private / filesystem.CHECKS['filesystem-public-original'])]
            with self.assertRaisesRegex(ValueError, '180-second budget differs'):
                f.q.record_check(f.output, self.report, name='filesystem-public-original', command=bad, timeout=179)
        f.assert_restored()

    def test_first_execution_error_survives_secondary_owner_failure(self):
        def filesystem_record(*_a, **_k): pass
        def view_record(*_a, **_k): pass
        def foreign(*_a, **_k): pass
        q = types.SimpleNamespace(record_check=view_record)
        adapter = types.ModuleType('owned_filesystem_test')
        class FirstFailure(RuntimeError):
            def add_note(self, *_args):
                raise AssertionError('secondary overridden add_note')
        first = FirstFailure('first actual execution failure')
        def original(*_a):
            adapter.execute_original = foreign
            raise first
        adapter.execute_original = original
        with mock.patch.dict(sys.modules, {filesystem.MODULE: adapter}), mock.patch.dict(sys.modules):
            sys.modules.pop('compare_hia_runtime_rust', None)
            with self.assertRaises(RuntimeError) as caught:
                with dispatcher.bind_filesystem_original_callback(q, filesystem_record, view_record):
                    adapter.execute_original(None, None, None, None, view_record, None)
            self.assertIs(caught.exception, first)
            self.assertTrue(any('Filesystem callback ownership' in note for note in first.__notes__))
            self.assertTrue(any('Filesystem callback restoration' in note for note in first.__notes__))
            self.assertIs(adapter.execute_original, foreign)


if __name__ == '__main__':
    tests = (unittest.TestSuite([CombinedOriginalFilesystemControls(
        'test_actual_original_filesystem_caller_uses_held_owner_and_original_budget')]) if args.baseline
        else unittest.defaultTestLoader.loadTestsFromTestCase(CombinedOriginalFilesystemControls))
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    raise SystemExit(not result.wasSuccessful())

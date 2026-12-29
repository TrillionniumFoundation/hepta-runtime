"""Source/custody controls; these do not claim native execution."""
from __future__ import annotations
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


g3 = module('tested_service_g3', HERE / 'public_hia_service_g3.py')
base = module('tested_service_compiler', HERE / 'public_hia_service_compiler.py')
LIMITS = {'functions': 128, 'blocks_total': 1536, 'instructions': 8192,
    'source_bytes': 1048576, 'output_capacity_bytes': 1048576, 'workspace_required_bytes': 1048576,
    'blocks_per_function': 256, 'parameters_or_arguments': 16, 'ssa_names_per_function': 2048,
    'function_results': 3, 'instruction_results': 3}


def core():
    params = [{'name': 's', 'type': 'readbuf'}, {'name': 'o', 'type': 'mutbuf'},
              {'name': 'w', 'type': 'mutbuf'}]
    return {'schema': 'hepta.hia.program.v8', 'module': 'test', 'functions': [{
        'name': 'f0', 'params': params, 'returns': ['u32'], 'effects': ['read', 'write', 'trap'],
        'entry': 'b0', 'blocks': [{'id': 'b0', 'params': params,
            'ops': [{'op': 'const', 'args': [], 'out': [{'name': 'zero', 'type': 'u32'}],
                     'attrs': {'value': 0}}], 'term': {'op': 'ret', 'values': ['zero']}}]}]}


def operation(name, target=None):
    return {'op': name, 'args': [], 'out': [],
            'attrs': {} if target is None else {'function': target}}


class ServiceG3SourceControls(unittest.TestCase):
    def existing_packer(self, root):
        source = root / 'slot_bridge.hepta'
        source.write_bytes(b'complete original source')
        folder = root / 'producer' / 'current-slot-packer'
        folder.mkdir(parents=True)
        (folder / 'report.json').write_bytes(b'{"original_native_calls":6}')
        (folder / 'compiled.elf').write_bytes(b'complete original image')
        captures = []

        def capture(path):
            result = g3.PhysicalFile(path, base.read_regular)
            captures.append(result)
            return result

        authority = {'schema': 'actual-current-authority', 'source_manifest': {'all': 'current'},
                     'adapters': {'same-source': 'explicit-current-adapter'}}
        proof = {'source': capture(source).record(),
                 'compilation': capture(folder / 'report.json').record(),
                 'image': capture(folder / 'compiled.elf').record(),
                 'slot_abi': {'original': 'descriptor'},
                 'actual_complete_image': g3.pin((folder / 'compiled.elf').read_bytes()),
                 'native_compile_calls': 6}
        path = folder.parent / 'COMPILER_CUSTODY.json'
        path.write_text(json.dumps({**authority, 'slot_packer': proof}))
        descriptor = {'schema': 'hepta.runtime.current-service-compiler-bootstrap.v2',
                      'record': str(path), 'pin': g3.pin(path.read_bytes())}
        captures.clear()
        return source, folder, authority, descriptor, proof, capture, captures

    def test_existing_packer_selection_binds_actual_physical_records(self):
        with tempfile.TemporaryDirectory() as directory:
            source, folder, authority, selected, proof, capture, captures = self.existing_packer(Path(directory))
            self.assertEqual(g3.existing_packer_origin(selected, authority, source, capture), (folder, proof))
            self.assertEqual({item.path for item in captures}, {
                Path(selected['record']), source, folder / 'report.json', folder / 'compiled.elf'})
            for item in captures:
                item.recheck()

    def test_existing_packer_cannot_borrow_another_compiler_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source, _folder, authority, selected, _proof, capture, _captures = self.existing_packer(Path(directory))
            authority['adapters']['same-source'] = 'different-adapter'
            with self.assertRaisesRegex(ValueError, 'source or adapter authority differs'):
                g3.existing_packer_origin(selected, authority, source, capture)

    def test_existing_packer_changed_original_report_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            source, folder, authority, selected, _proof, capture, _captures = self.existing_packer(Path(directory))
            (folder / 'report.json').write_bytes(b'{"original_native_calls":5}')
            with self.assertRaisesRegex(ValueError, 'physical compilation record differs'):
                g3.existing_packer_origin(selected, authority, source, capture)

    def test_existing_packer_changed_custody_pin_refused_before_image_read(self):
        with tempfile.TemporaryDirectory() as directory:
            source, _folder, authority, selected, _proof, capture, captures = self.existing_packer(Path(directory))
            Path(selected['record']).write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError, 'custody bytes differ'):
                g3.existing_packer_origin(selected, authority, source, capture)
            self.assertEqual(len(captures), 1)

    def test_existing_packer_custody_extra_fields_are_not_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            source, _folder, authority, selected, _proof, capture, _captures = self.existing_packer(Path(directory))
            path = Path(selected['record'])
            value = json.loads(path.read_bytes()); value['invented_override'] = True
            path.write_text(json.dumps(value)); selected['pin'] = g3.pin(path.read_bytes())
            with self.assertRaisesRegex(ValueError, 'source or adapter authority differs'):
                g3.existing_packer_origin(selected, authority, source, capture)

    def test_existing_packer_capture_still_detects_later_file_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            source, folder, authority, selected, _proof, capture, captures = self.existing_packer(Path(directory))
            g3.existing_packer_origin(selected, authority, source, capture)
            image = folder / 'compiled.elf'
            replacement = folder / 'replacement'; replacement.write_bytes(image.read_bytes()); replacement.replace(image)
            actual = next(item for item in captures if item.path == image)
            with self.assertRaisesRegex(ValueError, 'retained producer file changed'):
                actual.recheck()

    def test_small_source_selects_cold_before_execution(self):
        row = g3.source_plan(core(), LIMITS)
        self.assertEqual(row['producer_path'], 'cold-b3')
        self.assertIs(row['failure_fallback_allowed'], False)

    def test_unreachable_functions_are_counted_without_source_mutation(self):
        value = core()
        for index in range(1, 129):
            copied = deepcopy(value['functions'][0]); copied['name'] = 'f' + str(index)
            value['functions'].append(copied)
        original = deepcopy(value)
        result = g3.source_plan(value, LIMITS)
        self.assertEqual(result['producer_path'], 'recursive-bool-g3')
        self.assertIn('functions', result['reasons'])
        self.assertEqual(value, original)

    def test_actual_global_instruction_capacity(self):
        value = core()
        value['functions'][0]['blocks'][0]['ops'] = [operation('buffer.store') for _ in range(8193)]
        self.assertIn('instructions', g3.source_plan(value, LIMITS)['reasons'])

    def test_global_blocks_do_not_replace_per_function_guard(self):
        value = core()
        for index in range(7):
            fn = deepcopy(value['functions'][0]); fn['name'] = 'f' + str(index)
            fn['blocks'] = [dict(deepcopy(fn['blocks'][0]), id='b' + str(n)) for n in range(220)]
            if index == 0: value['functions'][0] = fn
            else: value['functions'].append(fn)
        self.assertIn('blocks_total', g3.source_plan(value, LIMITS)['reasons'])
        value['functions'][0]['blocks'] += deepcopy(value['functions'][0]['blocks'])
        with self.assertRaisesRegex(ValueError, 'block capacity'):
            g3.source_plan(value, LIMITS)

    def test_word64_selects_explicit_lowering(self):
        value = core(); value['schema'] = 'hepta.hia.program.v9'
        value['functions'][0]['blocks'][0]['ops'].append(operation('buffer.load.u64.be'))
        self.assertEqual(g3.source_plan(value, LIMITS)['reasons'], ['explicit_word64_lowering'])

    def test_nonentry_recursive_component_is_not_discarded(self):
        value = core()
        for number, target in ((1, 'f2'), (2, 'f1')):
            fn = deepcopy(value['functions'][0]); fn['name'] = 'f' + str(number)
            fn['blocks'][0]['ops'].append(operation('call', target)); value['functions'].append(fn)
        self.assertIn('explicit_recursive_SCC', g3.source_plan(value, LIMITS)['reasons'])

    def test_external_opcode_and_unknown_callee_refused(self):
        for op in (operation('syscall'), operation('call', 'missing')):
            with self.subTest(op=op):
                value = core(); value['functions'][0]['blocks'][0]['ops'].append(op)
                with self.assertRaises(ValueError): g3.source_plan(value, LIMITS)

    def test_bulk_capability_is_selected_explicitly(self):
        value = core(); value['functions'][0]['blocks'][0]['ops'].append(operation('buffer.fill_range'))
        self.assertEqual(g3.source_plan(value, LIMITS)['producer_path'], 'cold-b3')
        value['schema'] = 'hepta.hia.program.v9'
        value['functions'][0]['blocks'][0]['ops'].append(operation('buffer.load.u64.le'))
        plan = g3.source_plan(value, LIMITS)
        self.assertEqual(plan['reasons'], ['explicit_word64_lowering', 'explicit_fill_range_lowering'])
        self.assertEqual(plan['producer_path'], 'recursive-bool-g3')
        value['functions'][0]['blocks'][0]['ops'].append(operation('buffer.copy_range'))
        with self.assertRaisesRegex(ValueError, 'G3 bulk/loan'):
            g3.source_plan(value, LIMITS)

    def test_changed_original_limits_refused(self):
        for key in LIMITS:
            limits = dict(LIMITS); limits[key] += 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'original standalone'):
                g3.source_plan(core(), limits)

    def test_original_argument_capacity_remains(self):
        value = core(); value['functions'][0]['blocks'][0]['ops'][0]['args'] = ['s'] * 17
        with self.assertRaisesRegex(ValueError, 'argument/result'):
            g3.source_plan(value, LIMITS)

    def test_entry_and_export_identity(self):
        for change in ('name', 'returns', 'exports'):
            value = core()
            if change == 'name': value['functions'][0]['name'] = 'other'
            elif change == 'returns': value['functions'][0]['returns'] = ['u64']
            else: value['exports'] = ['f0']
            with self.subTest(change=change), self.assertRaises(ValueError):
                g3.source_plan(value, LIMITS)

    def test_receipt_bytes_and_file_replacement_both_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt'; path.write_bytes(b'first')
            capture = g3.PhysicalFile(path, base.read_regular)
            path.write_bytes(b'other')
            with self.assertRaises(ValueError): capture.recheck()
            path.write_bytes(b'first'); capture = g3.PhysicalFile(path, base.read_regular)
            other = Path(directory) / 'other'; other.write_bytes(b'first'); other.replace(path)
            with self.assertRaises(ValueError): capture.recheck()

    def test_fifo_and_symlink_cannot_supply_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt'; os.mkfifo(path)
            with self.assertRaises(ValueError): g3.PhysicalFile(path, base.read_regular)
            path.unlink(); target = Path(directory) / 'target'; target.write_bytes(b'{}'); path.symlink_to(target)
            with self.assertRaises(ValueError): g3.PhysicalFile(path, base.read_regular)

    def test_captured_import_executes_original_bytes(self):
        name = '_current_g3_original_import_control'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.py'; original = b'value = 17\n'
            path.write_bytes(b'raise RuntimeError("replacement executed")\n')
            try:
                loaded = g3.execute_captured(name, path, original)
                self.assertEqual(loaded.value, 17)
                self.assertEqual(loaded.__file__, str(path))
                with self.assertRaises(ValueError): g3.execute_captured(name, path, original)
            finally:
                sys.modules.pop(name, None)

    def test_failed_import_does_not_leave_partial_module(self):
        name = '_current_g3_failed_import_control'
        with self.assertRaises(RuntimeError):
            g3.execute_captured(name, Path('/unused.py'), b'raise RuntimeError("expected")')
        self.assertNotIn(name, sys.modules)

    def test_duplicate_and_nonfinite_records_refused(self):
        for raw in (b'{"n":1,"n":2}', b'{"n":NaN}', b'{"n":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError): g3.read_json(raw)

    def test_exact_original_driver_and_projection_bytes_retained(self):
        for folder, pins in (('service_current_g3', g3.DRIVER_PINS), ('service_word64', g3.LOWERING_PINS),
                             ('service_bulk', g3.BULK_PINS)):
            for name, expected in pins.items():
                self.assertEqual(g3.pin((HERE / folder / name).read_bytes())['sha256'], expected)

    def test_captured_complete_driver_runs_after_all_paths_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in g3.DRIVER_PINS:
                shutil.copyfile(HERE / 'service_current_g3' / name, root / name)
            admission = module('replaced_path_driver_admission', root / 'current_consumer_admission.py')
            files = {name: (root / name).read_bytes() for name in g3.DRIVER_PINS}
            commands = [admission.captured_driver_command(name, ['--help'], files)
                        for name in ('run_current_consumer.py', 'run_current_source_slot_bridge.py')]
            for name in files:
                (root / name).write_bytes(b'raise RuntimeError("REPLACEMENT_EXECUTED")\n')
            for command in commands:
                outcome = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
                self.assertEqual(outcome.returncode, 0, outcome.stderr)
                self.assertIn(b'--compiler-root', outcome.stdout)
                self.assertNotIn(b'REPLACEMENT_EXECUTED', outcome.stderr)

    def test_captured_command_retains_full_closed_source_inventory(self):
        admission = module('closed_captured_driver_admission', HERE / 'service_current_g3/current_consumer_admission.py')
        files = {name: (HERE / 'service_current_g3' / name).read_bytes() for name in g3.DRIVER_PINS}
        first = admission.captured_driver_command('run_current_consumer.py', ['--help'], files)
        self.assertEqual(first, admission.captured_driver_command('run_current_consumer.py', ['--help'], files))
        changed = dict(files); changed['test_current_consumer_bindings.py'] += b'\n# changed retained source\n'
        self.assertNotEqual(first, admission.captured_driver_command('run_current_consumer.py', ['--help'], changed))
        del changed['test_current_consumer_bindings.py']
        with self.assertRaisesRegex(ValueError, 'closed captured'):
            admission.captured_driver_command('run_current_consumer.py', ['--help'], changed)

    def source_loader_child(self, mode):
        # Audit hooks deliberately last for one interpreter lifetime. Exercise
        # the real import/exec boundary in a fresh process for each case.
        program = r'''
import importlib, importlib.util, json, sys, tempfile
from importlib.machinery import SourceFileLoader
from pathlib import Path
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value
scripts, mode = Path(sys.argv[1]), sys.argv[2]
base = load('control_base', scripts / 'public_hia_service_compiler.py')
g3 = load('control_g3', scripts / 'public_hia_service_g3.py')
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    legacy = mode == 'legacy_alias'
    module_name = 'native_transport_v5' if legacy else 'tools.binding'
    relative = g3.LEGACY_MODULE_PATHS[module_name] if legacy else 'tools/binding.py'
    path = root / relative
    path.parent.mkdir(parents=True)
    raw = (b'raise RuntimeError("expected body failure")\n' if mode == 'module_failure'
           else b'def nested():\n    return 17\nvalue = 17\n' if mode == 'nested_code'
           else b'value = 17\n')
    path.write_bytes(raw)
    finder = g3.source_module_type(base)(root, {relative: g3.pin(raw)})
    finder.install()
    if legacy:
        sys.path.insert(0, str(path.parent))
    if mode in ('ordinary', 'legacy_alias'):
        value = importlib.import_module(module_name)
        assert type(value.__spec__.loader) is SourceFileLoader
        assert value.__spec__.origin == value.__file__ == str(path)
        assert value.value == 17
        assert finder.executed[module_name] == (relative, value)
        finder.recheck_executed()
    elif mode == 'module_failure':
        try:
            importlib.import_module('tools.binding')
        except RuntimeError:
            pass
        else:
            raise AssertionError('module body did not fail')
        assert 'tools.binding' not in sys.modules
        try:
            finder.recheck_executed()
        except ValueError as error:
            assert 'completed module' in str(error)
        else:
            raise AssertionError('failed module was admitted as completed')
    else:
        importlib.import_module('tools')
        spec = finder.find_spec('tools.binding')
        value = importlib.util.module_from_spec(spec)
        sys.modules['tools.binding'] = value
        if mode == 'replace_source':
            path.write_bytes(b'value = 18\n')
            action = lambda: spec.loader.exec_module(value)
        else:
            text = (b'def nested():\n    return 18\nvalue = 17\n' if mode == 'nested_code'
                    else b'value = 18\n')
            changed = compile(text, str(path), 'exec', dont_inherit=True)
            action = lambda: exec(changed, value.__dict__)
        try:
            action()
        except ValueError as error:
            assert 'before execution' in str(error), str(error)
        else:
            raise AssertionError('changed code was executed')
        assert not hasattr(value, 'value')
        assert 'tools.binding' not in finder.executed
print(json.dumps({'case': mode, 'passed': True}))
'''
        outcome = subprocess.run([sys.executable, '-I', '-B', '-c', program, str(HERE), mode],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(outcome.returncode, 0, outcome.stderr.decode())

    def test_real_repository_loader_type_is_preserved(self):
        self.source_loader_child('ordinary')

    def test_original_unqualified_workspace_alias_is_bound(self):
        self.source_loader_child('legacy_alias')

    def test_changed_source_is_rejected_before_real_loader_execution(self):
        self.source_loader_child('replace_source')

    def test_changed_code_is_rejected_before_exec(self):
        self.source_loader_child('replace_code')

    def test_nested_code_is_rejected_before_exec(self):
        self.source_loader_child('nested_code')

    def test_failed_module_cannot_be_admitted_as_completed(self):
        self.source_loader_child('module_failure')

    def test_python314_slice_constants_retain_all_typed_fields(self):
        expected = g3.execution_value(slice(None, 7, -1))
        self.assertEqual(expected, ('slice', ('NoneType', None), ('int', 7), ('int', -1)))
        for changed in (slice(0, 7, -1), slice(None, 8, -1), slice(None, 7, None),
                        slice(None, 7, True)):
            self.assertNotEqual(g3.execution_value(changed), expected)


if __name__ == '__main__':
    unittest.main()

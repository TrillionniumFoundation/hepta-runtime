"""Current carrier source and evidence controls; these do not execute native images."""
import hia_native_read_package_context as _package_context
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from hia_native_worker_read_declared_v1 import build_carrier as build

class CarrierSourceControls(unittest.TestCase):

    def test_complete_public_imports_and_original_sources_are_source_only(self):
        script = "\nimport json, os, sys\nsys.path.insert(0, sys.argv[1])\nmutating = {'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',\n'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen','os.system',\n'os.exec','os.posix_spawn','os.fork','mmap.__new__'}\ndef audit(event, args):\n    bad = event in mutating\n    if event == 'open':\n        flags = args[2]\n        bad = type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR |\n                os.O_CREAT | os.O_TRUNC | os.O_APPEND))\n    if bad:\n        raise RuntimeError('source-only carrier attempted ' + event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import build_carrier\nprint(json.dumps(build_carrier.preflight(), sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        r = json.loads(result.stdout)
        self.assertTrue(r['passed'] and r['source_after'])
        self.assertEqual(r['core'], build.current.CORE)
        self.assertEqual(r['catalog'], build.current.CATALOG)
        self.assertEqual(r['historical'], build.HISTORICAL_CORE)
        self.assertEqual(r['complete_core_source_files'], len(_package_context.current().core_rows))
        self.assertEqual(r['retained_source_files'], 15)
        self.assertEqual(r['native_target_entries'], 0)
        self.assertEqual(r['entry_modules'], list(build.ENTRY_MODULES))
        self.assertEqual(r['role_names'], list(build.ROLE_NAMES))
        self.assertEqual(r['flow_order'], list(build.FLOW_ORDER))
        self.assertEqual(len(r['programs']), 9)
        self.assertEqual(len(r['adapter_bindings']), 5)
        self.assertTrue(all((p['schema'] == 'hepta.hia.program.v8' and p['functions'] <= 128 and (p['blocks'] <= 1536) for p in r['programs'].values())))
        self.assertTrue(all((r[k] is False for k in build.FALSE_BOUNDARIES)))

    def test_manifest_cannot_rebind_sources_roles_or_qualification(self):
        path = _package_context.package_input(build.HERE, 'CARRIER_SOURCE_PINS.json')
        original_read = build.admission.read_regular
        original = json.loads(original_read(path))
        missing = copy.deepcopy(original['retained_files'])
        missing.pop(next(iter(missing)))
        for field, value in [('core', build.HISTORICAL_CORE), ('catalog', {'bytes': 0, 'sha256': '0' * 64}), ('retained_files', missing), ('flow_order', list(reversed(build.FLOW_ORDER))), ('role_names', list(reversed(build.ROLE_NAMES))), ('historical_receipts_consumed', True), ('whole_worker_release_qualified', True)]:
            altered = copy.deepcopy(original)
            altered[field] = value
            raw = build.canonical(altered)

            def reader(p, *args, **kwargs):
                return raw if Path(p) == path else original_read(p, *args, **kwargs)
            with self.subTest(field=field), mock.patch.object(build.admission, 'read_regular', reader):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()

    def test_capture_refuses_missing_and_changed_original_member(self):
        manifest, _ = build.load_inputs()
        with tempfile.TemporaryDirectory(prefix='hia-carrier-capture-') as temporary:
            root = Path(temporary)
            for name in manifest['retained_files']:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(build.admission.read_regular(build.HISTORICAL / name))
                path.chmod(420)
            path = root / build.FINAL_SOURCE
            raw = path.read_bytes()
            path.unlink()
            with mock.patch.object(build, 'HISTORICAL', root):
                with self.assertRaises(build.admission.SourceRefused):
                    build.source_plan()
            path.write_bytes(raw + b'\n')
            path.chmod(420)
            with mock.patch.object(build, 'HISTORICAL', root):
                with self.assertRaises(build.admission.SourceRefused):
                    build.source_plan()

    def test_foreign_public_entry_is_refused(self):
        importer = build.importlib.import_module

        def foreign(name):
            if name == 'tools.hia_native_adapter_binding':
                return types.SimpleNamespace(__file__='/unselected/hia_native_adapter_binding.py')
            return importer(name)
        with mock.patch.object(build.importlib, 'import_module', foreign):
            with self.assertRaises(build.admission.SourceRefused):
                build.entry_modules()

    def test_final_frame_requires_complete_order_and_canonical_elf(self):
        from tools.hia_native_adapter_binding import elf_header
        images = {}
        for index, role in enumerate(build.FLOW_ORDER):
            raw = bytearray(elf_header() + bytes([index + 1]))
            struct.pack_into('<2Q', raw, 96, len(raw), len(raw))
            images[role] = bytes(raw)
        frame, bodies = build.final_frame(images)
        self.assertEqual(frame, build.FINAL_MAGIC + struct.pack('<4Q', 1, 1, 1, 1) + bytes(range(1, 5)))
        self.assertEqual(tuple(bodies), build.FLOW_ORDER)
        cases = [dict(list(images.items())[:-1]), dict(reversed(list(images.items()))), {**images, 'additional': next(iter(images.values()))}]
        altered = images.copy()
        altered['read'] = altered['read'][:96] + bytes(16) + altered['read'][112:]
        cases.append(altered)
        for value in cases:
            with self.subTest(keys=list(value)):
                with self.assertRaises((build.admission.SourceRefused, ValueError)):
                    build.final_frame(value)
        self.assertEqual(build.flow_frame(b'policy'), b'HIADPK01' + struct.pack('<Q', 6) + b'policy')
        for invalid in (b'', bytearray(b'p'), b'x' * build.CAPACITY):
            with self.assertRaises(build.admission.SourceRefused):
                build.flow_frame(invalid)

    def test_startup_timeout_preserves_primary_and_both_stream_attempts(self):
        primary = subprocess.TimeoutExpired(['/not-executed'], 3, output=b'partial-out', stderr=b'partial-err')
        original_save = build.save
        attempted = []

        def evidence(path, raw, *args):
            attempted.append(path.name)
            if path.name.endswith(('.stdout.bin', '.json')) and (not path.name.endswith('.request.json')):
                raise OSError(28, 'injected evidence ENOSPC')
            return original_save(path, raw, *args)
        with tempfile.TemporaryDirectory(prefix='hia-carrier-evidence-') as temporary:
            output = Path(temporary) / 'controls'
            with mock.patch.object(build.subprocess, 'run', side_effect=primary) as process, mock.patch.object(build, 'save', evidence):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    build.startup_refusals(Path('/not-executed'), output)
            self.assertIs(caught.exception, primary)
            self.assertEqual(process.call_count, 1)
            self.assertEqual(process.call_args.kwargs['timeout'], 3)
            self.assertEqual(process.call_args.kwargs['env'], {'PATH': ''})
            self.assertEqual((output / 'missing-external-roles.stderr.bin').read_bytes(), b'partial-err')
            self.assertIn('missing-external-roles.stdout.bin', attempted)
            self.assertIn('missing-external-roles.json', attempted)
            self.assertTrue(any(('Carrier process evidence:' in n for n in primary.__notes__)))

    def run_negative_record(self, change=None):
        from tools import qualify_hia_selfhost as original
        with tempfile.TemporaryDirectory(prefix='hia-carrier-refusal-record-') as temporary:
            output = Path(temporary)
            program = output / 'not-executed.flat'
            program.write_bytes(b'source-control-only')
            raw = program.read_bytes()
            stages = types.SimpleNamespace(images={program: raw}, runner='1' * 64, retained={})
            source, observed = (b'X', b'\xa5')
            child = {'status': 'returned', 'abi_status': 0, 'core_u32': 4294967294, 'result_u64': 4294967294, 'return_encoding': 'zero-extended-u32', 'source_unchanged': True, 'image_sha256': build.admission.pin(raw)['sha256'], 'source_sha256': build.admission.pin(source)['sha256'], 'limits': {**build.LIMITS, 'output_capacity': 1}, 'forbidden_compiler_modules_loaded': [], 'output_sha256': build.admission.pin(observed)['sha256']}
            receipt = {**copy.deepcopy(child), 'case': 'control', 'input_sha256': build.admission.pin(source)['sha256'], 'input_bytes': len(source), 'artifact_sha256': build.admission.pin(raw)['sha256'], 'format': 'flat-x86-64', 'runner_sha256': stages.runner, 'wall_elapsed_ns': 1}
            request = {'format': 'flat-x86-64', 'image': str(program), 'image_sha256': build.admission.pin(raw)['sha256'], 'source': str(output / 'control.input.bin'), 'source_sha256': build.admission.pin(source)['sha256'], 'capacity': 1, 'workspace_size': build.CAPACITY, 'workspace_fill': 0, 'output': str(output / 'control.output.bin')}
            if change is not None:
                change(receipt, child, request)

            def invoke(directory, label, image, payload, *, capacity):
                self.assertEqual((directory, label, image, payload, capacity), (output, 'control', program, source, 1))
                for suffix, data in [('.input.bin', source), ('.output.bin', observed), ('.request.json', build.canonical(request)), ('.stdout.log', build.canonical(child)), ('.stderr.log', b''), ('.receipt.json', build.canonical(receipt))]:
                    build.save(output / (label + suffix), data)
                return (receipt, observed)
            with mock.patch.object(original, 'invoke', invoke):
                result = build.negative_call(stages, output, 'control', program, source, 1, 4294967294)
            self.assertEqual(len(stages.retained), 6)
            return result

    def test_refusal_receipt_keeps_small_buffer_and_typed_original_limits(self):
        result = self.run_negative_record()
        self.assertEqual(result['output_bytes'], 1)
        self.assertEqual(result['original_wall_limit_seconds'], 20)
        self.assertEqual(result['receipt']['limits'], {**build.LIMITS, 'output_capacity': 1})
        mutations = [lambda r, c, q: r.update(result_u64=float(4294967294)), lambda r, c, q: r.update(input_bytes=True), lambda r, c, q: r['limits'].update(cpu_seconds=10.0), lambda r, c, q: r['limits'].update(output_capacity=build.CAPACITY), lambda r, c, q: r.update(artifact_sha256='0' * 64), lambda r, c, q: r.update(format='different'), lambda r, c, q: r.update(wall_elapsed_ns=False)]
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index):
                with self.assertRaises(build.admission.SourceRefused):
                    self.run_negative_record(mutation)

    def test_refusal_saved_child_and_request_cannot_disagree(self):
        mutations = [lambda r, c, q: c.update(core_u32=4294967295), lambda r, c, q: r.update(unbound_field=0), lambda r, c, q: q.update(capacity=2), lambda r, c, q: q.update(image='/different.flat')]
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index):
                with self.assertRaises(build.admission.SourceRefused):
                    self.run_negative_record(mutation)

    def test_completed_startup_cannot_pass_incomplete_evidence(self):
        original_save = build.save

        def evidence(path, raw, *args):
            if path.name.endswith('.stdout.bin'):
                raise OSError(28, 'injected evidence ENOSPC')
            return original_save(path, raw, *args)
        result = subprocess.CompletedProcess(['/not-executed'], 4, stdout=b'', stderr=b'native HIA Read Store transport refused\n')
        with tempfile.TemporaryDirectory(prefix='hia-carrier-completed-record-') as temporary:
            output = Path(temporary) / 'controls'
            with mock.patch.object(build.subprocess, 'run', return_value=result) as process, mock.patch.object(build, 'save', evidence):
                with self.assertRaises(build.admission.SourceRefused):
                    build.startup_refusals(Path('/not-executed'), output)
            self.assertEqual(process.call_count, 1)
            record = json.loads((output / 'missing-external-roles.json').read_bytes())
            self.assertTrue(record['completed'])
            self.assertFalse(record['timed_out'])
            self.assertEqual(record['retention_errors'][0]['stage'], '.stdout.bin')
if __name__ == '__main__':
    unittest.main()

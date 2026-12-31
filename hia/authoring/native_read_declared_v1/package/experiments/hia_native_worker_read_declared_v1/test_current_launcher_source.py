"""Current launcher source and evidence controls; these do not execute native images."""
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
from hia_native_worker_read_declared_v1 import build_current_launcher as build

class LauncherSourceControls(unittest.TestCase):

    def test_complete_public_imports_and_original_sources_are_source_only(self):
        script = "\nimport json, os, sys\nsys.path.insert(0, sys.argv[1])\nmutating = {'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',\n'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen','os.system',\n'os.exec','os.posix_spawn','os.fork','mmap.__new__'}\ndef audit(event, args):\n    bad = event in mutating\n    if event == 'open':\n        flags = args[2]\n        bad = type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR |\n                os.O_CREAT | os.O_TRUNC | os.O_APPEND))\n    if bad:\n        raise RuntimeError('source-only carrier attempted ' + event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import build_current_launcher\nprint(json.dumps(build_current_launcher.preflight(), sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        r = json.loads(result.stdout)
        self.assertTrue(r['passed'] and r['source_after'])
        self.assertEqual(r['core'], build.current.CORE)
        self.assertEqual(r['catalog'], build.current.CATALOG)
        self.assertEqual(r['historical'], build.HISTORICAL_CORE)
        self.assertEqual(r['complete_core_source_files'], len(_package_context.current().core_rows))
        self.assertEqual(r['retained_source_files'], 3)
        self.assertEqual(r['native_target_entries'], 0)
        self.assertEqual(r['entry_modules'], list(build.ENTRY_MODULES))
        self.assertEqual(r['role_names'], list(build.ROLE_NAMES))
        self.assertEqual(r['outer_argv'], list(build.OUTER_ARGV))
        self.assertEqual(len(r['programs']), 2)
        self.assertEqual(r['platform'], build.PLATFORM)
        self.assertTrue(all((p['schema'] == 'hepta.hia.program.v8' and p['functions'] <= 128 and (p['blocks'] <= 1536) for p in r['programs'].values())))
        self.assertTrue(all((r[k] is False for k in build.FALSE_BOUNDARIES)))

    def test_manifest_cannot_rebind_sources_roles_or_qualification(self):
        path = _package_context.package_input(build.HERE, 'LAUNCHER_SOURCE_PINS.json')
        original_read = build.admission.read_regular
        original = json.loads(original_read(path))
        missing = copy.deepcopy(original['retained_files'])
        missing.pop(next(iter(missing)))
        for field, value in [('core', build.HISTORICAL_CORE), ('catalog', {'bytes': 0, 'sha256': '0' * 64}), ('retained_files', missing), ('outer_argv', list(reversed(build.OUTER_ARGV))), ('role_names', list(reversed(build.ROLE_NAMES))), ('historical_receipts_consumed', True), ('whole_worker_release_qualified', True)]:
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
            path = root / build.AUTHORITY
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
            self.assertEqual((output / 'missing-arguments.stderr.bin').read_bytes(), b'partial-err')
            self.assertIn('missing-arguments.stdout.bin', attempted)
            self.assertIn('missing-arguments.json', attempted)
            self.assertTrue(any(('Launcher process evidence:' in n for n in primary.__notes__)))

    def test_completed_startup_cannot_pass_incomplete_evidence(self):
        original_save = build.save

        def evidence(path, raw, *args):
            if path.name.endswith('.stdout.bin'):
                raise OSError(28, 'injected evidence ENOSPC')
            return original_save(path, raw, *args)
        result = subprocess.CompletedProcess(['/not-executed'], 4, stdout=b'', stderr=b'native read launcher configuration\n')
        with tempfile.TemporaryDirectory(prefix='hia-carrier-completed-record-') as temporary:
            output = Path(temporary) / 'controls'
            with mock.patch.object(build.subprocess, 'run', return_value=result) as process, mock.patch.object(build, 'save', evidence):
                with self.assertRaises(build.admission.SourceRefused):
                    build.startup_refusals(Path('/not-executed'), output)
            self.assertEqual(process.call_count, 1)
            record = json.loads((output / 'missing-arguments.json').read_bytes())
            self.assertTrue(record['completed'])
            self.assertFalse(record['timed_out'])
            self.assertEqual(record['retention_errors'][0]['stage'], '.stdout.bin')

    def test_complete_elf_platform_and_authority_are_bound(self):
        from hepta.hia_agent_assembly import assemble_program
        data = assemble_program((build.HISTORICAL / build.PACKER).read_bytes()).as_dict()
        prefix = bytearray(6368)
        written = set()
        for fn in data['functions'][1:17]:
            self.assertEqual(len(fn['blocks']), 1)
            values = {}
            for op in fn['blocks'][0]['ops']:
                kind, args = (op['op'], op['args'])
                if kind == 'const':
                    values[op['out'][0]['name']] = op['attrs']['value']
                elif kind == 'int.cast':
                    self.assertEqual(op['attrs']['mode'], 'wrap')
                    target = op['out'][0]
                    width = {'u8': 8, 'u64': 64, 'usize': 64}[target['type']]
                    values[target['name']] = values[args[0]] & (1 << width) - 1
                elif kind in ('call', 'buffer.store'):
                    if kind == 'call':
                        self.assertEqual(op['attrs']['function'], 'f18')
                    self.assertEqual(args[0], 'v0')
                    at, value = (values[args[1]], values[args[2]])
                    raw = struct.pack('<Q', value) if kind == 'call' else bytes([value])
                    self.assertTrue(0 <= at < at + len(raw) <= len(prefix))
                    self.assertFalse(written.intersection(range(at, at + len(raw))))
                    prefix[at:at + len(raw)] = raw
                    written.update(range(at, at + len(raw)))
                else:
                    self.fail('unexpected literal writer ' + kind)
        self.assertEqual(written, set(range(len(prefix))))
        self.assertEqual(build.admission.pin(bytes(prefix[176:])), build.PLATFORM)
        authority = b'source-control-only; never executed'
        binary = prefix + authority
        struct.pack_into('<2Q', binary, 96, len(binary), len(binary))
        self.assertFalse(build.verify_launcher(bytes(binary), authority)['dynamic_loader'])
        for at in (0, 24, 96, 104, 176, 6367, len(binary) - 1):
            changed = binary.copy()
            changed[at] ^= 1
            with self.subTest(offset=at), self.assertRaises(build.admission.SourceRefused):
                build.verify_launcher(bytes(changed), authority)
        for changed in (bytes(binary[:-1]), bytes(binary) + b'X'):
            with self.assertRaises(build.admission.SourceRefused):
                build.verify_launcher(changed, authority)
        self.assertEqual(build.pack_frame(authority), b'HIARLK01' + authority)
        for changed in (b'', bytearray(b'x'), b'x' * build.CAPACITY):
            with self.assertRaises(build.admission.SourceRefused):
                build.pack_frame(changed)

    def test_original_template_domain_is_separate_and_cannot_be_relabelled(self):
        original_read = build.admission.read_regular
        path = build.RETAINED / 'LAUNCHER_SOURCE_PINS.json'
        prior_raw = original_read(path)
        prior = json.loads(prior_raw)
        current, _ = build.load_inputs()
        self.assertEqual(build.admission.pin(prior_raw), build.ORIGINAL_MANIFEST_PIN)
        self.assertEqual(current['retained_template_manifest'], build.ORIGINAL_MANIFEST_PIN)
        self.assertNotEqual(current['core'], prior['core'])
        self.assertNotEqual(current['catalog'], prior['catalog'])
        for name in ('historical', 'retained_files', 'original_programs', 'platform', 'outer_argv', 'role_names'):
            self.assertEqual(current[name], prior[name])
        for name, value in (('core', current['core']), ('platform', {'bytes': 6193, 'sha256': '0' * 64}), ('role_names', list(reversed(build.ROLE_NAMES)))):
            changed = copy.deepcopy(prior)
            changed[name] = value
            raw = build.canonical(changed)

            def read(candidate, *args, **kwargs):
                return raw if Path(candidate) == path else original_read(candidate, *args, **kwargs)
            with self.subTest(field=name), mock.patch.object(build.admission, 'read_regular', read):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()
if __name__ == '__main__':
    unittest.main()

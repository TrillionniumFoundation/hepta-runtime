"""Actual isolated imports and captured terminal transport source controls."""
import hia_native_read_package_context as _package_context
import copy
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from hia_native_worker_read_declared_v1 import build_request as build
from experiments.hia_native_worker_read_recovery_v1 import request_controls as controls
from hia_native_worker_read_declared_v1 import request_imports as imports

class CurrentRequestTerminalImportSourceControls(unittest.TestCase):

    def test_complete_original_scalar_and_adapter_are_separate_bound_sources(self):
        captured = build.capture_controls()
        self.assertEqual(len(captured), 3)
        raw = captured['hepta/hia_scalar_reference_native.py']
        self.assertEqual(build.admission.pin(raw), {'bytes': 34405, 'sha256': '943caaf87dde645f2738136aa70bca2d65461ffe71763ed5d3b10be2c73dfe3a'})
        adapter, scalar = controls.terminal_modules(captured)
        self.assertEqual(adapter._run_sealed.__code__.co_filename, 'captured-original:hepta/hia_worker_request_native.py')
        self.assertEqual(scalar.sealed_reference_bytes.__wrapped__.__code__.co_filename, 'captured-original:hepta/hia_scalar_reference_native.py')
        self.assertEqual(scalar._seals(fcntl), 15)
        self.assertNotIn('hepta.hia_scalar_reference_native', sys.modules)

    def test_actual_late_import_uses_captured_module_and_closes_original_fds(self):
        adapter, scalar = controls.terminal_modules(build.capture_controls())
        program, frame = (b'not-an-executable', (b'first', b'second'))
        descriptors = []
        result = object()

        class Recorder:

            @staticmethod
            def run(args, **kwargs):
                fd = int(args[0].removeprefix('/proc/self/fd/'))
                source = kwargs['stdin']
                descriptors.extend((fd, source))
                self.assertEqual(kwargs, {'stdin': source, 'pass_fds': (fd,), 'capture_output': True, 'env': {'PATH': ''}})
                self.assertEqual(os.pread(fd, 100, 0), program)
                self.assertEqual(os.pread(source, 100, 0), b''.join(frame))
                for descriptor in descriptors:
                    self.assertEqual(fcntl.fcntl(descriptor, getattr(fcntl, 'F_GET_SEALS', 1034)) & scalar._seals(fcntl), 15)
                return result
        adapter.subprocess = Recorder
        foreign = types.ModuleType('hepta.hia_scalar_reference_native')
        foreign.sealed_reference_bytes = lambda *_args: self.fail('ambient legacy module used')
        with mock.patch.dict(sys.modules, {'hepta.hia_scalar_reference_native': foreign}):
            self.assertIs(adapter._run_sealed(program, *frame), result)
        self.assertEqual(len(descriptors), 2)
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_original_transport_failure_preserves_cause_and_closes_both_fds(self):
        adapter, _scalar = controls.terminal_modules(build.capture_controls())
        original = OSError('source-control transport failure')
        descriptors = []

        class Recorder:

            @staticmethod
            def run(args, **kwargs):
                descriptors.extend((int(args[0].removeprefix('/proc/self/fd/')), kwargs['stdin']))
                raise original
        adapter.subprocess = Recorder
        with self.assertRaises(OSError) as caught:
            adapter._run_sealed(b'not-an-executable', b'frame')
        self.assertIs(caught.exception, original)
        self.assertEqual(len(descriptors), 2)
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_unlisted_historical_import_is_refused(self):
        adapter, _scalar = controls.terminal_modules(build.capture_controls())
        importer = adapter.__dict__['__builtins__']['__import__']
        for name, level in (('hia_scalar_reference_native', 1), ('hepta.hia_scalar_reference_native', 0)):
            with self.subTest(name=name), self.assertRaises(build.admission.SourceRefused):
                importer(name, adapter.__dict__, None, ('NativeScalarReference',), level)

    def test_missing_changed_and_extra_control_sources_refuse(self):
        original = build.capture_controls()
        manifest = (build.RETAINED / 'REQUEST_CONTROL_PINS.json').read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'REQUEST_CONTROL_PINS.json').write_bytes(manifest)
            for name, raw in original.items():
                path = root / 'controls' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                path.chmod(420)
            with mock.patch.object(build, 'RETAINED', root):
                self.assertEqual(build.capture_controls(), original)
                for name, raw in original.items():
                    path = root / 'controls' / name
                    path.unlink()
                    with self.subTest(missing=name), self.assertRaises((OSError, build.admission.SourceRefused)):
                        build.capture_controls()
                    path.write_bytes(raw[:-1] + b'!')
                    path.chmod(420)
                    with self.subTest(changed=name), self.assertRaises(build.admission.SourceRefused):
                        build.capture_controls()
                    path.write_bytes(raw)
                changed = json.loads(manifest)
                changed['files']['hepta/foreign.py'] = changed['files'][next(iter(original))]
                (root / 'REQUEST_CONTROL_PINS.json').write_bytes(build.canonical(changed))
                with self.assertRaises(build.admission.SourceRefused):
                    build.capture_controls()

    def test_frozen_extension_and_historical_inputs_are_closed(self):
        baseline, raw = build.profile.load_manifest()
        captured = build.capture_controls()
        frozen = imports.extensions()
        value = imports.request(baseline, captured, Path(tempfile.gettempdir()) / 'source-preflight')
        imports.admit_request(value, baseline, raw, frozen, captured)
        for field, replacement in (('native_target_entries', True), ('native_target_entries', 1), ('core', {}), ('catalog', {}), ('root', '/foreign'), ('historical_controls', {})):
            wrong = copy.deepcopy(value)
            wrong[field] = replacement
            with self.subTest(field=field), self.assertRaises(build.admission.SourceRefused):
                imports.admit_request(wrong, baseline, raw, frozen, captured)
        for path in imports.EXTENSIONS:
            for missing in (False, True):
                wrong = copy.deepcopy(value)
                if missing:
                    del wrong['extensions'][path]
                else:
                    wrong['extensions'][path]['sha256'] = '0' * 64
                with self.subTest(path=path, missing=missing), self.assertRaises(build.admission.SourceRefused):
                    imports.admit_request(wrong, baseline, raw, frozen, captured)

class CurrentRequestIsolatedImportSourceControls(unittest.TestCase):

    def test_all_actual_import_side_effects_stay_in_private_preflight_directory(self):
        baseline, _ = build.profile.load_manifest()
        captured = build.capture_controls()
        script = "import json,os,pathlib,sys\nroot=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(root))\nvalue=json.loads(sys.stdin.buffer.read(65537))\nprivate=pathlib.Path(value['directory'])/'source-import-module-workspace'\nmutations=[]\ndef observe(event,args):\n if event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn','os.fork','mmap.__new__'):\n  raise RuntimeError('source-only import attempted target/process execution: '+event)\n if event=='open':\n  flags=args[2]\n  if not isinstance(flags,int) or not flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):return\n  paths=(args[0],)\n elif event in ('os.mkdir','os.remove','os.rmdir','os.chmod','os.chown','os.truncate','os.utime'):\n  paths=(args[0],)\n elif event in ('os.rename','os.link','os.symlink'):\n  paths=args[:2]\n else:return\n observed=[]\n for path in paths:\n  if not isinstance(path,(str,bytes)):raise RuntimeError('unbound descriptor mutation')\n  resolved=pathlib.Path(os.fsdecode(path)).absolute().resolve()\n  if not resolved.is_relative_to(private.resolve()):raise RuntimeError('import mutated outside private directory: '+str(resolved))\n  observed.append(str(resolved))\n mutations.append({'event':event,'paths':observed})\n if len(mutations)>256:raise RuntimeError('unbounded import side effects')\nsys.addaudithook(observe)\nfrom hia_native_worker_read_declared_v1 import request_imports\nreport=request_imports.check(value)\nprint(json.dumps({'report':report,'mutations':mutations},sort_keys=True))\n"
        with tempfile.TemporaryDirectory() as temporary:
            value = imports.request(baseline, captured, Path(temporary))
            child = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(imports.ROOT)]), input=build.canonical(value), capture_output=True, cwd=imports.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, timeout=30, check=False)
            self.assertEqual(child.returncode, 0, child.stderr.decode())
            self.assertEqual(child.stderr, b'')
            observed = json.loads(child.stdout)
            self.assertTrue(observed['report']['passed'])
            self.assertEqual(observed['report']['native_target_entries'], 0)
            self.assertTrue(observed['report']['native_build_directory_unchanged'])
            self.assertGreater(len(observed['mutations']), 0)
            private = Path(temporary) / 'source-import-module-workspace'
            self.assertTrue(all((Path(path).is_relative_to(private) for event in observed['mutations'] for path in event['paths'])))
            self.assertFalse((Path(temporary) / 'schema-modules').exists())

    def test_every_selected_public_entry_is_an_exact_source_member(self):
        baseline, _ = build.profile.load_manifest()
        for name in imports.ENTRY_MODULES:
            relative = (_package_context.current().module_source(name) if name == _package_context.current().module_prefix or name.startswith(_package_context.current().module_prefix + '.') else name.replace('.', '/') + '.py')
            with self.subTest(module=name):
                if relative in baseline['core_files']:
                    raw = build.admission.capture(imports.ROOT, relative, baseline['core_files'][relative])
                else:
                    self.assertIn(relative, imports.EXTENSIONS)
                    raw = build.admission.read_regular(_package_context.mapped_input(imports.ROOT, relative))
                self.assertGreater(len(raw), 0)

    def test_preflight_timeout_preserves_original_partial_streams_without_retry(self):
        baseline, _ = build.profile.load_manifest()
        captured = build.capture_controls()
        original = subprocess.TimeoutExpired(['original-child'], 30, output=b'original\x00partial-stdout', stderr=b'original\x00partial-stderr')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with mock.patch.object(imports.subprocess, 'run', side_effect=original) as run:
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    imports.run_preflight(baseline, captured, output)
            self.assertIs(caught.exception, original)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.kwargs['timeout'], 30)
            self.assertEqual((output / 'source-import-preflight.stdout').read_bytes(), original.stdout)
            self.assertEqual((output / 'source-import-preflight.stderr').read_bytes(), original.stderr)
            receipt = json.loads((output / 'source-import-preflight.process.json').read_bytes())
            self.assertEqual(receipt['request'], build.admission.pin((output / 'source-import-preflight.request').read_bytes()))
            self.assertFalse(receipt['completed'])
            self.assertTrue(receipt['timed_out'])
            self.assertIsNone(receipt['returncode'])

    def test_preflight_launch_and_child_failure_keep_distinct_original_receipts(self):
        baseline, _ = build.profile.load_manifest()
        captured = build.capture_controls()
        for failure in (OSError('original launch failure'), subprocess.CompletedProcess(['original-child'], 7, b'original out', b'original err')):
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary)
                options = {'side_effect': failure} if isinstance(failure, OSError) else {'return_value': failure}
                with mock.patch.object(imports.subprocess, 'run', **options) as run:
                    with self.assertRaises((OSError, build.admission.SourceRefused)):
                        imports.run_preflight(baseline, captured, output)
                self.assertEqual(run.call_count, 1)
                receipt = json.loads((output / 'source-import-preflight.process.json').read_bytes())
                self.assertFalse(receipt['timed_out'])
                self.assertEqual(receipt['completed'], not isinstance(failure, OSError))
                self.assertEqual(receipt['returncode'], None if isinstance(failure, OSError) else 7)
                self.assertEqual((output / 'source-import-preflight.stderr').read_bytes(), b'' if isinstance(failure, OSError) else b'original err')

    def test_actual_all_entry_imports_and_source_checks_in_fresh_child(self):
        baseline, _ = build.profile.load_manifest()
        captured = build.capture_controls()
        with tempfile.TemporaryDirectory() as temporary:
            try:
                report = imports.run_preflight(baseline, captured, Path(temporary))
            except BaseException as exc:
                stderr = Path(temporary) / 'source-import-preflight.stderr'
                if stderr.exists():
                    exc.add_note('Original preflight stderr: ' + stderr.read_text()[:8192])
                raise
            self.assertFalse((Path(temporary) / 'schema-modules').exists())
            self.assertTrue((Path(temporary) / 'source-import-module-workspace').is_dir())
            self.assertTrue(report['native_build_directory_unchanged'])
            from hia_native_worker_read_declared_v1 import schema_modules

            class ReachedFirstCompilerCall(Exception):
                pass

            class SourceOnlyBoundary:
                calls = 0

                def compile(self, *_args, **_kwargs):
                    self.calls += 1
                    raise ReachedFirstCompilerCall
            boundary = SourceOnlyBoundary()
            with self.assertRaises(ReachedFirstCompilerCall):
                schema_modules.prepare_owners(Path(temporary) / 'schema-modules', Path('/unexecuted-compiler'), boundary, baseline)
            self.assertEqual(boundary.calls, 1)
        self.assertEqual(report['native_target_entries'], 0)
        self.assertEqual(report['complete_core_source_files'], 4786)
        self.assertEqual(set(report['role_programs']), set(build.author.ROLE_PROGRAMS))
        loaded = report['loaded_repository_sources']
        for path in ('hepta/__init__.py', 'hepta/hia_module_compiler_v9_producer.py', 'experiments/hia_native_worker_read_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_read_recovery_v1/request_controls.py', 'experiments/hia_native_worker_read_declared_v1/__init__.py', 'experiments/hia_native_worker_read_declared_v1/request_controls.py', 'experiments/hia_native_worker_read_declared_v1/request_imports.py', 'experiments/hia_native_worker_read_declared_v1/schema_modules.py', 'experiments/hia_compiler_modules_v5/native_transport_v5.py'):
            self.assertIn(path, loaded)
        self.assertTrue(report['passed'] and report['source_after'])
        self.assertTrue(all((report[key] is False for key in build.profile.FALSE_BOUNDARIES)))
if __name__ == '__main__':
    unittest.main()

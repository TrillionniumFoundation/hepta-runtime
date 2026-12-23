"""Actual current business author outputs, source domains and closed modes."""
import hia_native_read_package_context as _package_context
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from experiments.hia_native_worker_read_declared_v1 import current_business_author as author
from experiments.hia_native_worker_read_declared_v1 import schema_contract
from experiments.hia_native_worker_read_declared_v1 import current_profile as profile
from experiments.hia_native_worker_read_recovery_v1 import qualify_components as legacy
ROOT = _package_context.current().core_root
PROGRAM_PINS = schema_contract.load()['business_programs']

class CurrentBusinessAuthorSourceControls(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='current-business-source-controls-')
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.output = Path(cls.temporary.name) / 'authored'
        temporary_root = Path(cls.temporary.name) / 'author-temporary'
        temporary_root.mkdir(mode=448)
        expected = Path(cls.temporary.name) / 'expected-programs.json'
        expected.write_bytes(profile.canonical(PROGRAM_PINS))
        result = subprocess.run(_package_context.current().forward_python([sys.executable, '-B', '-m', 'experiments.hia_native_worker_read_declared_v1.current_business_author', '--core-source-root', str(ROOT), '--output', str(cls.output), '--expected-programs', str(expected)]), cwd=ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1', 'TMPDIR': str(temporary_root)}, capture_output=True, timeout=90, check=False)
        if result.returncode:
            raise AssertionError(result.stderr.decode())
        cls.report = json.loads((cls.output / 'REPORT.json').read_bytes())

    def test_current_and_retained_source_domains_and_no_native_authority(self):
        report = self.report
        self.assertEqual(report['core'], profile.CORE)
        self.assertEqual(report['catalog'], profile.CATALOG)
        self.assertEqual(report['complete_core_source_files'], 4765)
        self.assertEqual(len(report['current_author_inputs']), 226)
        self.assertEqual(report['current_mcp_author_source_count'], 220)
        self.assertEqual(len(report['retained_author_inputs']), 10)
        self.assertEqual(len(report['request_profile_dependencies']), 3)
        self.assertEqual(report['native_target_entries'], 0)
        self.assertTrue(report['frozen_programs_checked'] and report['source_generation_only'])
        self.assertTrue(report['source_after'])
        self.assertTrue(all((report[key] is False for key in profile.FALSE_BOUNDARIES)))
        relation = report['journal_compatibility']
        self.assertEqual(relation['catalog'], profile.CATALOG)
        self.assertEqual(relation['current_tools'], relation['original_tools'] + ['hia_slot_status'])
        self.assertEqual(relation['original_tools'][11], 'hia_resource_read')
        self.assertEqual(len(relation['public_tools']), 12)

    def test_complete_seven_programs_fit_original_flat_limits(self):
        from hepta.hia_agent_assembly import assemble_program, render_assembly
        self.assertEqual(set(self.report['programs']), set(PROGRAM_PINS))
        for name, expected in PROGRAM_PINS.items():
            raw = (self.output / (name + '.hepta')).read_bytes()
            with self.subTest(program=name):
                self.assertEqual(author.admission.pin(raw), {key: expected[key] for key in ('bytes', 'sha256')})
                document = assemble_program(raw).as_dict()
                self.assertEqual(render_assembly(document).encode(), raw)
                self.assertEqual(document['schema'], 'hepta.hia.program.v8')
                functions = document['functions']
                blocks = [block for function in functions for block in function['blocks']]
                self.assertLessEqual(len(functions), 128)
                self.assertLessEqual(len(blocks), 1536)
                self.assertLessEqual(sum((len(block['ops']) for block in blocks)), 8192)
                self.assertTrue(all((len(function['blocks']) <= 256 for function in functions)))
        for name in author.business.PROGRAMS:
            current = self.report['programs'][name]
            old = legacy.PROGRAM_PINS[name]['source']
            if name == 'agent_journal':
                self.assertNotEqual(current['sha256'], old['sha256'])
            else:
                self.assertEqual({key: current[key] for key in ('bytes', 'sha256')}, old)

    def test_all_eight_role_prefixes_have_the_original_closed_mode_and_images(self):
        prefixes = self.report['role_prefixes']
        self.assertEqual(set(prefixes), set(author.business.ROLE_PROGRAMS))
        self.assertEqual(self.report['role_modes'], author.stdio.ROLE_MODES)
        self.assertEqual(set(self.report['role_modes'].values()), {4, 16, 17, 21, 23, 24, 25})
        for role, row in prefixes.items():
            raw = (self.output / 'prefixes' / (role + '.bin')).read_bytes()
            self.assertEqual(author.admission.pin(raw), row['prefix'])
            self.assertEqual(raw[:7], b'\x7fELF\x02\x01\x01')
            if role == author.stdio.JOURNAL_ROLE:
                self.assertEqual(row['mode'], 'journal-two-image-v1')
                self.assertEqual(row['images'], ['agent_journal', 'agent_journal_transport'])
                self.assertEqual(len(row['calls']), 2)
            else:
                self.assertEqual(row['mode'], author.stdio.ROLE_MODES[role])
                self.assertEqual(row['images'], [author.business.ROLE_PROGRAMS[role]])
                self.assertEqual(len(row['calls']), 1)
            self.assertEqual(len(set(row['calls'])), len(row['calls']))
            for hole in row['calls']:
                self.assertTrue(176 <= hole <= len(raw) - 4)
                self.assertIn(raw[hole - 1], (232, 233))
                self.assertEqual(raw[hole:hole + 4], bytes(4))

    def test_current_build_rejects_foreign_author_catalog_source_and_qualification(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        baseline, _ = profile.load_manifest()
        before = profile.capture_core(ROOT, baseline)
        drivers = {name: author.admission.read_regular(_package_context.mapped_input(ROOT, name)) for name in build.DRIVERS}
        build.admit_author(self.report, drivers, before)
        changes = [('core', {'commit': '0' * 40, 'tree': '0' * 40}), ('catalog', {'bytes': 1, 'sha256': '0' * 64}), ('native_target_entries', True), ('source_after', False), ('whole_worker_release_qualified', True), ('current_author_inputs', {}), ('driver_sources', {}), ('frozen_programs_checked', False), ('source_generation_only', False)]
        for key, value in changes:
            report = copy.deepcopy(self.report)
            report[key] = value
            with self.subTest(field=key), self.assertRaises(author.admission.SourceRefused):
                build.admit_author(report, drivers, before)
        report = copy.deepcopy(self.report)
        report['programs']['agent_journal']['sha256'] = legacy.PROGRAM_PINS['agent_journal']['source']['sha256']
        with self.assertRaises(author.admission.SourceRefused):
            build.admit_author(report, drivers, before)

    def test_complete_native_prefix_relation_and_closed_frame_rejections(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        images = {name: bytes([index + 1]) * (19 + index) for index, name in enumerate(author.business.PROGRAMS)}
        for role, row in self.report['role_prefixes'].items():
            prefix = (self.output / 'prefixes' / (role + '.bin')).read_bytes()
            packer, packet, image = build.packed_relation(role, prefix, row, images)
            payload = b''.join((images[name] for name in row['images']))
            self.assertEqual(image[len(prefix):], payload)
            self.assertEqual(struct.unpack_from('<2Q', image, 96), (len(image), len(image)))
            offset = len(prefix)
            unchanged = bytearray(image[:len(prefix)])
            unchanged[96:112] = prefix[96:112]
            for hole, name in zip(row['calls'], row['images']):
                self.assertEqual(hole + 4 + struct.unpack_from('<i', image, hole)[0], offset)
                unchanged[hole:hole + 4] = prefix[hole:hole + 4]
                offset += len(images[name])
            self.assertEqual(bytes(unchanged), prefix)
            if role == author.stdio.JOURNAL_ROLE:
                self.assertEqual(packer, 'agent_journal_stdio_packer')
                self.assertEqual(packet, struct.pack('<8s2Q', b'HIAJPK01', *[len(images[name]) for name in row['images']]) + payload)
            else:
                self.assertEqual(packer, 'retained_read_stdio_packer')
                self.assertEqual(packet, struct.pack('<8sQ', b'HIAMCPK1', row['mode']) + payload)
            for field, bad in (('mode', 5), ('calls', [{}]), ('calls', [True]), ('calls', [-1]), ('images', ['agent_journal', 'agent_read_page'])):
                mutated = copy.deepcopy(row)
                mutated[field] = bad
                with self.subTest(role=role, field=field, bad=bad), self.assertRaises(author.admission.SourceRefused):
                    build.packed_relation(role, prefix, mutated, images)
            with self.assertRaises(author.admission.SourceRefused):
                build.packed_relation(role, prefix + b'\x00', row, images)

    def test_all_actual_business_imports_and_public_control_entries_have_no_side_effects(self):
        script = "\nimport json, os, pathlib, sys\nsys.path.insert(0, sys.argv[1])\nattempts = []\nmutating = {'os.mkdir', 'os.remove', 'os.rmdir', 'os.rename', 'os.link', 'os.symlink',\n            'os.chmod', 'os.chown', 'os.truncate', 'os.utime', 'subprocess.Popen',\n            'os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'mmap.__new__'}\ndef audit(event, args):\n    forbidden = event in mutating\n    if event == 'open':\n        flags = args[2]\n        forbidden = type(flags) is int and bool(flags & (\n            os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))\n    if forbidden:\n        attempts.append(event)\n        raise RuntimeError('source-only business preflight attempted ' + event)\nsys.addaudithook(audit)\nfrom experiments.hia_native_worker_read_declared_v1 import build_business\nreport = build_business.preflight()\nassert attempts == []\nprint(json.dumps(report, sort_keys=True))\n"
        child = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(ROOT)]), cwd=ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(child.returncode, 0, child.stderr.decode())
        value = json.loads(child.stdout)
        self.assertTrue(value['passed'] and value['source_after'])
        self.assertEqual(value['native_target_entries'], 0)
        self.assertEqual(value['complete_core_source_files'], 4765)
        self.assertEqual(value['original_tests_constructed'], 23)
        self.assertEqual(value['core'], profile.CORE)
        self.assertEqual(value['catalog'], profile.CATALOG)

    def test_bounded_source_child_retains_original_partial_streams_without_retry(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            original = subprocess.TimeoutExpired(['source-child'], 30, output=b'partial out\x00', stderr=b'partial err\xff')
            with mock.patch.object(build.subprocess, 'run', side_effect=original) as run:
                with self.assertRaises(subprocess.TimeoutExpired) as observed:
                    build.run_child(['/source-child'], output, 'source-import-preflight', 30)
            self.assertIs(observed.exception, original)
            run.assert_called_once()
            self.assertEqual((output / 'source-import-preflight.stdout').read_bytes(), original.stdout)
            self.assertEqual((output / 'source-import-preflight.stderr').read_bytes(), original.stderr)
            request = json.loads((output / 'source-import-preflight.request.json').read_bytes())
            receipt = json.loads((output / 'source-import-preflight.process.json').read_bytes())
            self.assertEqual(request['timeout_seconds'], 30)
            self.assertTrue(receipt['timed_out'] and receipt['launched'])
            self.assertIsNone(receipt['returncode'])

    def test_evidence_failure_keeps_original_child_cause_and_attempts_other_streams(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            original = subprocess.TimeoutExpired(['source-child'], 30, output=b'out', stderr=b'err')
            save = build.save

            def fail_one(path, raw, mode=384):
                if path.name == 'source-import-preflight.stdout':
                    raise OSError('retained evidence test refusal')
                return save(path, raw, mode)
            with mock.patch.object(build.subprocess, 'run', side_effect=original), mock.patch.object(build, 'save', side_effect=fail_one):
                with self.assertRaises(subprocess.TimeoutExpired) as observed:
                    build.run_child(['/source-child'], output, 'source-import-preflight', 30)
            self.assertIs(observed.exception, original)
            self.assertEqual((output / 'source-import-preflight.stderr').read_bytes(), b'err')
            self.assertTrue((output / 'source-import-preflight.process.json').is_file())
            self.assertTrue(any(('evidence retention failed' in note for note in original.__notes__)))

class CurrentBusinessBuildCleanupSourceControls(unittest.TestCase):

    def test_actual_build_double_failure_preserves_primary_after_all_mapping_cleanup(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compiler = root / 'fixture-compiler-never-executed'
            compiler.write_bytes(b'not a native image')
            original = subprocess.TimeoutExpired(['source-child'], 30, output=b'out', stderr=b'err')
            retained = []
            closed = []
            close = build.NativeStages.close
            save = build.save

            def observed_close(stages):
                close(stages)
                closed.append({'calls': len(stages.calls), 'attempts': len(stages.attempts)})

            def fail_final_report(path, raw, mode=384):
                if path.name == 'BUILD.json':
                    retained.append(json.loads(raw))
                    raise OSError(28, 'source control evidence volume full')
                return save(path, raw, mode)
            with mock.patch.object(build, 'B3_BYTES', compiler.stat().st_size), mock.patch.object(build, 'B3_SHA256', author.admission.pin(compiler.read_bytes())['sha256']), mock.patch.object(build, 'run_child', side_effect=original) as child, mock.patch.object(build, 'imported_sources', return_value={}), mock.patch.object(build.NativeStages, 'close', observed_close), mock.patch.object(build, 'save', side_effect=fail_final_report):
                with self.assertRaises(subprocess.TimeoutExpired) as observed:
                    build.build(ROOT, compiler, root / 'build')
            self.assertIs(observed.exception, original)
            child.assert_called_once()
            self.assertEqual(closed, [{'calls': 0, 'attempts': 0}])
            self.assertEqual(len(retained), 1)
            report = retained[0]
            self.assertFalse(report['passed'])
            self.assertTrue(report['mappings_closed'] and report['source_after'])
            self.assertEqual(report['cleanup_errors'], [])
            self.assertEqual(report['native_compile_or_pack_calls'], 0)
            self.assertTrue(all((report[key] is False for key in profile.FALSE_BOUNDARIES)))
            self.assertTrue(any(('report-retention' in note for note in original.__notes__)))
            publication_error = OSError(28, 'source control evidence volume full')
            with mock.patch.object(build, 'save', side_effect=publication_error):
                with self.assertRaises(author.admission.SourceRefused) as observed:
                    build.retain_report(root, {'passed': False}, None, [])
            self.assertIs(observed.exception.__cause__, publication_error)

class BusinessSourceChildStorageTests(unittest.TestCase):

    def test_real_author_child_uses_owned_temporary_parent(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            script = 'import json,tempfile;print(json.dumps({"temporary_parent":tempfile.gettempdir()}))'
            child = build.run_child(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script]), output, 'source-author', 90)
            self.assertEqual(child.returncode, 0, child.stderr)
            expected = output / 'source-author-temporary'
            self.assertEqual(json.loads(child.stdout)['temporary_parent'], str(expected))
            self.assertEqual(expected.stat().st_mode & 511, 448)
            request = json.loads((output / 'source-author.request.json').read_bytes())
            self.assertEqual(request['env']['TMPDIR'], str(expected))
            self.assertEqual(request['timeout_seconds'], 90)

    def test_preexisting_temporary_parent_refuses_before_child(self):
        from experiments.hia_native_worker_read_declared_v1 import build_business as build
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / 'source-author-temporary').mkdir()
            with mock.patch.object(build.subprocess, 'run') as child:
                with self.assertRaises(FileExistsError):
                    build.run_child(['/source-child'], output, 'source-author', 90)
                child.assert_not_called()
            self.assertFalse((output / 'source-author.request.json').exists())
if __name__ == '__main__':
    unittest.main()

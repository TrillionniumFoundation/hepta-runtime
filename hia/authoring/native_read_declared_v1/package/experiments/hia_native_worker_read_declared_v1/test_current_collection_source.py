"""Source and failure controls for current collection; no native product runs."""
import hia_native_read_package_context as _package_context
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from hia_native_worker_read_declared_v1 import build_current_collection as build

class CurrentCollectionSourceTests(unittest.TestCase):

    def test_fresh_current_source_preflight_has_no_product_or_process_effects(self):
        code = "\nimport json,os,sys\nsys.path.insert(0,sys.argv[1])\nmutating={'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',\n          'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen',\n          'os.system','os.exec','os.posix_spawn','os.fork','mmap.__new__'}\ndef audit(event,args):\n    bad=event in mutating\n    if event=='open':\n        flags=args[2]\n        bad=type(flags) is int and bool(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))\n    if bad: raise RuntimeError('source preflight attempted '+event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import build_current_collection\nprint(json.dumps(build_current_collection.preflight(),sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', code, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        data = json.loads(result.stdout)
        self.assertTrue(data['passed'] and data['source_after'])
        self.assertEqual(data['core'], build.current.CORE)
        self.assertEqual(data['catalog'], build.current.CATALOG)
        self.assertEqual(data['complete_core_source_files'], len(_package_context.current().core_rows))
        self.assertEqual(data['core'], build.current.CORE)
        self.assertEqual(data['original_driver'], build.ORIGINAL_DRIVER)
        self.assertIs(data['historical_results_transferred'], False)
        self.assertEqual(data['retained_source_files'], 22)
        self.assertEqual(data['native_target_entries'], 0)
        self.assertEqual(len(data['programs']), 13)
        self.assertEqual(sum((row['schema'] == 'hepta.hia.program.v8' for row in data['programs'].values())), 3)
        self.assertEqual(sum((row['schema'] == 'hepta.hia.program.v9' for row in data['programs'].values())), 10)
        self.assertEqual(len(data['original_tests']), 17)
        self.assertEqual(data['entry_modules'], list(build.ENTRY_MODULES))
        self.assertFalse(data['historical_full_worker_authority_selected'])
        self.assertTrue(all((data[key] is False for key in build.FALSE_BOUNDARIES)))

    def test_old_manifest_is_retained_without_rebinding_its_worker_authority(self):
        manifest, raw, sources, inventory = build.retained_inputs()
        self.assertEqual(build.admission.pin(raw), build.ORIGINAL_MANIFEST)
        self.assertEqual(manifest['core']['commit'], '7f157455a5de6775fee9a9decb638f284bc83958')
        self.assertEqual(len(manifest['native_authority']), 1888)
        self.assertEqual(len(sources), 22)
        self.assertEqual(len(build.contract.PARTS), 13)
        self.assertEqual(len(build.contract.SPECS), 4)
        self.assertEqual([sum((name.startswith(stem + '.') for name in inventory)) for stem in build.TESTS], [7, 10])
        altered = copy.deepcopy(manifest)
        altered['core'] = build.current.CORE
        with mock.patch.object(build.admission, 'load_manifest', return_value=(altered, build.canonical(altered))):
            with self.assertRaises(build.admission.SourceRefused):
                build.retained_inputs()

    def test_missing_changed_and_fifo_original_sources_refuse_before_execution(self):
        manifest, _raw, sources, _inventory = build.retained_inputs()
        name = 'examples/hia_bootstrap/release_collection_make.hepta'
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-source-') as temporary:
            root = Path(temporary)
            for relative, raw in sources.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                path.chmod(420 if manifest['component_files'][relative]['mode'] == '100644' else 493)
            selected = root / name
            selected.unlink()
            with mock.patch.object(build, 'HISTORICAL', root), mock.patch.object(build.subprocess, 'run') as process:
                with self.assertRaises(build.admission.SourceRefused):
                    build.retained_inputs()
                selected.write_bytes(sources[name] + b'\n')
                selected.chmod(420)
                with self.assertRaises(build.admission.SourceRefused):
                    build.retained_inputs()
                selected.unlink()
                os.mkfifo(selected)
                with self.assertRaises(build.admission.SourceRefused):
                    build.retained_inputs()
                process.assert_not_called()

    def test_foreign_core_root_and_wrong_b3_cannot_create_output_or_launch(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-b3-') as temporary:
            root = Path(temporary)
            compiler = root / 'wrong.bin'
            compiler.write_bytes(b'not the retained B3')
            with mock.patch.object(build, 'preflight') as preflight, mock.patch.object(build, 'owned_child') as child:
                for source in (root, build.ROOT):
                    with self.subTest(source=source), self.assertRaises(build.admission.SourceRefused):
                        build.build(source, compiler, root / 'must-not-exist')
                self.assertFalse((root / 'must-not-exist').exists())
                preflight.assert_not_called()
                child.assert_not_called()

    def test_foreign_public_entry_and_selected_native_observer_are_refused(self):
        importer = build.importlib.import_module

        def foreign(name):
            if name == 'tools.qualify_hia_selfhost':
                return types.SimpleNamespace(__file__='/unselected/qualify_hia_selfhost.py', NATIVE_OBSERVER=None)
            return importer(name)
        with mock.patch.object(build.importlib, 'import_module', side_effect=foreign):
            with self.assertRaises(build.admission.SourceRefused):
                build.entry_modules()
        module = importer('tools.qualify_hia_selfhost')
        with mock.patch.object(module, 'NATIVE_OBSERVER', Path('/unselected/observer')):
            with self.assertRaises(build.admission.SourceRefused):
                build.entry_modules()

    def test_fixed_tools_are_copied_and_changed_private_bytes_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-tools-') as temporary:
            folder = Path(temporary)
            rows = build.capture_tools(folder)
            self.assertEqual(set(rows), set(build.TOOLS))
            for name in build.TOOLS:
                path = Path(rows[name]['captured'])
                self.assertEqual(path.parent, folder / 'tools')
                self.assertEqual(path.stat().st_mode & 511, 320)
                self.assertEqual(build.admission.pin(path.read_bytes()), {key: rows[name][key] for key in ('bytes', 'sha256')})
            changed = folder / 'tools' / 'nm'
            changed.chmod(448)
            changed.write_bytes(changed.read_bytes() + b'X')
            changed.chmod(320)
            with self.assertRaises(build.admission.SourceRefused):
                build.recheck_tools(folder, rows)

    def test_original_tool_options_and_closed_command_set_are_required(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-options-') as temporary:
            commands = build.PinnedCommands(Path(temporary), {})
            with mock.patch.object(commands.recorder, 'invoke') as execute:
                for command in (['python', '-c', 'pass'], ['/usr/bin/as'], [], ['as', 'bad\x00arg']):
                    with self.subTest(command=command), self.assertRaises(build.admission.SourceRefused):
                        commands.invoke(command)
                with self.assertRaises(build.admission.SourceRefused):
                    commands.run(['as'], check=True, capture_output=True, timeout=31)
                with self.assertRaises(build.admission.SourceRefused):
                    commands.check_output(['nm'], text=True)
                execute.assert_not_called()

    def test_process_timeout_retains_both_original_partials_and_primary(self):
        primary = subprocess.TimeoutExpired(['/not-executed'], 30, output=b'original-out', stderr=b'original-err')
        original_save = build.save
        attempted = []

        def retain(path, raw, *args):
            attempted.append(path.name)
            if path.name.endswith(('.stdout.bin', '.json')):
                raise OSError(28, 'injected evidence ENOSPC')
            return original_save(path, raw, *args)
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-timeout-') as temporary:
            recorder = build.ProcessRecorder(Path(temporary) / 'calls')
            execute = mock.Mock(side_effect=primary)
            with mock.patch.object(build, 'save', side_effect=retain):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    recorder.invoke(['/not-executed'], {'timeout': 30, 'input': b'input'}, execute=execute)
            self.assertIs(caught.exception, primary)
            self.assertEqual(execute.call_count, 1)
            self.assertEqual((recorder.folder / 'call-000.stderr.bin').read_bytes(), b'original-err')
            self.assertEqual((recorder.folder / 'call-000.input.bin').read_bytes(), b'input')
            self.assertIn('call-000.stdout.bin', attempted)
            self.assertIn('call-000.json', attempted)
            self.assertTrue(recorder.records[0]['timed_out'])
            self.assertTrue(any(('Collection source/cleanup/evidence:' in note for note in primary.__notes__)))

    def test_completed_process_cannot_pass_missing_stream_evidence(self):
        original_save = build.save

        def retain(path, raw, *args):
            if path.name.endswith('.stdout.bin'):
                raise OSError(28, 'injected missing stdout')
            return original_save(path, raw, *args)
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-completed-') as temporary:
            recorder = build.ProcessRecorder(Path(temporary) / 'calls')
            execute = mock.Mock(return_value=subprocess.CompletedProcess(['/not-executed'], 0, b'out', b'err'))
            with mock.patch.object(build, 'save', side_effect=retain):
                with self.assertRaises(build.admission.SourceRefused):
                    recorder.invoke(['/not-executed'], {'timeout': 30}, execute=execute)
            row = json.loads((recorder.folder / 'call-000.json').read_bytes())
            self.assertTrue(row['completed'])
            self.assertFalse(row['retention_complete'])
            self.assertFalse(row['timed_out'])
            self.assertEqual((recorder.folder / 'call-000.stderr.bin').read_bytes(), b'err')
            self.assertEqual(execute.call_count, 1)

    def test_launch_failure_is_distinct_and_never_retried(self):
        primary = FileNotFoundError('original launch refusal')
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-launch-') as temporary:
            recorder = build.ProcessRecorder(Path(temporary) / 'calls')
            execute = mock.Mock(side_effect=primary)
            with self.assertRaises(FileNotFoundError) as caught:
                recorder.invoke(['/not-executed'], {'timeout': 30}, execute=execute)
            self.assertIs(caught.exception, primary)
            self.assertEqual(execute.call_count, 1)
            row = json.loads((recorder.folder / 'call-000.json').read_bytes())
            self.assertFalse(row['completed'])
            self.assertFalse(row['timed_out'])
            self.assertNotIn('stdout', row)

    def test_final_report_loss_preserves_failure_and_cannot_create_pass(self):
        primary = subprocess.TimeoutExpired(['original-owner'], 20)
        with mock.patch.object(build, 'save', side_effect=OSError(28, 'injected report ENOSPC')):
            build.retain(Path('/not-written'), {'passed': False}, primary, [])
            self.assertTrue(any(('report-retention' in note for note in primary.__notes__)))
            with self.assertRaises(build.admission.SourceRefused):
                build.retain(Path('/not-written'), {'passed': True}, None, [])

    def test_changed_packer_image_refuses_before_native_child(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-packer-') as temporary:
            program = Path(temporary) / 'packer.bin'
            program.write_bytes(b'changed fixture, never executable')
            stages = types.SimpleNamespace(images={program: b'original fixture'})
            with mock.patch.object(build, 'owned_child') as execute:
                with self.assertRaises(build.admission.SourceRefused):
                    build.packed_output(stages, Path(temporary), 'case', program, b'input', None)
                execute.assert_not_called()

    @staticmethod
    def pack_fixture(folder, *, mutate_input=False, primary=None):
        program, frame = (b'source-only fixture; not executable', b'original input')
        (folder / 'program.bin').write_bytes(program)
        (folder / 'input.bin').write_bytes(frame)

        class Memory:
            closed = False

            def __getitem__(self, key):
                return program[key]

            def close(self):
                self.closed = True
        image = types.SimpleNamespace(memory=Memory())

        def call(source, size, output, capacity, workspace, worksize):
            if primary is not None:
                raise primary
            if mutate_input:
                source[0] = b'X'
            build.C.memmove(output, b'fixture', 7)
            workspace[0] = b'Q'
            return 7
        image.call = call
        return (image, {'program': build.admission.pin(program), 'source': build.admission.pin(frame)})

    def test_pack_fixture_records_original_full_buffers_and_closes_mapping(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-pack-observation-') as temporary:
            folder = Path(temporary)
            image, request = self.pack_fixture(folder)
            with mock.patch.object(build.contract, 'Native', return_value=image), mock.patch.object(build.resource, 'setrlimit'):
                report = build.pack_child(folder, request)
            self.assertTrue(report['passed'] and report['mapping_closed'])
            self.assertTrue(image.memory.closed)
            self.assertEqual(report['core_u32'], 7)
            self.assertEqual(report['return_abi'], 'original-c-uint32')
            self.assertEqual((folder / 'output.bin').read_bytes(), b'fixture' + bytes((2 << 20) - 7))
            self.assertEqual((folder / 'workspace.bin').read_bytes(), b'Q' + bytes((1 << 20) - 1))
            self.assertEqual((folder / 'input-after.bin').read_bytes(), b'original input')

    def test_pack_fixture_input_mutation_refuses_and_closes_mapping(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-pack-mutation-') as temporary:
            folder = Path(temporary)
            image, request = self.pack_fixture(folder, mutate_input=True)
            with mock.patch.object(build.contract, 'Native', return_value=image), mock.patch.object(build.resource, 'setrlimit'):
                with self.assertRaises(build.admission.SourceRefused):
                    build.pack_child(folder, request)
            self.assertTrue(image.memory.closed)
            report = json.loads((folder / 'original-pack.json').read_bytes())
            self.assertFalse(report['passed'])
            self.assertTrue(report['mapping_closed'])
            self.assertEqual((folder / 'input-after.bin').read_bytes(), b'Xriginal input')

    def test_pack_primary_and_mapping_close_survive_report_loss(self):
        primary = subprocess.TimeoutExpired(['fixture-only'], 20)
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-pack-report-') as temporary:
            folder = Path(temporary)
            image, request = self.pack_fixture(folder, primary=primary)
            with mock.patch.object(build.contract, 'Native', return_value=image), mock.patch.object(build.resource, 'setrlimit'), mock.patch.object(build, 'save', side_effect=OSError(28, 'injected report loss')):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    build.pack_child(folder, request)
            self.assertIs(caught.exception, primary)
            self.assertTrue(image.memory.closed)
            self.assertTrue(any(('report-retention' in note for note in primary.__notes__)))

    def test_pack_wrong_request_refuses_before_any_mapping(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-pack-request-') as temporary:
            folder = Path(temporary)
            _image, request = self.pack_fixture(folder)
            request['source'] = build.admission.pin(b'wrong input')
            with mock.patch.object(build.contract, 'Native') as native:
                with self.assertRaises(build.admission.SourceRefused):
                    build.pack_child(folder, request)
                native.assert_not_called()

    def test_parent_reconciles_original_stream_bytes_after_completed_process(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-streams-') as temporary:
            recorder = build.ProcessRecorder(Path(temporary) / 'calls')
            execute = mock.Mock(return_value=subprocess.CompletedProcess(['/not-executed'], 4, b'out', b'err'))
            recorder.invoke(['/not-executed'], {'timeout': 30, 'input': b'input'}, execute=execute)
            build.recheck_records(recorder.folder, recorder.records)
            output = recorder.folder / 'call-000.stdout.bin'
            output.write_bytes(b'out-with-extra-bytes')
            with self.assertRaises(build.admission.SourceRefused):
                build.recheck_records(recorder.folder, recorder.records)
            output.write_bytes(b'out')
            recorder.records[0]['stdout_file'] = '../not-selected'
            with self.assertRaises(build.admission.SourceRefused):
                build.recheck_records(recorder.folder, recorder.records)

    def test_installed_tool_hardlinks_are_observed_without_relaxing_source_admission(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-tool-links-') as temporary:
            path = Path(temporary) / 'installed-tool'
            raw = b'\x7fELFsource-only fixture; never executed'
            path.write_bytes(raw)
            os.link(path, path.with_name('installed-tool-alias'))
            self.assertEqual(path.stat().st_nlink, 2)
            with self.assertRaises(build.admission.SourceRefused):
                build.read(path)
            observed, identity = build.system_tool_snapshot(path)
            self.assertEqual(observed, raw)
            self.assertEqual(identity['links'], 2)
            self.assertEqual(identity['inode'], path.stat().st_ino)
            self.assertEqual(path.stat().st_nlink, 2)

    def test_installed_tool_reader_refuses_fifo_symlink_and_replaced_leaf(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-tool-type-') as temporary:
            root = Path(temporary)
            fifo = root / 'fifo'
            os.mkfifo(fifo)
            with self.assertRaises(build.admission.SourceRefused):
                build.system_tool_snapshot(fifo)
            path = root / 'tool'
            path.write_bytes(b'fixture')
            link = root / 'symlink'
            link.symlink_to(path.name)
            with self.assertRaises(build.admission.SourceRefused):
                build.system_tool_snapshot(link)
            original_open = os.open
            opened = []

            def replace(name, flags, *args, **kwargs):
                if name == path.name:
                    self.assertTrue(flags & os.O_NONBLOCK)
                    path.unlink()
                    os.mkfifo(path)
                fd = original_open(name, flags, *args, **kwargs)
                opened.append(fd)
                return fd
            with mock.patch.object(build.os, 'open', side_effect=replace):
                with self.assertRaises(build.admission.SourceRefused):
                    build.system_tool_snapshot(path)
            for fd in opened:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_installed_tool_reader_refuses_same_inode_change_during_read(self):
        with tempfile.TemporaryDirectory(prefix='hia-current-collection-tool-change-') as temporary:
            path = Path(temporary) / 'tool'
            path.write_bytes(b'original')
            original_read = os.read
            changed = False

            def mutate(fd, size):
                nonlocal changed
                raw = original_read(fd, size)
                if not changed:
                    changed = True
                    path.write_bytes(b'mutation')
                return raw
            with mock.patch.object(build.os, 'read', side_effect=mutate):
                with self.assertRaises(build.admission.SourceRefused):
                    build.system_tool_snapshot(path)

class InstalledToolReadConsistencyTests(unittest.TestCase):

    def fixed_tick_identity(self, path):
        original = build.admission.identity
        before = original(path.stat())

        def identity(value):
            actual = original(value)
            self.assertEqual(actual[:7], before[:7])
            return actual[:7] + before[7:]
        return identity

    def test_same_inode_content_change_is_refused_with_identical_metadata(self):
        with tempfile.TemporaryDirectory(prefix='hia-tool-fixed-tick-') as temporary:
            path = Path(temporary) / 'tool'
            path.write_bytes(b'original')
            original_read = os.read
            changed = False

            def mutate(fd, size):
                nonlocal changed
                raw = original_read(fd, size)
                if raw and not changed:
                    changed = True
                    path.write_bytes(b'mutation')
                return raw
            identity = self.fixed_tick_identity(path)
            with mock.patch.object(build.admission, 'identity', side_effect=identity), mock.patch.object(build.os, 'read', side_effect=mutate):
                with self.assertRaises(build.admission.SourceRefused):
                    build.system_tool_snapshot(path)
            self.assertTrue(changed)
            self.assertEqual(path.read_bytes(), b'mutation')

    def test_last_byte_change_after_first_eof_is_refused_with_identical_metadata(self):
        with tempfile.TemporaryDirectory(prefix='hia-tool-tail-change-') as temporary:
            path = Path(temporary) / 'tool'
            content = b'A' * ((1 << 20) + 17)
            path.write_bytes(content)
            original_read = os.read
            changed = False

            def mutate(fd, size):
                nonlocal changed
                raw = original_read(fd, size)
                if not raw and not changed:
                    changed = True
                    with path.open('r+b') as stream:
                        stream.seek(-1, os.SEEK_END)
                        stream.write(b'B')
                return raw
            identity = self.fixed_tick_identity(path)
            with mock.patch.object(build.admission, 'identity', side_effect=identity), mock.patch.object(build.os, 'read', side_effect=mutate):
                with self.assertRaises(build.admission.SourceRefused):
                    build.system_tool_snapshot(path)
            self.assertTrue(changed)
            self.assertEqual(path.read_bytes(), content[:-1] + b'B')

    def test_partial_second_reads_cover_complete_stable_hardlinked_tool(self):
        with tempfile.TemporaryDirectory(prefix='hia-tool-partial-reread-') as temporary:
            path = Path(temporary) / 'tool'
            content = b'complete non-executable tool fixture'
            path.write_bytes(content)
            os.link(path, path.with_name('alias'))
            original_pread = os.pread
            offsets = []

            def partial(fd, size, offset):
                self.assertGreater(size, 0)
                self.assertLessEqual(size, 1 << 20)
                offsets.append(offset)
                return original_pread(fd, min(size, 3), offset)
            with mock.patch.object(build.os, 'pread', side_effect=partial):
                observed, identity = build.system_tool_snapshot(path)
            self.assertEqual(observed, content)
            self.assertEqual(identity['links'], 2)
            self.assertEqual(offsets, list(range(0, len(content), 3)) + [len(content)])
            self.assertEqual(path.stat().st_nlink, 2)

    def test_second_read_early_eof_refuses_instead_of_publishing_a_prefix(self):
        with tempfile.TemporaryDirectory(prefix='hia-tool-reread-eof-') as temporary:
            path = Path(temporary) / 'tool'
            path.write_bytes(b'complete fixture')
            original_pread = os.pread

            def truncate(fd, size, offset):
                return original_pread(fd, 1, offset) if offset == 0 else b''
            with mock.patch.object(build.os, 'pread', side_effect=truncate):
                with self.assertRaises(build.admission.SourceRefused):
                    build.system_tool_snapshot(path)

    def test_second_read_extra_byte_refuses_before_publication(self):
        with tempfile.TemporaryDirectory(prefix='hia-tool-reread-growth-') as temporary:
            path = Path(temporary) / 'tool'
            content = b'complete fixture'
            path.write_bytes(content)
            original_pread = os.pread

            def extra(fd, size, offset):
                return b'X' if offset == len(content) else original_pread(fd, size, offset)
            with mock.patch.object(build.os, 'pread', side_effect=extra):
                with self.assertRaises(build.admission.SourceRefused):
                    build.system_tool_snapshot(path)

    def test_second_read_error_preserves_primary_and_attempts_both_closes(self):
        with tempfile.TemporaryDirectory(prefix='hia-tool-reread-cleanup-') as temporary:
            path = Path(temporary) / 'tool'
            path.write_bytes(b'complete fixture')
            original_close = os.close
            closed = []
            failure = OSError(5, 'injected complete reread failure')

            def close(fd):
                closed.append(fd)
                original_close(fd)
                raise OSError(5, 'injected close diagnostic')
            with mock.patch.object(build.os, 'pread', side_effect=failure), mock.patch.object(build.os, 'close', side_effect=close):
                with self.assertRaises(build.admission.SourceRefused) as caught:
                    build.system_tool_snapshot(path)
            self.assertIs(caught.exception.__cause__, failure)
            self.assertIn('injected complete reread failure', str(caught.exception))
            self.assertTrue(any('installed tool descriptor cleanup' in note for note in caught.exception.__notes__))
            self.assertEqual(len(closed), 2)
            self.assertNotEqual(closed[0], closed[1])
            for fd in closed:
                with self.assertRaises(OSError):
                    os.fstat(fd)

if __name__ == '__main__':
    unittest.main()

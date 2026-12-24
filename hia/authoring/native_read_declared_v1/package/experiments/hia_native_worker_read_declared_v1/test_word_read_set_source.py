"""Source controls for the explicit native 27-file read-set installation author."""
from __future__ import annotations
import hia_native_read_package_context as _package_context
from copy import deepcopy
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from hia_native_worker_read_declared_v1 import install_word_read_set as subject
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
WORD_FIXTURE_PIN = _package_context.current().bound_value('test_word_read_set_source.py', 'WORD_FIXTURE_PIN')

def _independent_phase_input(name):
    context = _package_context.current()
    raw, _ = _package_context.regular(context.phase_path(name))
    _package_context.require(_package_context.pin(raw) == context.phase_pin(name),
                             'independent predecessor bytes differ')
    value = json.loads(raw, object_pairs_hook=_package_context.unique)
    catalog = {key: context.core_rows['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'][key]
               for key in ('bytes', 'sha256')}
    _package_context.require(type(value) is dict and value.get('core') == context.core
                             and value.get('catalog') == catalog,
                             'independent predecessor source identity differs')
    return value

class WordReadSetSourceTests(unittest.TestCase):

    def test_exact_inventory_extends_twenty_six_with_real_launcher(self):
        value, raw = subject.load_inputs()
        original, _ = subject.inventory.load_inputs()
        self.assertEqual(len(value['physical_files']), 27)
        predecessor = _independent_phase_input('CURRENT_INVENTORY_INPUTS.json')
        expected = _independent_phase_input('WORD_READ_SET_INPUTS.json')
        expected_files = {name: {key: row[key] for key in ('bytes', 'sha256', 'mode', 'kind')}
                          for name, row in predecessor['physical_files'].items()}
        expected_files['hia-agent-read-launcher'] = expected['physical_files']['hia-agent-read-launcher']
        self.assertEqual(value['physical_files'], expected_files)
        self.assertEqual(sum((row['bytes'] for row in value['physical_files'].values())),
                         sum((row['bytes'] for row in expected_files.values())))
        self.assertEqual(value['role_names'], original['role_names'])
        self.assertEqual(len(value['role_names']), 19)
        self.assertEqual(value['physical_files']['hia-agent-read-launcher'],
                         expected_files['hia-agent-read-launcher'])
        self.assertEqual({key: value['physical_files']['hia-agent-read-launcher'][key]
                          for key in ('mode', 'kind')}, {'mode': '0500', 'kind': 'ELF'})
        self.assertEqual(value['components']['collection']['commit'], _package_context.current().runtime['commit'])
        self.assertEqual(set(value['components']), {'inventory', 'launcher', 'collection'})
        for name, component in value['components'].items():
            self.assertEqual({field: component[field] for field in ('commit', 'tree')},
                             _package_context.current().runtime, name)
        self.assertEqual(value['collection_original_outer_observer']['status'], 'failed')
        self.assertEqual(admission.pin(raw), subject.MANIFEST_PIN)
        self.assertTrue(all((value[key] is False for key in subject.FALSE_BOUNDARIES)))

    def test_full_public_import_preflight_has_no_native_or_output_side_effect(self):
        code = 'import sys,json;from pathlib import Path;from unittest.mock import patch;sys.path.insert(0,' + repr(str(subject.ROOT)) + ");from hia_native_worker_read_declared_v1 import install_word_read_set as s\nwith patch('subprocess.Popen',side_effect=AssertionError('native launch')), patch('os.execve',side_effect=AssertionError('native exec')), patch.object(Path,'mkdir',side_effect=AssertionError('output directory')):\n result=s.preflight()\nprint(json.dumps(result,sort_keys=True))\n"
        run = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', code]), cwd=subject.ROOT, env=subject.ENV, capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr.decode())
        value = json.loads(run.stdout)
        self.assertTrue(value['passed'] and value['source_after'])
        self.assertEqual(value['complete_core_source_files'], subject.current.FILES)
        self.assertEqual(value['physical_files'], 27)
        self.assertEqual(value['native_target_entries'], 0)
        self.assertIn('tools/hia_selfhost_process_owner.py', value['loaded_repository_sources'])
        self.assertIn('hepta/hia_module_compiler_v9_producer.py', value['loaded_repository_sources'])
        self.assertIn('experiments/hia_native_worker_read_declared_v1/install_word_read_set.py', value['loaded_repository_sources'])
        self.assertTrue(all((value[key] is False for key in subject.FALSE_BOUNDARIES)))

    def test_manifest_source_drift_and_closed_profile_are_refused(self):
        value, raw = subject.load_inputs()
        real = admission.read_regular

        def read(candidate, **kwargs):
            return changed if Path(candidate) == _package_context.package_input(subject.HERE, 'WORD_READ_SET_INPUTS.json') else real(candidate, **kwargs)
        changed = raw + b'\n'
        with patch.object(admission, 'read_regular', side_effect=read):
            with self.assertRaises(admission.SourceRefused):
                subject.load_inputs()
        cases = []
        for key in subject.FALSE_BOUNDARIES:
            item = deepcopy(value)
            item[key] = True
            cases.append(item)
        item = deepcopy(value)
        item['role_names'] = item['role_names'][:-1]
        cases.append(item)
        item = deepcopy(value)
        del item['physical_files']['module-3.bin']
        cases.append(item)
        item = deepcopy(value)
        item['physical_files']['module-0.bin']['sha256'] = '0' * 64
        cases.append(item)
        item = deepcopy(value)
        item['budgets']['wall_seconds'] = 21
        cases.append(item)
        item = deepcopy(value)
        item['core']['commit'] = '0' * 40
        cases.append(item)
        for item in cases:
            changed = subject.canonical(item)
            with self.subTest(item=item.get('core')), patch.object(admission, 'read_regular', side_effect=read), patch.object(subject, 'MANIFEST_PIN', admission.pin(changed)):
                with self.assertRaises(admission.SourceRefused):
                    subject.load_inputs()

    def test_acquisition_binds_bytes_mode_type_links_and_closes_on_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'input'
            raw = b'input'
            path.write_bytes(raw)
            path.chmod(256)
            pin = admission.pin(raw)
            fd = subject.acquire(path, pin, 256)
            try:
                self.assertEqual(os.read(fd, 8), raw)
            finally:
                os.close(fd)
            for wrong in ({'bytes': len(raw), 'sha256': '0' * 64}, {'bytes': len(raw) + 1, 'sha256': pin['sha256']}):
                with self.assertRaises(admission.SourceRefused):
                    subject.acquire(path, wrong, 256)
            with self.assertRaises(admission.SourceRefused):
                subject.acquire(path, pin, 320)
            linked = Path(folder) / 'linked'
            os.link(path, linked)
            with self.assertRaises(admission.SourceRefused):
                subject.acquire(path, pin, 256)
            linked.unlink()
            path.unlink()
            path.symlink_to(linked)
            with self.assertRaises(admission.SourceRefused):
                subject.acquire(path, pin, 256)

    def test_regular_to_fifo_replacement_is_bounded_and_refused(self):
        code = 'import sys,os,tempfile;from pathlib import Path;from unittest.mock import patch;sys.path.insert(0,' + repr(str(subject.ROOT)) + ");from hia_native_worker_read_declared_v1 import install_word_read_set as s\nwith tempfile.TemporaryDirectory() as d:\n p=Path(d)/'input';p.write_bytes(b'');p.chmod(0o400);original=os.open;seen=[]\n def opening(path,flags,*args,**kwargs):\n  if Path(path)==p:\n   seen.append(flags);p.unlink();os.mkfifo(p,0o400)\n  return original(path,flags,*args,**kwargs)\n with patch.object(os,'open',side_effect=opening):\n  try:s.acquire(p,s.admission.pin(b''),0o400)\n  except s.admission.SourceRefused:pass\n  else:raise AssertionError('FIFO admitted')\n assert len(seen)==1 and seen[0]&os.O_NONBLOCK\n print('bounded FIFO refusal')\n"
        run = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', code]), env=subject.ENV, capture_output=True, timeout=3)
        self.assertEqual(run.returncode, 0, run.stderr.decode())
        self.assertEqual(run.stdout, b'bounded FIFO refusal\n')

    def test_acquisition_primary_survives_close_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'input'
            path.write_bytes(b'x')
            path.chmod(256)
            primary = OSError('original read failure')
            seen = []
            close = os.close

            def closing(fd):
                seen.append(fd)
                close(fd)
                raise OSError('cleanup failure')
            with patch.object(os, 'read', side_effect=primary), patch.object(os, 'close', side_effect=closing):
                with self.assertRaises(OSError) as caught:
                    subject.acquire(path, admission.pin(b'x'), 256)
            self.assertIs(caught.exception, primary)
            self.assertTrue(any(('cleanup failure' in text for text in primary.__notes__)))
            self.assertEqual(len(seen), 1)
            with self.assertRaises(OSError):
                os.fstat(seen[0])

    def test_expected_command_has_only_original_native_install_and_verify_argv(self):
        folder = Path('/private/call')
        request = {'tool': 'hia-directory-release-set', 'input': admission.pin(b''), 'directory': '/private/members'}
        self.assertEqual(subject.expected_command('pack', folder, request), ['/private/call/program', '/private/members'])
        for mode in ('install', 'verify'):
            request = {'tool': 'hia-release-set', 'input': admission.pin(b'HIASET01xx'), 'directory': '/private/depot'}
            self.assertEqual(subject.expected_command(mode, folder, request), ['/private/call/program', mode, '/private/depot', request['input']['sha256']])
        for mode in ('attest', 'finalize', 'exec', 'sh'):
            with self.assertRaises(admission.SourceRefused):
                subject.expected_command(mode, folder, request)
        request['input'] = admission.pin(b'')
        with self.assertRaises(admission.SourceRefused):
            subject.expected_command('install', folder, request)
        request['tool'] = 'hia-release-set'
        request['input'] = admission.pin(b'payload')
        with self.assertRaises(admission.SourceRefused):
            subject.expected_command('pack', folder, request)

    def test_exec_second_acquisition_failure_closes_the_original_program_fd(self):
        value, _ = subject.load_inputs()
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            (output / 'members').mkdir()
            folder = output / 'calls' / 'source-pack'
            folder.mkdir(parents=True)
            manifest = value
            state = (None, None, None, manifest, None, {}, None)
            request = {'schema': subject.SCHEMA + '.exec-request', 'phase': 'source-pack', 'mode': 'pack', 'tool': 'hia-directory-release-set', 'directory': str(output / 'members'), 'program': manifest['collection_products']['hia-directory-release-set'], 'input': admission.pin(b''), 'collection_sha256': None, 'core': subject.current.CORE, 'catalog': subject.current.CATALOG, 'root': str(subject.ROOT), 'extensions': {}, 'budgets': manifest['budgets'], 'manifest': subject.MANIFEST_PIN}
            raw = subject.canonical(request)
            subject.save(folder / 'request.json', raw, 256)
            file = output / 'opened'
            file.write_bytes(b'x')
            descriptor = os.open(file, os.O_RDONLY)
            primary = OSError('second FD failure')
            original_cwd = Path.cwd()
            try:
                os.chdir(folder)
                with patch.object(subject, 'snapshot', return_value=state), patch.object(subject, 'acquire', side_effect=[descriptor, primary]):
                    with self.assertRaises(OSError) as caught:
                        subject.exec_child(folder, admission.pin(raw))
                self.assertIs(caught.exception, primary)
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
            finally:
                os.chdir(original_cwd)

    def test_native_receipt_schema_scope_and_original_published_boolean(self):
        digest = 'a' * 64
        receipt = {'schema': 'hepta.hia.release-set-install.v1', 'sha256': digest, 'files': 27, 'volumes': 1, 'published': True}
        raw = json.dumps(receipt, separators=(',', ':')).encode() + b'\n'
        self.assertEqual(subject.check_receipt(raw, digest, True), receipt)
        mutations = [('schema', 'native-worker-install.v1'), ('files', 26), ('files', True), ('volumes', 2), ('published', 1), ('published', False), ('sha256', 'b' * 64)]
        for name, value in mutations:
            changed = dict(receipt)
            changed[name] = value
            with self.subTest(field=name, value=value), self.assertRaises(admission.SourceRefused):
                subject.check_receipt(subject.canonical(changed), digest, True)
        duplicate = raw[:-2] + b',"files":27}\n'
        with self.assertRaises(admission.SourceRefused):
            subject.check_receipt(duplicate, digest, True)
        value = dict(receipt)
        value['published'] = False
        self.assertEqual(subject.check_receipt(subject.canonical(value), digest, False), value)

    def test_packed_transport_requires_exact_original_complete_stream_digest(self):
        raw = b'HIASET01' + bytes(range(64))
        pin = subject.check_pack(raw, (admission.pin(raw)['sha256'] + '\n').encode())
        self.assertEqual(pin, admission.pin(raw))
        for data, stderr in ((b'', b''), (raw, b''), (raw, ('0' * 64 + '\n').encode()), (raw + b'x', (pin['sha256'] + '\n').encode()), (b'OTHER001' + raw[8:], (pin['sha256'] + '\n').encode())):
            with self.assertRaises(admission.SourceRefused):
                subject.check_pack(data, stderr)

    def test_owner_failure_retains_raw_request_and_original_status_without_native_claim(self):
        from tools import hia_selfhost_process_owner as owner
        value, _ = subject.load_inputs()
        state = (None, None, None, value, None, {}, None)
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            (output / 'calls').mkdir()
            members = output / 'members'
            members.mkdir()
            calls = []
            failed = {'status': 'OWNER_UNCONFIRMED_HOLD', 'returncode': None}
            with patch.object(owner, 'run_owned', return_value=failed) as run:
                with self.assertRaises(admission.SourceRefused):
                    subject.owned_call(output, 'source-pack', 'hia-directory-release-set', b'dummy-not-executed', b'', members, state, calls)
            self.assertEqual(len(calls), 1)
            self.assertIs(calls[0]['owner'], failed)
            self.assertFalse(calls[0]['passed'])
            self.assertEqual(run.call_args.kwargs['qualification_seconds'], 20)
            self.assertEqual(run.call_args.kwargs['cleanup_seconds'], 3)
            request = json.loads((output / 'calls/source-pack/request.json').read_bytes())
            self.assertEqual(request['directory'], str(members))
            self.assertEqual(request['mode'], 'pack')
            self.assertEqual(request['input'], admission.pin(b''))
            self.assertEqual(request['budgets'], value['budgets'])

    def test_final_report_failure_keeps_original_capture_error(self):
        value, _ = subject.load_inputs()
        state = (None, None, {}, value, None, {}, {})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            roots = {name: root / name for name in ('inventory', 'launcher', 'collection')}
            for path in roots.values():
                path.mkdir()
            primary = OSError('original capture failure')
            with patch.object(subject, 'snapshot', return_value=state), patch.object(subject, 'capture_inputs', side_effect=primary), patch.object(subject, 'recheck_inputs'), patch.object(subject, 'recheck_sources'), patch.object(subject, 'save', side_effect=OSError('report ENOSPC')):
                with self.assertRaises(OSError) as caught:
                    subject.build(roots, root / 'new-output')
            self.assertIs(caught.exception, primary)
            self.assertTrue(any(('report ENOSPC' in text for text in primary.__notes__)))
            self.assertEqual(list((root / 'new-output').iterdir()), [])

    def test_existing_output_is_rejected_before_capture_or_native_entry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            roots = {name: root / name for name in ('inventory', 'launcher', 'collection')}
            for path in roots.values():
                path.mkdir()
            output = root / 'existing'
            output.mkdir()
            (output / 'original').write_bytes(b'keep')
            with patch.object(subject, 'snapshot', side_effect=AssertionError('capture started')):
                with self.assertRaises(admission.SourceRefused):
                    subject.build(roots, output)
            self.assertEqual((output / 'original').read_bytes(), b'keep')

    def word_fixture(self):
        import base64, zlib
        raw = admission.read_regular(_package_context.package_input(subject.HERE, 'WORD_LAUNCHER_INSTALL_FIXTURES.json'))
        self.assertEqual(admission.pin(raw), WORD_FIXTURE_PIN)
        value = json.loads(raw)
        manifest, _ = subject.load_inputs()
        self.assertEqual(value['producer'], manifest['components']['launcher']['commit'])
        self.assertEqual(value['tree'], manifest['components']['launcher']['tree'])
        files = {}
        for name, row in value['original_files'].items():
            self.assertEqual(row['encoding'], 'base64-zlib')
            data = zlib.decompress(base64.b64decode(row['data'], validate=True))
            self.assertEqual(admission.pin(data), {key: row[key] for key in ('bytes', 'sha256')})
            files[name] = data
        self.assertEqual(set(files), {'BUILD.json', 'hia-agent-read-launcher'})
        self.assertEqual(admission.pin(files['BUILD.json']), manifest['components']['launcher']['report'])
        return (json.loads(files['BUILD.json']), manifest, files['hia-agent-read-launcher'])

    def test_actual_current_word_launcher_full_bytes_and_all_functional_controls(self):
        report, manifest, binary = self.word_fixture()
        with patch('subprocess.Popen', side_effect=AssertionError('native entry forbidden')):
            result = subject.admit_word_launcher(report, manifest, binary)
        self.assertEqual(result, {'authority': manifest['launcher_authority'], 'executable': {key: manifest['physical_files']['hia-agent-read-launcher'][key] for key in ('bytes', 'sha256')}, 'original_authority_controls': 31, 'candidate_authority_controls': 31, 'digest_controls': 25, 'native_compile_or_pack_calls': 4})

    def test_word_construction_cannot_omit_a_stage_or_substitute_old_source(self):
        report, manifest, binary = self.word_fixture()
        mutations = [lambda d: d.update(native_compile_or_pack_calls=3), lambda d: d['native_calls'].pop(), lambda d: d['native_stage_attempts'].pop(), lambda d: d['native_calls'][0].update(source=d['native_calls'][1]['source']), lambda d: d['native_calls'][2].update(predecessor=d['retained_B3']), lambda d: d['native_stage_attempts'][3].update(verified=False), lambda d: d['native_calls'][0]['receipt'].update(source_unchanged=False), lambda d: d['packer_refusals'].pop(), lambda d: d['startup_refusals'].pop(), lambda d: d['startup_refusals'][0].update(timed_out=True), lambda d: d['source_relation'].update(authentication_policy_changed=True), lambda d: d['core'].update(commit='a9f94bafdc63e455cbf3b521e4bfc84aaa417e0c')]
        for index, mutate in enumerate(mutations):
            changed = deepcopy(report)
            mutate(changed)
            with self.subTest(case=index), self.assertRaises(admission.SourceRefused):
                subject.admit_word_launcher(changed, manifest, binary)
        for stage in range(4):
            receipt = report['native_calls'][stage]['receipt']
            for field, value in (('artifact_sha256', '0' * 64), ('image_sha256', '0' * 64), ('source_sha256', '0' * 64), ('input_sha256', '0' * 64), ('input_bytes', receipt['input_bytes'] - 1), ('input_bytes', float(receipt['input_bytes'])), ('format', 'elf-x86-64'), ('case', 'different-stage'), ('abi_status', False), ('core_u32', receipt['core_u32'] - 1)):
                changed = deepcopy(report)
                changed['native_calls'][stage]['receipt'][field] = value
                with self.subTest(stage=stage, field=field, value=value), self.assertRaises(admission.SourceRefused):
                    subject.admit_word_launcher(changed, manifest, binary)
        changed = deepcopy(report)
        for row in changed['packer_refusals']:
            row['expected_core_u32'] = row['receipt']['core_u32'] = 0
        with self.assertRaises(admission.SourceRefused):
            subject.admit_word_launcher(changed, manifest, binary)
        for index, original in enumerate(report['packer_refusals']):
            changed = deepcopy(report)
            row = changed['packer_refusals'][index]
            row['expected_core_u32'] = row['receipt']['core_u32'] = original['expected_core_u32'] ^ 1
            with self.subTest(packer_case=original['case']), self.assertRaises(admission.SourceRefused):
                subject.admit_word_launcher(changed, manifest, binary)
        changed = deepcopy(report)
        changed['startup_refusals'] = [deepcopy(changed['startup_refusals'][0]) for _ in range(7)]
        with self.assertRaises(admission.SourceRefused):
            subject.admit_word_launcher(changed, manifest, binary)
        for field, value in (('case', 'different-startup'), ('args', report['startup_refusals'][1]['args']), ('environment', {'PATH': '/usr/bin'}), ('input', admission.pin(b'')), ('stdout', admission.pin(b'unexpected output')), ('stderr', admission.pin(b''))):
            changed = deepcopy(report)
            changed['startup_refusals'][0][field] = value
            with self.subTest(startup_field=field), self.assertRaises(admission.SourceRefused):
                subject.admit_word_launcher(changed, manifest, binary)

    def test_word_functional_omissions_fail_with_self_consistent_result_digest(self):
        report, manifest, binary = self.word_fixture()
        mutations = [lambda d: d['candidate_authority_calls'].pop(), lambda d: d['candidate_authority_calls'][0].update(guards_unchanged=False), lambda d: d['original_authority_calls'][20].update(returncode=1), lambda d: d['digest_calls'].pop(), lambda d: d['digest_calls'][0].update(digest='0' * 64), lambda d: d['digest_calls'][-1].update(input_unchanged=False), lambda d: d.update(mappings_closed=False), lambda d: d.update(source_after=False), lambda d: d.update(ordinary_mcp_worker_qualified=True)]
        for index, mutate in enumerate(mutations):
            changed = deepcopy(report)
            functional = changed['functional_controls']
            mutate(functional['result'])
            functional['result_pin'] = admission.pin(subject.canonical(functional['result']))
            with self.subTest(case=index), self.assertRaises(admission.SourceRefused):
                subject.admit_word_launcher(changed, manifest, binary)
        for mutate in (lambda d: d.update(original_outputs_reconciled_after_ECHILD=False), lambda d: d['owner'].update(qualification_seconds=150), lambda d: d['owner'].update(timed_out=True)):
            changed = deepcopy(report)
            mutate(changed['functional_controls'])
            with self.assertRaises(admission.SourceRefused):
                subject.admit_word_launcher(changed, manifest, binary)

    def test_word_manifest_and_complete_elf_cannot_be_replaced_by_old_launcher(self):
        report, manifest, binary = self.word_fixture()
        changed = deepcopy(manifest)
        changed['launcher_source_contract']['native_compile_or_pack_calls'] = 3
        with self.assertRaises(admission.SourceRefused):
            subject.admit_word_launcher(report, changed, binary)
        for candidate in (binary[:-1], binary + b'\x00', b'X' + binary[1:]):
            with self.assertRaises(admission.SourceRefused):
                subject.admit_word_launcher(report, manifest, candidate)

    def test_fresh_full_launcher_admission_preserves_complete_import_snapshot(self):
        code = 'import sys;from pathlib import Path;from unittest.mock import patch;sys.path.insert(0,' + repr(str(subject.ROOT)) + ");from hia_native_worker_read_declared_v1 import install_word_read_set as s;from hia_native_worker_read_declared_v1.test_word_read_set_source import WordReadSetSourceTests;report,manifest,binary=WordReadSetSourceTests().word_fixture()\nwith patch('subprocess.Popen',side_effect=AssertionError('native launch')), patch('os.execve',side_effect=AssertionError('native exec')):\n state=s.snapshot()\n s.admit_word_launcher(report,manifest,binary)\n s.recheck_sources(state)\n assert s.inventory.imported_sources(state[0],state[5])==state[6]\n assert all(name in state[6] for name in ('tools/hia_native_adapter_binding.py','tools/qualify_hia_selfhost_cli.py'))\nprint('fresh complete launcher admission retained its original import set')\n"
        run = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', code]), cwd=subject.ROOT, env=subject.ENV, capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr.decode())
        self.assertEqual(run.stdout, b'fresh complete launcher admission retained its original import set\n')

    def test_word_public_entry_foreign_origin_is_refused_before_snapshot(self):
        from types import SimpleNamespace
        with patch.object(subject.word_launcher.original.importlib, 'import_module', return_value=SimpleNamespace(__file__='/foreign')):
            with self.assertRaises(admission.SourceRefused):
                subject.snapshot()

    def test_current_producer_oracle_rejects_foreign_or_mixed_source_heads(self):
        value, raw = subject.load_inputs()
        self.test_exact_inventory_extends_twenty_six_with_real_launcher()
        cases = []
        for name in ('inventory', 'launcher', 'collection'):
            for field in ('commit', 'tree'):
                changed = deepcopy(value)
                changed['components'][name][field] = '0' * 40
                cases.append((name + ':' + field, changed))
        changed = deepcopy(value)
        for component in changed['components'].values():
            component['commit'] = 'dfdc278d0c40c45c3e9d664b58bb861de0ff6d20'
        cases.append(('all-historical-producers', changed))
        for label, changed in cases:
            with self.subTest(case=label), patch.object(subject, 'load_inputs', return_value=(changed, raw)):
                with self.assertRaises(AssertionError):
                    self.test_exact_inventory_extends_twenty_six_with_real_launcher()

class WordSourceContractPlanReuseTests(unittest.TestCase):

    @contextmanager
    def prepared(self, *, selected=False):
        build = subject.word_launcher
        sources = {build.original.PACKER: b'packer input',
                   build.original.AUTHORITY: b'authority input',
                   build.original.ROLE_AUTHOR: b'role input'}
        programs = {name: {'schema': 'inert-program', 'functions': 1,
                           'blocks': 1, 'max_function_blocks': 1,
                           'canonical_core_sha256': 'a' * 64}
                    for name in (build.original.PACKER, build.original.AUTHORITY)}
        plan = (({'schema': 'inert-manifest'}, b'manifest input', sources, programs),
                b'derived input', {'schema': 'inert-relation',
                                   'original': admission.pin(sources[build.original.AUTHORITY]),
                                   'nested': {'checked': True}}, 'b' * 64)
        identity = (object(),)
        token = subject._WORD_SOURCE_CACHE.set(None)
        try:
            with patch.object(build, 'source_plan', side_effect=lambda: deepcopy(plan)) as admit, \
                    patch.object(build, '_unselected_plan_domain', return_value=not selected) as domain, \
                    patch.object(build, '_plan_functions', return_value=identity) as functions, \
                    patch.object(build.original, 'capture_source_inputs',
                                 side_effect=lambda: deepcopy(plan[0][:3])) as capture, \
                    patch.object(build.author, 'derive_candidate', return_value=plan[1]) as derive, \
                    patch.object(build.author, 'verify_candidate_relation',
                                 side_effect=lambda *args: deepcopy(plan[2])) as relation, \
                    patch.object(build.author, 'digest_control_source', return_value=b'digest input') as digest:
                yield build, plan, admit, domain, functions, capture, derive, relation, digest
        finally:
            subject._WORD_SOURCE_CACHE.reset(token)

    def test_repeated_contracts_recapture_all_inputs_after_one_full_admission(self):
        with self.prepared() as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            first = subject.word_source_contract()
            cache = subject._WORD_SOURCE_CACHE.get()
            self.assertEqual(subject.word_source_contract(), first)
            self.assertEqual(subject.word_source_contract(), first)
            self.assertIs(subject._WORD_SOURCE_CACHE.get(), cache)
            self.assertEqual(admit.call_count, 1)
            self.assertEqual((capture.call_count, derive.call_count, relation.call_count), (2, 2, 2))
            self.assertEqual((domain.call_count, functions.call_count, digest.call_count), (3, 3, 3))
            self.assertEqual(cache._owner, (os.getpid(), subject.threading.get_ident()))
            self.assertIs(cache._context, _package_context.current())

    def test_returned_contract_and_plan_are_detached_from_private_admission(self):
        with self.prepared() as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            expected = subject.word_source_contract()
            returned = subject.word_source_contract()
            returned['source_relation']['nested']['checked'] = False
            returned['source_relation']['original']['sha256'] = '0' * 64
            returned['role_names'].clear()
            returned['outer_argv'].append('foreign')
            exposed = subject._word_source_plan()
            exposed[0][0]['schema'] = 'caller changed manifest'
            exposed[0][2][build.original.AUTHORITY] = b'caller changed source'
            exposed[0][3][build.original.PACKER]['functions'] = 0
            exposed[2]['nested']['checked'] = False
            self.assertEqual(subject.word_source_contract(), expected)
            self.assertEqual(subject._WORD_SOURCE_CACHE.get().plan, plan)
            self.assertEqual(admit.call_count, 1)

    def test_same_context_manifest_and_every_source_change_are_refused(self):
        with self.prepared() as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            subject.word_source_contract()
            cache = subject._WORD_SOURCE_CACHE.get()
            baseline = deepcopy(plan[0][:3])
            cases = []
            changed = deepcopy(baseline); changed[0]['schema'] = 'changed'; cases.append(changed)
            cases.append((baseline[0], baseline[1] + b'!', baseline[2]))
            for name in sorted(baseline[2]):
                changed = deepcopy(baseline); changed[2][name] += b'!'; cases.append(changed)
            changed = deepcopy(baseline); changed[2]['extra'] = b'unknown'; cases.append(changed)
            for changed in cases:
                with self.subTest(capture=changed):
                    capture.side_effect = None
                    capture.return_value = changed
                    with self.assertRaises(admission.SourceRefused):
                        subject.word_source_contract()
                    self.assertIs(subject._WORD_SOURCE_CACHE.get(), cache)
            self.assertEqual((admit.call_count, derive.call_count, relation.call_count), (1, 0, 0))
            primary = OSError('original capture failure')
            capture.side_effect = primary
            with self.assertRaises(OSError) as caught:
                subject.word_source_contract()
            self.assertIs(caught.exception, primary)

    def test_changed_functions_and_selected_domain_keep_original_refusal(self):
        for changed in ('function', 'selection'):
            with self.subTest(changed=changed), self.prepared() as values:
                build, plan, admit, domain, functions, capture, derive, relation, digest = values
                subject.word_source_contract()
                if changed == 'function':
                    functions.return_value = (object(),)
                else:
                    domain.return_value = False
                primary = admission.SourceRefused('original selected or changed-function refusal')
                admit.side_effect = primary
                with self.assertRaises(admission.SourceRefused) as caught:
                    subject.word_source_contract()
                self.assertIs(caught.exception, primary)
                self.assertEqual((admit.call_count, capture.call_count), (2, 0))
        with self.prepared(selected=True) as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            first = subject.word_source_contract()
            self.assertEqual(subject.word_source_contract(), first)
            self.assertEqual((admit.call_count, capture.call_count), (2, 0))
        with self.prepared() as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            subject.word_source_contract()
            derive.return_value = b'changed derivation'
            with self.assertRaises(admission.SourceRefused):
                subject.word_source_contract()

    def test_new_process_thread_or_context_cannot_inherit_verified_cache(self):
        for kind in ('pid', 'thread', 'context'):
            with self.subTest(kind=kind), self.prepared() as values:
                build, plan, admit, domain, functions, capture, derive, relation, digest = values
                first = subject.word_source_contract()
                original = subject._WORD_SOURCE_CACHE.get()
                target, name, replacement = {
                    'pid': (subject.os, 'getpid', original._owner[0] + 1),
                    'thread': (subject.threading, 'get_ident', original._owner[1] + 1),
                    'context': (subject._package_context, 'current', object()),
                }[kind]
                with patch.object(target, name, return_value=replacement):
                    self.assertEqual(subject.word_source_contract(), first)
                    fresh = subject._WORD_SOURCE_CACHE.get()
                    self.assertIsNot(fresh, original)
                    self.assertEqual(admit.call_count, 2)
                    self.assertEqual(capture.call_count, 0)
                self.assertEqual(subject.word_source_contract(), first)
                self.assertIsNot(subject._WORD_SOURCE_CACHE.get(), fresh)
                self.assertEqual(admit.call_count, 3)

    def test_real_fork_child_performs_fresh_admission_and_parent_keeps_cache(self):
        import signal
        import time
        with self.prepared() as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            expected = subject.word_source_contract()
            parent_cache = subject._WORD_SOURCE_CACHE.get()
            read_fd, write_fd = os.pipe()
            pid = None
            status = None
            try:
                pid = os.fork()
                if pid == 0:
                    os.close(read_fd)
                    code = 1
                    try:
                        observed = subject.word_source_contract()
                        cache = subject._WORD_SOURCE_CACHE.get()
                        row = {'admissions': admit.call_count, 'pid': cache._owner[0],
                               'fresh': cache is not parent_cache, 'same': observed == expected}
                        raw = json.dumps(row, sort_keys=True).encode()
                        if os.write(write_fd, raw) != len(raw):
                            raise OSError('short inert fork receipt')
                        code = 0
                    except BaseException:
                        code = 1
                    finally:
                        os.close(write_fd)
                        os._exit(code)
                os.close(write_fd)
                write_fd = None
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    waited, observed_status = os.waitpid(pid, os.WNOHANG)
                    if waited == pid:
                        status = observed_status
                        break
                    time.sleep(.001)
                self.assertIsNotNone(status, 'inert fork control exceeded three seconds')
                self.assertEqual(status, 0)
                raw = os.read(read_fd, 4097)
                self.assertLessEqual(len(raw), 4096)
                self.assertEqual(json.loads(raw), {'admissions': 2, 'pid': pid,
                                                  'fresh': True, 'same': True})
                self.assertIs(subject._WORD_SOURCE_CACHE.get(), parent_cache)
                self.assertEqual(subject.word_source_contract(), expected)
                self.assertEqual(admit.call_count, 1)
            finally:
                if pid not in (None, 0) and status is None:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.waitpid(pid, 0)
                os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)

    def test_foreign_cache_is_refused_before_source_plan_or_capture(self):
        with self.prepared() as values:
            build, plan, admit, domain, functions, capture, derive, relation, digest = values
            for foreign in (object(), {}, (), build._SourcePlanCache):
                with self.subTest(cache_type=type(foreign).__name__):
                    subject._WORD_SOURCE_CACHE.set(foreign)
                    with self.assertRaises(admission.SourceRefused):
                        subject.word_source_contract()
            self.assertEqual((admit.call_count, capture.call_count), (0, 0))

    def test_real_contract_reuse_keeps_complete_capture_and_semantic_refusals(self):
        from hepta import hia_agent_assembly as assembly
        from hepta import hia_core_admission_native as core_admission
        build = subject.word_launcher
        token = subject._WORD_SOURCE_CACHE.set(None)
        try:
            with patch.object(assembly, 'assemble_program', wraps=assembly.assemble_program) as assemble, \
                    patch.object(build.original, 'capture_source_inputs',
                                 wraps=build.original.capture_source_inputs) as capture:
                self.assertTrue(build._unselected_plan_domain())
                first = subject.word_source_contract()
                self.assertEqual((assemble.call_count, capture.call_count), (3, 1))
                self.assertEqual(subject.word_source_contract(), first)
                self.assertEqual((assemble.call_count, capture.call_count), (3, 2))
                for module, name in ((assembly, 'verify_program'),
                                     (core_admission, 'selected_core_structure')):
                    primary = RuntimeError('original semantic function refusal: ' + name)
                    with patch.object(module, name, side_effect=primary):
                        with self.assertRaises(RuntimeError) as caught:
                            subject.word_source_contract()
                        self.assertIs(caught.exception, primary)
                self.assertEqual((assemble.call_count, capture.call_count), (5, 4))
        finally:
            subject._WORD_SOURCE_CACHE.reset(token)

    def test_real_capsule_admission_rechecks_full_plan_without_repeated_assembly(self):
        from hepta import hia_agent_assembly as assembly
        from hia_native_worker_read_declared_v1 import build_word_capsule as capsule
        build = subject.word_launcher
        token = subject._WORD_SOURCE_CACHE.set(None)
        try:
            with patch.object(assembly, 'assemble_program', wraps=assembly.assemble_program) as assemble, \
                    patch.object(build.original, 'capture_source_inputs',
                                 wraps=build.original.capture_source_inputs) as capture:
                first = subject.word_source_contract()
                self.assertEqual((assemble.call_count, capture.call_count), (3, 1))
                value, raw = capsule.load_inputs()
                self.assertEqual(value['launcher_source_contract'], first)
                self.assertEqual(admission.pin(raw), capsule.MANIFEST_PIN)
                self.assertEqual((assemble.call_count, capture.call_count), (3, 4))
                primary = OSError('original complete source capture refusal')
                with patch.object(build.original, 'capture_source_inputs', side_effect=primary):
                    with self.assertRaises(OSError) as caught:
                        capsule.load_inputs()
                    self.assertIs(caught.exception, primary)
        finally:
            subject._WORD_SOURCE_CACHE.reset(token)

if __name__ == '__main__':
    unittest.main()

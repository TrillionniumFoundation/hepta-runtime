"""Finite Core VM controls for the two generic word-I/O helper branches."""
import hia_native_read_package_context as _package_context
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_runtime import HIAProgramTrap, _Machine, _Owner, _View
from hia_native_worker_read_declared_v1 import derive_launcher_word_io as author
HERE = Path(__file__).resolve().parent
SOURCE = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1/historical/examples/hia_bootstrap/worker_read_capsule.hepta'

def observe(checked, name, data, offset, value=None):
    owner = _Owner(-1, bytearray(data))
    view = _View(owner, True)
    machine = _Machine(checked, 1000000, 1 << 20, None, 64)
    arguments = [view, offset] + ([] if value is None else [value])
    try:
        values = machine.invoke(machine.functions[name], arguments)
        status = ('returned', tuple(values))
    except HIAProgramTrap as exc:
        status = ('trapped', exc.code)
    return (status, bytes(owner.data), owner.active, view.active, machine.steps)

def digest(checked, data):
    owners = [_Owner(-1, bytearray(data)), _Owner(-2, bytearray([165] * 40)), _Owner(-3, bytearray([90] * 1096))]
    views = [_View(owner, index != 0) for index, owner in enumerate(owners)]
    machine = _Machine(checked, 2000000, 1 << 20, None, 64)
    result = machine.invoke(machine.functions['f4'], views)
    return (result, tuple((bytes(owner.data) for owner in owners)))

class LauncherWordIoSourceTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.original = SOURCE.read_bytes()
        cls.derived = author.derive(cls.original)
        cls.old = assemble_program(cls.original)
        cls.new = assemble_program(cls.derived)

    def test_exact_algorithm_policy_and_original_fallbacks_are_preserved(self):
        relation = author.verify_relation(self.original, self.derived)
        self.assertEqual(list(relation['unchanged_functions']), [f'f{i}' for i in range(7)])
        self.assertFalse(relation['sha256_algorithm_changed'])
        self.assertFalse(relation['authentication_policy_changed'])
        self.assertFalse(relation['backend_refinement_proved'])
        self.assertFalse(relation['whole_worker_release_qualified'])
        old, new = (self.old.as_dict(), self.new.as_dict())
        self.assertEqual(new['schema'], 'hepta.hia.program.v9')
        self.assertEqual(old['functions'][:7], new['functions'][:7])
        for old_index, new_index in ((7, 9), (8, 10)):
            expected = copy.deepcopy(old['functions'][old_index])
            expected['name'] = f'f{new_index}'
            self.assertEqual(new['functions'][new_index], expected)
        self.assertEqual(len(new['functions']), 11)
        self.assertEqual(sum((len(f['blocks']) for f in new['functions'])), 129)

    def test_source_and_every_derived_function_mutation_are_refused(self):
        with self.assertRaises(author.admission.SourceRefused):
            author.derive(self.original + b'\n')
        with self.assertRaises(author.admission.SourceRefused):
            author.derive(bytearray(self.original))
        parts = author.functions(self.derived)
        for index in range(len(parts)):
            changed = list(parts)
            changed[index] += b'\n'
            with self.subTest(function=index), self.assertRaises(author.admission.SourceRefused):
                author.verify_relation(self.original, author.RESULT_HEADER + b''.join(changed))
        for raw in (self.derived.replace(b'program.v9', b'program.v8', 1), self.derived + parts[-1], self.derived[:-1]):
            with self.assertRaises(author.admission.SourceRefused):
                author.verify_relation(self.original, raw)

    def test_complete_ranges_unaligned_words_and_all_value_bits(self):
        values = (0, 1, 72623859790382856, 18364758544493064720, (1 << 64) - 1)
        for size in (8, 9, 16, 17, 32):
            data = bytes((i * 137 + 29 & 255 for i in range(size)))
            for offset in range(size - 7):
                with self.subTest(size=size, offset=offset, operation='read'):
                    old = observe(self.old, 'f7', data, offset)
                    new = observe(self.new, 'f7', data, offset)
                    self.assertEqual(new[:4], old[:4])
                    self.assertEqual(new[0], ('returned', (int.from_bytes(data[offset:offset + 8], 'little'),)))
                    self.assertLess(new[-1], old[-1])
                for value in values:
                    with self.subTest(size=size, offset=offset, value=value):
                        old = observe(self.old, 'f8', data, offset, value)
                        new = observe(self.new, 'f8', data, offset, value)
                        self.assertEqual(new[:4], old[:4])
                        expected = data[:offset] + value.to_bytes(8, 'little') + data[offset + 8:]
                        self.assertEqual(new[0:2], (('returned', (0,)), expected))
                        self.assertLess(new[-1], old[-1])

    def test_short_ranges_and_large_offsets_keep_original_partial_store_and_trap(self):
        for size in range(25):
            data = bytes([165] * size)
            offsets = set(range(max(0, size - 7), size + 2)) | {1 << 32, (1 << 32) + 1, (1 << 63) + 1, (1 << 64) - 1}
            for offset in sorted(offsets):
                for name, value in (('f7', None), ('f8', 81985529216486895)):
                    with self.subTest(size=size, offset=offset, name=name):
                        old = observe(self.old, name, data, offset, value)
                        new = observe(self.new, name, data, offset, value)
                        self.assertEqual(new[:4], old[:4])
                        self.assertEqual(new[0], ('trapped', 'bounds'))
                        if name == 'f8' and offset < size:
                            count = size - offset
                            self.assertEqual(new[1], data[:offset] + value.to_bytes(8, 'little')[:count])
                        else:
                            self.assertEqual(new[1], data)

    def test_vm_digest_matches_standard_vectors_and_preserves_full_caller_buffers(self):
        values = (b'', b'abc', b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', bytes(range(55)), bytes(range(56)), bytes(range(63)), bytes(range(64)), bytes(range(65)), bytes(range(129)))
        for data in values:
            with self.subTest(size=len(data)):
                old = digest(self.old, data)
                new = digest(self.new, data)
                self.assertEqual(new, old)
                self.assertEqual(new[0], [32])
                self.assertEqual(new[1][0], data)
                self.assertEqual(new[1][1], hashlib.sha256(data).digest() + bytes([165] * 8))
                self.assertEqual(new[1][2][1088:], bytes([90] * 8))

    def test_digest_control_is_separate_from_the_authentication_entry(self):
        control = assemble_program(author.digest_control_source(self.derived)).as_dict()
        derived = self.new.as_dict()
        self.assertEqual(control['functions'][1:], derived['functions'][1:])
        ops = control['functions'][0]['blocks'][0]['ops']
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]['op'], 'call')
        self.assertEqual(ops[0]['attrs'], {'function': 'f4'})
        self.assertNotEqual(control['functions'][0], derived['functions'][0])

    def test_all_build_imports_and_complete_snapshot_are_source_only(self):
        root = _package_context.current().core_root
        script = "\nimport json, os, sys\nsys.path.insert(0, sys.argv[1])\nmutating = {'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',\n'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen','os.system',\n'os.exec','os.posix_spawn','os.fork','mmap.__new__'}\ndef audit(event, args):\n    bad = event in mutating\n    if event == 'open':\n        flags = args[2]\n        bad = type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR |\n                os.O_CREAT | os.O_TRUNC | os.O_APPEND))\n    if bad:\n        raise RuntimeError('source-only word-I/O admission attempted ' + event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import build_word_launcher as build\nstate = build.snapshot()\nbuild.recheck(state)\nprint(json.dumps({'files':len(state[2]),'extensions':sorted(state[3]),\n    'relation':state[4][2], 'vectors':len(list(build.digest_vectors()))},sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(root)]), cwd=root, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertEqual(value['files'], 4781)
        self.assertEqual(value['vectors'], 25)
        for name in ('derive_launcher_word_io.py', 'build_word_launcher.py'):
            self.assertIn('experiments/hia_native_worker_read_declared_v1/' + name, value['extensions'])
        self.assertEqual(value['relation'], author.verify_relation(self.original, self.derived))

    def test_native_digest_failure_and_close_failure_keep_original_cause(self):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        primary = RuntimeError('injected original native callback failure')
        mapping = mock.Mock()
        mapping.close.side_effect = OSError(5, 'injected close failure')
        image = types.SimpleNamespace(_mapping=mapping, _entry=mock.Mock(side_effect=primary))
        factory = mock.Mock(return_value=image)
        with mock.patch.object(build, 'preload', return_value=(factory, None, None)):
            with self.assertRaises(RuntimeError) as caught:
                build.digest_controls(b'control image, not executed')
        self.assertIs(caught.exception, primary)
        self.assertEqual(image._entry.call_count, 1)
        mapping.close.assert_called_once_with()
        self.assertTrue(any(('Digest mapping close failed:' in note for note in primary.__notes__)))

    def test_native_digest_wrong_result_still_closes_mapping(self):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        mapping = mock.Mock()
        image = types.SimpleNamespace(_mapping=mapping, _entry=mock.Mock(return_value=0))
        with mock.patch.object(build, 'preload', return_value=(mock.Mock(return_value=image), None, None)):
            with self.assertRaises(build.admission.SourceRefused):
                build.digest_controls(b'control image, not executed')
        self.assertEqual(image._entry.call_count, 1)
        mapping.close.assert_called_once_with()

    def test_current_profile_is_explicit_and_legacy_identity_is_refused(self):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        self.assertEqual(build.PROFILE, 'declared-retained-read-word-io-development-v1')
        self.assertEqual(build.SCHEMA, 'hepta.hia.declared-word-io-launcher-development.v1')
        self.assertEqual(build.current.CORE, _package_context.current().core)
        self.assertEqual(build.current.CATALOG, {key: _package_context.current().core_rows['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'][key] for key in ('bytes', 'sha256')})
        manifest, _ = build.current.load_manifest()
        wrong = copy.deepcopy(manifest)
        wrong['core'] = {'commit': 'a9f94bafdc63e455cbf3b521e4bfc84aaa417e0c', 'tree': 'ce84bd82f60f6a23f3293aab6b4a26fd79648555'}
        with self.assertRaises(build.admission.SourceRefused):
            build.current.admit_manifest(wrong)
        wrong = copy.deepcopy(manifest)
        wrong['catalog'] = {'bytes': 451356, 'sha256': 'b23e18a151e61b96a8cadda054bdf3eeadf8e7df6d81bedd23f0ae3197825bee'}
        with self.assertRaises(build.admission.SourceRefused):
            build.current.admit_manifest(wrong)
        for module in (build.original, build.capsule, build.current, build.author):
            self.assertIn('hia_native_worker_read_declared_v1', module.__name__)
        self.assertEqual(build.author.PROFILE, build.PROFILE)

    def test_current_pair_oracle_rejects_foreign_core_tree_and_catalog(self):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        self.test_current_profile_is_explicit_and_legacy_identity_is_refused()
        for field in ('commit', 'tree'):
            changed = copy.deepcopy(build.current.CORE)
            changed[field] = '0' * 40
            with self.subTest(core_field=field), mock.patch.object(build.current, 'CORE', changed):
                with self.assertRaises(AssertionError):
                    self.test_current_profile_is_explicit_and_legacy_identity_is_refused()
        for field in ('bytes', 'sha256'):
            changed = copy.deepcopy(build.current.CATALOG)
            changed[field] = changed[field] + 1 if field == 'bytes' else '0' * 64
            with self.subTest(catalog_field=field), mock.patch.object(build.current, 'CATALOG', changed):
                with self.assertRaises(AssertionError):
                    self.test_current_profile_is_explicit_and_legacy_identity_is_refused()
if __name__ == '__main__':
    unittest.main()

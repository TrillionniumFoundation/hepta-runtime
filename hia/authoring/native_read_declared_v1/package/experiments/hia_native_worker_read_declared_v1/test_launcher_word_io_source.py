"""Finite Core VM controls for the two generic word-I/O helper branches."""
import hia_native_read_package_context as _package_context
from contextlib import contextmanager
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
        self.assertEqual(value['relation'], author.verify_candidate_relation(self.original, author.derive_candidate(self.original)))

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
class WordLauncherPlanReuseTests(unittest.TestCase):

    @staticmethod
    def plan(build):
        sources = {build.original.PACKER: b'packer input', build.original.AUTHORITY: b'authority input',
                   build.original.ROLE_AUTHOR: b'roles input'}
        programs = {name: {'schema': 'test', 'functions': 1, 'blocks': 1,
                           'max_function_blocks': 1, 'canonical_core_sha256': 'a' * 64}
                    for name in (build.original.PACKER, build.original.AUTHORITY)}
        return (({'schema': 'inert-plan'}, b'manifest input', sources, programs),
                b'derived input', {'schema': 'inert-relation'}, 'b' * 64)

    @contextmanager
    def prepared(self, *, selected=False):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        plan = self.plan(build)
        token = (object(),)
        with mock.patch.object(build, 'source_plan', return_value=copy.deepcopy(plan)) as admit, \
                mock.patch.object(build, '_unselected_plan_domain', return_value=not selected) as domain, \
                mock.patch.object(build, '_plan_functions', return_value=token) as functions, \
                mock.patch.object(build.original, 'capture_source_inputs',
                                  side_effect=lambda: copy.deepcopy(plan[0][:3])) as capture, \
                mock.patch.object(build.author, 'derive_candidate', return_value=plan[1]) as derive, \
                mock.patch.object(build.author, 'verify_candidate_relation', return_value=copy.deepcopy(plan[2])) as relation:
            cache = build._SourcePlanCache()
            yield build, cache, admit, domain, functions, capture, derive, relation

    def test_local_reuse_recaptures_full_inputs_and_relation_after_one_admission(self):
        with self.prepared() as (build, cache, admit, domain, functions, capture, derive, relation):
            self.assertIs(cache.recheck(cache.plan), cache.plan)
            self.assertIs(cache.recheck(cache.plan), cache.plan)
            self.assertEqual(admit.call_count, 1)
            self.assertEqual(capture.call_count, 2)
            self.assertEqual(derive.call_count, 2)
            self.assertEqual(relation.call_count, 2)
            self.assertEqual(domain.call_count, 3)
            self.assertEqual(functions.call_count, 3)

    def test_each_recaptured_manifest_or_retained_source_change_is_refused(self):
        with self.prepared() as (build, cache, admit, domain, functions, capture, derive, relation):
            baseline = copy.deepcopy(cache.plan[0][:3])
            changed = []
            row = copy.deepcopy(baseline); row[0]['schema'] = 'changed'; changed.append(row)
            changed.append((baseline[0], baseline[1] + b'!', baseline[2]))
            for name in sorted(baseline[2]):
                row = copy.deepcopy(baseline); row[2][name] += b'!'; changed.append(row)
            row = copy.deepcopy(baseline); row[2]['unexpected'] = b'extra'; changed.append(row)
            for row in changed:
                with self.subTest(capture=row):
                    capture.side_effect = None
                    capture.return_value = row
                    with self.assertRaises(build.admission.SourceRefused):
                        cache.recheck(cache.plan)
            self.assertEqual(admit.call_count, 1)
            self.assertEqual(derive.call_count, 0)

    def test_returned_plan_mutation_cannot_change_immutable_admission_facts(self):
        with self.prepared() as (build, cache, admit, domain, functions, capture, derive, relation):
            changed = []
            row = copy.deepcopy(cache.plan); row[0][0]['schema'] = 'changed'; changed.append(row)
            row = copy.deepcopy(cache.plan); row[0][3][build.original.PACKER]['functions'] += 1; changed.append(row)
            row = copy.deepcopy(cache.plan); row[2]['schema'] = 'changed'; changed.append(row)
            row = copy.deepcopy(cache.plan); row[0][2][build.original.AUTHORITY] += b'!'; changed.append(row)
            row = copy.deepcopy(cache.plan); changed.append((row[0], row[1] + b'!', row[2], row[3]))
            row = copy.deepcopy(cache.plan); changed.append((row[0], row[1], row[2], 'c' * 64))
            for row in changed:
                with self.subTest(plan=row), self.assertRaises(build.admission.SourceRefused):
                    cache.recheck(row)
            cache.plan[0][3][build.original.PACKER]['blocks'] += 1
            with self.assertRaises(build.admission.SourceRefused):
                cache.recheck(cache.plan)
            self.assertEqual(capture.call_count, 0)

    def test_cache_owner_process_thread_and_context_cannot_be_rebound(self):
        with self.prepared() as (build, cache, admit, domain, functions, capture, derive, relation):
            with mock.patch.object(build.os, 'getpid', return_value=cache._owner[0] + 1):
                with self.assertRaises(build.admission.SourceRefused):
                    cache.recheck(cache.plan)
            with mock.patch.object(build.threading, 'get_ident', return_value=cache._owner[1] + 1):
                with self.assertRaises(build.admission.SourceRefused):
                    cache.recheck(cache.plan)
            with mock.patch.object(build._package_context, 'current', return_value=object()):
                with self.assertRaises(build.admission.SourceRefused):
                    cache.recheck(cache.plan)
            self.assertEqual(capture.call_count, 0)

    def test_selected_or_new_selection_retains_original_full_admission_and_refusal(self):
        for initial in (False, True):
            with self.subTest(initially_selected=initial), self.prepared(selected=initial) as values:
                build, cache, admit, domain, functions, capture, derive, relation = values
                domain.return_value = False
                expected = build.admission.SourceRefused('original selected frontend refusal')
                admit.side_effect = expected
                with self.assertRaises(build.admission.SourceRefused) as caught:
                    cache.recheck(cache.plan)
                self.assertIs(caught.exception, expected)
                self.assertEqual(admit.call_count, 2)
                self.assertEqual(capture.call_count, 0)
        with self.prepared(selected=True) as values:
            build, cache, admit, domain, functions, capture, derive, relation = values
            domain.return_value = True
            cache.recheck(cache.plan)
            cache.recheck(cache.plan)
            self.assertEqual(admit.call_count, 3)
            self.assertEqual(capture.call_count, 0)

    def test_changed_semantic_function_revalidates_and_changed_facts_are_refused(self):
        with self.prepared() as values:
            build, cache, admit, domain, functions, capture, derive, relation = values
            functions.return_value = (object(),)
            fresh = copy.deepcopy(cache.plan)
            fresh[0][3][build.original.AUTHORITY]['canonical_core_sha256'] = 'c' * 64
            admit.return_value = fresh
            with self.assertRaises(build.admission.SourceRefused):
                cache.recheck(cache.plan)
            self.assertEqual(admit.call_count, 2)
            self.assertEqual(capture.call_count, 0)

    def test_cache_facts_are_readonly_and_no_subclass_is_admitted(self):
        with self.prepared() as values:
            build, cache, admit, domain, functions, capture, derive, relation = values
            for name in build._SourcePlanCache.__slots__:
                with self.subTest(field=name), self.assertRaises(AttributeError):
                    setattr(cache, name, None)
            class ForeignCache(build._SourcePlanCache):
                pass
            with self.assertRaises(build.admission.SourceRefused):
                ForeignCache()
            self.assertEqual(admit.call_count, 1)

    def test_all_live_selector_scope_forms_disable_the_fast_path(self):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        from hepta import hia_native_helpers as helpers
        from hepta import hia_producer_scope_state as scopes
        with mock.patch.dict(build.os.environ, {}, clear=True), \
                mock.patch.object(helpers, 'native_helpers_identity', return_value={}) as identity, \
                mock.patch.object(helpers, 'native_helpers_scope_active', return_value=False) as active, \
                mock.patch.object(build.threading, 'active_count', return_value=1) as threads:
            self.assertTrue(build._unselected_plan_domain())
            for name in ('HEPTA_HIA_ASSEMBLY_CORE_MANIFEST', 'HEPTA_HIA_CORE_ADMISSION_MANIFEST',
                         'HEPTA_HIA_JSON_DECODE_MANIFEST', 'HEPTA_FUTURE_SELECTOR'):
                with self.subTest(selector=name), mock.patch.dict(build.os.environ, {name: ''}):
                    self.assertFalse(build._unselected_plan_domain())
            active.return_value = True
            self.assertFalse(build._unselected_plan_domain())
            active.return_value = False
            threads.return_value = 2
            self.assertFalse(build._unselected_plan_domain())
            threads.return_value = 1
            for scope in (scopes.COMPILER_PRODUCER, scopes.HOSTED_SCALAR_PRODUCER,
                          scopes.MODULE_CORE_JSON_OWNER, scopes.MODULE_CORE_JSON_INTAKE):
                token = scope.set(object())
                try:
                    self.assertFalse(build._unselected_plan_domain())
                finally:
                    scope.reset(token)
            primary = ValueError('original helper owner changed')
            identity.side_effect = primary
            with self.assertRaises(ValueError) as caught:
                build._unselected_plan_domain()
            self.assertIs(caught.exception, primary)
            self.assertGreaterEqual(identity.call_count, 12)

    def test_real_source_snapshot_and_final_recheck_perform_three_full_assemblies(self):
        root = _package_context.current().core_root
        script = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
mutating = {'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',
'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen','os.system',
'os.exec','os.posix_spawn','os.fork','mmap.__new__'}
def audit(event, args):
    bad = event in mutating
    if event == 'open':
        flags = args[2]
        bad = type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR |
            os.O_CREAT | os.O_TRUNC | os.O_APPEND))
    if bad:
        raise RuntimeError('source-only cache control attempted ' + event)
sys.addaudithook(audit)
from unittest import mock
from hepta import hia_agent_assembly as assembly
from hepta import hia_core_admission_native as core_admission
from hia_native_worker_read_declared_v1 import build_word_launcher as build
assert build._unselected_plan_domain()
with mock.patch.object(assembly, 'assemble_program', wraps=assembly.assemble_program) as assemble, \
     mock.patch.object(build.original, 'capture_source_inputs', wraps=build.original.capture_source_inputs) as capture:
    state = build.snapshot()
    assert assemble.call_count == 3 and capture.call_count == 2
    build.recheck(state)
    assert assemble.call_count == 3 and capture.call_count == 3
    observed = {'assemblies':assemble.call_count, 'captures':capture.call_count,
                'files':len(state[2]), 'relation':state[4][2]}
    primary = RuntimeError('actual assembly verifier alias changed')
    with mock.patch.object(assembly, 'verify_program', side_effect=primary):
        try:
            build.recheck(state)
        except RuntimeError as error:
            assert error is primary
        else:
            raise AssertionError('changed assembly verifier alias bypassed full admission')
    assert assemble.call_count == 4 and capture.call_count == 4
    observed['assembly_alias_refusal_preserved'] = True
    selected_error = RuntimeError('actual Core selection function changed')
    with mock.patch.object(core_admission, 'selected_core_structure', side_effect=selected_error):
        try:
            build.recheck(state)
        except RuntimeError as error:
            assert error is selected_error
        else:
            raise AssertionError('changed Core selector bypassed full admission')
    assert assemble.call_count == 5 and capture.call_count == 5
    observed['core_selector_refusal_preserved'] = True
    print(json.dumps(observed, sort_keys=True))
"""
        result = subprocess.run(_package_context.current().test_python_argv(
            [sys.executable, '-I', '-B', '-c', script, str(root)]), cwd=root,
            env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True,
            timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertEqual((value['assemblies'], value['captures']), (3, 3))
        self.assertIs(value['assembly_alias_refusal_preserved'], True)
        self.assertIs(value['core_selector_refusal_preserved'], True)
        self.assertEqual(value['files'], 4781)
        self.assertEqual(value['relation'], author.verify_candidate_relation(
            SOURCE.read_bytes(), author.derive_candidate(SOURCE.read_bytes())))


def _rotation_scalar_observation(checked, value, shift):
    class ObservedMachine(_Machine):
        def operation(self, instruction, environment, depth):
            if instruction['op'] == 'call':
                return super().operation(instruction, environment, depth)
            before = (instruction['op'],
                      tuple(environment[name] for name in instruction['args']),
                      json.dumps(instruction['attrs'], sort_keys=True, separators=(',', ':')),
                      tuple(output['type'] for output in instruction['out']))
            try:
                result = super().operation(instruction, environment, depth)
            except HIAProgramTrap as error:
                self.scalar_trace.append((*before, ('trapped', error.code)))
                raise
            self.scalar_trace.append((*before, ('returned', tuple(
                environment[output['name']] for output in instruction['out']))))
            return result
    machine = ObservedMachine(checked, 10000, 1 << 20, None, 64)
    machine.scalar_trace = []
    try:
        result = machine.invoke(machine.functions['f0'], [value, shift])
        status = ('returned', tuple(result))
    except HIAProgramTrap as exc:
        status = ('trapped', exc.code)
    return status, machine.steps, tuple(machine.scalar_trace), machine.resources()

class LauncherRotationInlineSourceTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.original = SOURCE.read_bytes()
        cls.word = author.derive(cls.original)
        cls.candidate = author.derive_candidate(cls.original)
        cls.word_parts = author.functions(cls.word)
        cls.parts = author.functions(cls.candidate)
        cls.word_program = assemble_program(cls.word)
        cls.candidate_program = assemble_program(cls.candidate)

    def test_ten_exact_inline_sites_preserve_full_inverse_control_flow_and_f6(self):
        relation = author.verify_candidate_relation(self.original, self.candidate)
        self.assertEqual(relation['word_io_relation'],
                         author.verify_relation(self.original, self.word))
        inline = relation['rotation_inline_relation']
        self.assertEqual(inline['call_site_count'], 10)
        self.assertEqual(inline['fresh_ssa_values'], 60)
        self.assertEqual(inline['operations_per_expansion'], 7)
        self.assertEqual(inline['added_control_flow_blocks'], 0)
        self.assertTrue(inline['whole_byte_inverse'])
        self.assertTrue(inline['original_function_retained'])
        self.assertTrue(inline['checked_operation_order_unchanged'])
        self.assertEqual(inline['original_effect_declaration'], ['read', 'write', 'trap'])
        self.assertEqual(inline['resource_operations_in_expanded_body'], [])
        for key in ('existing_optimization_profile_used', 'fuel_equivalence_claimed',
                    'call_depth_equivalence_claimed', 'trace_equivalence_claimed',
                    'trap_source_location_equivalence_claimed'):
            self.assertFalse(inline[key])
        for key in ('sha256_algorithm_changed', 'authentication_policy_changed',
                    'backend_refinement_proved', 'whole_worker_release_qualified'):
            self.assertFalse(relation[key])
        for index in range(11):
            if index != 4:
                self.assertEqual(self.parts[index], self.word_parts[index])
        original_body = b''.join(self.word_parts[6].splitlines(keepends=True)[2:-2])
        inverse = self.parts[4]
        all_fresh = set()
        for index, row in enumerate(inline['call_sites']):
            result, left, right = author.INLINE_SITES[index]
            self.assertEqual(row['parameters'], {'v0': left.decode(), 'v1': right.decode()})
            self.assertEqual(row['return'], {'v8': result.decode()})
            self.assertEqual(row['caller'], 'f4')
            self.assertEqual(row['callee'], 'f6')
            self.assertEqual(len(row['instruction_mapping']), 7)
            for ordinal, mapping in enumerate(row['instruction_mapping'], 1):
                self.assertEqual(mapping['original_instruction_ordinal'], ordinal)
                self.assertEqual(mapping['original_result'], f'v{ordinal + 1}')
                begin = mapping['candidate_byte_offset']
                size = mapping['expanded_instruction']['bytes']
                self.assertEqual(author.admission.pin(self.candidate[begin:begin + size]),
                                 mapping['expanded_instruction'])
                old_begin = mapping['original_word_byte_offset']
                self.assertEqual(self.word[old_begin:].splitlines()[0],
                                 self.word_parts[6].splitlines()[ordinal + 1])
            names = {left: b'v0', right: b'v1', result: b'v8'}
            names.update({new.encode(): old.encode()
                          for old, new in row['temporaries'].items()})
            fragment = author._inline_fragment(index)
            self.assertEqual(author.re.sub(rb'\bv[0-9]+\b',
                                          lambda match: names[match.group()], fragment),
                             original_body)
            fresh = {name.encode() for name in row['temporaries'].values()}
            self.assertFalse(all_fresh.intersection(fresh))
            all_fresh.update(fresh)
            self.assertEqual(inverse.count(fragment), 1)
            inverse = inverse.replace(fragment, b'  ' + result + b':u64 = call(' +
                                      left + b',' + right + b') {"function":"f6"}\n', 1)
        self.assertEqual(len(all_fresh), 60)
        self.assertEqual(inverse, self.word_parts[4])
        self.assertEqual(author.RESULT_HEADER + b''.join(self.word_parts[:4]) +
                         inverse + b''.join(self.word_parts[5:]), self.word)
        before = self.word_program.as_dict()
        after = self.candidate_program.as_dict()
        self.assertEqual(len(after['functions']), 11)
        self.assertEqual(sum(len(f['blocks']) for f in after['functions']), 129)
        for index in range(11):
            if index != 4:
                self.assertEqual(before['functions'][index], after['functions'][index])
        old_blocks = before['functions'][4]['blocks']
        new_blocks = after['functions'][4]['blocks']
        self.assertEqual(len(old_blocks), len(new_blocks))
        for old, new in zip(old_blocks, new_blocks):
            self.assertEqual({key: value for key, value in old.items() if key != 'ops'},
                             {key: value for key, value in new.items() if key != 'ops'})

    def test_source_site_parameter_return_ssa_and_checked_body_changes_are_refused(self):
        for word in (self.word + b'\n', bytearray(self.word), self.word[:-1]):
            with self.subTest(kind='predecessor'), self.assertRaises(author.admission.SourceRefused):
                author.inline_rotate_calls(word)
        for index in range(11):
            changed = list(self.parts)
            changed[index] += b'\n'
            with self.subTest(function=index), self.assertRaises(author.admission.SourceRefused):
                author.verify_candidate_relation(self.original,
                                                 author.RESULT_HEADER + b''.join(changed))
        for changed in (self.candidate[:-1], self.candidate + self.parts[-1],
                        self.candidate.replace(b'program.v9', b'program.v8', 1)):
            with self.assertRaises(author.admission.SourceRefused):
                author.verify_candidate_relation(self.original, changed)
        sites = list(author.INLINE_SITES)
        for field in range(3):
            changed = list(sites)
            row = list(changed[0]); row[field] = b'v99999'; changed[0] = tuple(row)
            with self.subTest(field=field), mock.patch.object(author, 'INLINE_SITES', tuple(changed)):
                with self.assertRaises(author.admission.SourceRefused):
                    author.inline_rotate_calls(self.word)
        original_fragment = author._inline_fragment
        for name, mutate in (
            ('checked', lambda body: body.replace(b'int.shr.checked', b'int.shr.wrap', 1)),
            ('first-trap', lambda body: b''.join([*body.splitlines(keepends=True)[1:4],
                                                 body.splitlines(keepends=True)[0],
                                                 *body.splitlines(keepends=True)[4:]])),
            ('ssa-collision', lambda body: body.replace(b'v628', b'v627')),
            ('return', lambda body: body.replace(b'v374:u64 =', b'v375:u64 =')),
        ):
            def fragment(index, mutate=mutate):
                raw = original_fragment(index)
                return mutate(raw) if index == 0 else raw
            with self.subTest(mutation=name), mock.patch.object(author, '_inline_fragment', fragment):
                with self.assertRaises(author.admission.SourceRefused):
                    author.inline_rotate_calls(self.word)
        with mock.patch.object(author, 'INLINE_ORIGINAL_F6', author.INLINE_ORIGINAL_F6 + b'\n'):
            with self.assertRaises(author.admission.SourceRefused):
                author.inline_rotate_calls(self.word)

    def test_original_checked_rotation_returns_and_first_traps_match_all_ten_expansions(self):
        header = b'hia-asm.v1 hepta.hia.program.v9 rotation_inline_control\n'
        signature = (b'fn f0(v0:u64,v1:u64) -> (u64) effects(read,write,trap) entry(b0)\n'
                     b'block b0(v0:u64,v1:u64)\n')
        original = header + signature + (
            b'  v2:u64 = call(v0,v1) {"function":"f6"}\n  ret(v2)\nend\n'
        ) + self.word_parts[6]
        old = assemble_program(original)
        values = (0, 1, (1 << 31) - 1, 1 << 31, 1 << 32, (1 << 64) - 1)
        shifts = (0, 1, 6, 7, 11, 13, 17, 18, 19, 22, 25, 31, 32, 33, 63, 64,
                  (1 << 64) - 1)
        for index, (result, left, right) in enumerate(author.INLINE_SITES):
            fragment = author._inline_fragment(index)
            renamed = author.re.sub(rb'\bv[0-9]+\b',
                lambda match: {left: b'v0', right: b'v1'}.get(match.group(), match.group()),
                fragment)
            source = header + signature + renamed + b'  ret(' + result + b')\nend\n' + self.word_parts[6]
            new = assemble_program(source)
            for value in values:
                for shift in shifts:
                    with self.subTest(site=index, value=value, shift=shift):
                        before = _rotation_scalar_observation(old, value, shift)
                        after = _rotation_scalar_observation(new, value, shift)
                        self.assertEqual(after[0], before[0])
                        self.assertLess(after[1], before[1])
                        self.assertEqual(after[2:], before[2:])
                        if shift >= 64:
                            self.assertEqual(after[0], ('trapped', 'overflow'))
                            self.assertEqual(len(after[2]), 1)
                            self.assertEqual(after[2][-1][0], 'int.shr.checked')
                        elif shift >= 33:
                            self.assertEqual(after[0], ('trapped', 'overflow'))
                            self.assertEqual(len(after[2]), 4)
                            self.assertEqual(after[2][-1][0], 'int.shl.checked')
                        else:
                            self.assertEqual(after[0][0], 'returned')
                            self.assertEqual(len(after[2]), 7)

    def test_inlined_digest_matches_word_predecessor_and_complete_caller_buffers(self):
        vectors = (b'', b'abc', b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
                   bytes(range(55)), bytes(range(56)), bytes(range(63)),
                   bytes(range(64)), bytes(range(65)), bytes(range(129)),
                   bytes((index * 137 + 29) & 255 for index in range(257)))
        for value in vectors:
            with self.subTest(size=len(value)):
                before = digest(self.word_program, value)
                after = digest(self.candidate_program, value)
                self.assertEqual(after, before)
                self.assertEqual(after[0], [32])
                self.assertEqual(after[1][0], value)
                self.assertEqual(after[1][1], hashlib.sha256(value).digest() + bytes([165] * 8))
                self.assertEqual(after[1][2][1088:], bytes([90] * 8))
        control = assemble_program(author.digest_control_source(self.candidate)).as_dict()
        candidate = self.candidate_program.as_dict()
        self.assertEqual(control['functions'][1:], candidate['functions'][1:])

    def test_current_source_plan_binds_new_relation_and_actual_inline_function_identity(self):
        from hia_native_worker_read_declared_v1 import build_word_launcher as build
        plan = build.source_plan()
        self.assertEqual(plan[1], self.candidate)
        self.assertEqual(plan[2], author.verify_candidate_relation(self.original, self.candidate))
        functions = build._plan_functions()
        for function in (author._inline_fragment, author._inline_layout, author.inline_rotate_calls,
                         author.verify_inline_relation, author.derive_candidate,
                         author.verify_candidate_relation):
            self.assertIn(function, functions)
        primary = RuntimeError('actual checked rotation expansion changed')
        with mock.patch.object(author, 'inline_rotate_calls', side_effect=primary):
            with self.assertRaises(RuntimeError) as caught:
                build.source_plan()
            self.assertIs(caught.exception, primary)


if __name__ == '__main__':
    unittest.main()

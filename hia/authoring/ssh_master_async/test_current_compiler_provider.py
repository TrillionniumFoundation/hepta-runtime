#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Offline source and refusal controls. These do not qualify any native case."""
import ast
import copy
import json
import os
import re
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest import mock

FOLDER = Path(__file__).resolve(strict=True).parent
RUNTIME = FOLDER.parents[1]


def load(name):
    path = FOLDER / name
    value = types.ModuleType('test_' + path.stem)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


API = load('current_compiler_provider.py')
READER = load('read_postfork_fc5e.py')
ENTRY = load('qualify_postfork_fc5e.py')


def source_only_provider(area):
    value = API.Provider.__new__(API.Provider)
    value.root, value.area = RUNTIME, Path(area)
    value.started_ns = time.monotonic_ns()
    value.captured, value.identities, value.programs = {}, {}, []
    value.originals = {name: API.read(FOLDER / name) for name in API.ORIGINALS}
    value.context, value.driver = None, None
    value.compiler_profile = API.PROFILE
    return value


class CurrentCompilerProviderSources(unittest.TestCase):
    def test_complete_eight_program_inverse_and_all_guards(self):
        for kind, fixed in API.ORIGINALS.items():
            with self.subTest(kind=kind):
                original = API.read(FOLDER / kind)
                self.assertEqual(API.pin(original), API.expected(fixed))
                derived, relation = API.derive(kind, original)
                verified = READER.verify_program(API, kind, original, derived, relation)
                self.assertTrue(verified['complete_original_inverse_exact'])
                self.assertEqual(READER.guards(original), READER.guards(derived))
                self.assertNotEqual(original, derived)

    def test_selection_is_explicit_and_original_profile_stays_fixed(self):
        raw = API.read(RUNTIME / API.PROFILE)
        self.assertEqual(API.pin(raw), API.PROFILE_PIN)
        current = json.loads(raw)
        old_raw = API.read(RUNTIME / 'native/current_hia_compiler_d5e29598.json')
        self.assertEqual(API.pin(old_raw), API.expected(API.READERS['native/current_hia_compiler_d5e29598.json']))
        old = json.loads(old_raw)
        projected = dict(current, source_commit=old['source_commit'], source_tree=old['source_tree'], compiler=old['compiler'])
        self.assertEqual(projected, old)
        self.assertEqual(current['source_commit'], API.COMMIT)
        self.assertEqual(current['source_tree'], API.TREE)
        self.assertEqual(current['native_cold'], old['native_cold'])

    def test_all_original_readers_retain_complete_source_inverses(self):
        for name, fixed in API.READERS.items():
            with self.subTest(name=name):
                current = API.read(RUNTIME / name)
                self.assertEqual(API.pin(API.reader_predecessor(name, current)), API.expected(fixed))
                if name not in API.source_capture_relation()['files']:
                    self.assertEqual(API.pin(current), API.expected(fixed))

    def test_unknown_truncated_appended_or_changed_original_rejected(self):
        kind = 'qualify_root.py'
        raw = API.read(FOLDER / kind)
        for changed in (raw[:-1], raw + b'\n', raw.replace(b'HEPTA_COMMIT', b'HEPTA_COMMIU', 1)):
            with self.assertRaises(ValueError):
                API.derive(kind, changed)
        with self.assertRaises(ValueError):
            API.derive('unregistered.py', raw)

    def test_tampered_derived_body_guard_and_relation_rejected(self):
        kind = 'qualify_postfork.py'
        raw = API.read(FOLDER / kind)
        body, relation = API.derive(kind, raw)
        for changed in (body + b'\n', body.replace(b'300', b'301', 1),
                        body.replace(b'assert pin(raw) == PRIOR', b'assert True', 1)):
            with self.assertRaises(ValueError):
                READER.verify_program(API, kind, raw, changed, relation)
        altered = copy.deepcopy(relation)
        altered['original_limits_changed'] = True
        with self.assertRaises(ValueError):
            READER.verify_program(API, kind, raw, body, altered)

    def test_forged_extra_change_cannot_authorize_other_code(self):
        kind = 'qualify_postfork.py'
        raw = API.read(FOLDER / kind)
        body, relation = API.derive(kind, raw)
        before, after = b'ORIGINAL_OUTER_LIMIT_SECONDS = 300', b'ORIGINAL_OUTER_LIMIT_SECONDS = 301'
        changed = body.replace(before, after)
        forged = copy.deepcopy(relation)
        forged['derived'] = API.pin(changed)
        forged['changes'].append({'before': before.decode(), 'after': after.decode(), 'count': 1})
        self.assertTrue(READER.inverse_program(raw, changed, forged)['complete_original_inverse_exact'])
        with self.assertRaises(ValueError):
            READER.verify_program(API, kind, raw, changed, forged)

    def test_original_case_inventory_and_300_second_program_are_unchanged(self):
        original = load('qualify_postfork.py')
        self.assertEqual(original.ORIGINAL_OUTER_LIMIT_SECONDS, API.ORIGINAL_LIMIT_SECONDS)
        self.assertEqual(API.ORIGINAL_LIMIT_SECONDS, 300)
        self.assertEqual([(row[0], row[3]) for row in original.PROGRAMS],
                         [(row[0], row[1]) for row in READER.PROGRAMS])
        self.assertEqual([row[2] for row in READER.PROGRAMS], [12, 32, 9, 9])
        tree = ast.parse(API.read(FOLDER / 'qualify_root.py'))
        old_guard = next(node for node in ast.walk(tree) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Name) and node.func.id == 'require'
                         and any(isinstance(arg, ast.Constant) and arg.value ==
                         'fresh current original root image differs from its separate prior qualification'
                         for arg in node.args))
        body, _ = API.derive('qualify_root.py', API.read(FOLDER / 'qualify_root.py'))
        self.assertIn(ast.dump(old_guard, include_attributes=False), READER.guards(body))

    def test_actual_derived_file_origin_is_separate_from_original_locator(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = source_only_provider(directory)
            for kind in API.ORIGINALS:
                module = provider.load(kind, 'source_only_' + kind[:-3])
                self.assertTrue(callable(module.main))
                self.assertNotEqual(Path(module.__file__), FOLDER / kind)
                self.assertEqual(Path(module.__provider_source_path__), FOLDER / kind)
                self.assertEqual(API.pin(API.read(Path(module.__file__))), provider.programs[-1]['relation']['derived'])
            self.assertEqual(len(provider.programs), 8)

    def test_loader_only_routes_named_actual_old_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = source_only_provider(directory)
            called = []
            def fallback(*args, **kwargs):
                called.append((args, kwargs))
                return 'ordinary-original-loader'
            selected = provider.bind_loader(fallback, 'qualify_postfork.py')
            actual = selected(FOLDER / 'qualify_root.py', 'source_only_root', provider.originals['qualify_root.py'])
            self.assertEqual(actual.HEPTA_COMMIT, API.COMMIT)
            self.assertEqual(called, [])
            with self.assertRaises(ValueError):
                selected(FOLDER / 'qualify_root.py', 'relabelled_root', b'other input')
            foreign = Path(directory) / 'qualify_root.py'
            self.assertEqual(selected(foreign, 'foreign'), 'ordinary-original-loader')
            self.assertEqual(called[-1], ((foreign, 'foreign'), {}))

    def test_foreign_loader_keeps_actual_positional_and_keyword_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = source_only_provider(directory)
            calls = []
            def fallback(*args, **kwargs):
                calls.append((args, kwargs))
            selected = provider.bind_loader(fallback, 'qualify_root.py')
            path = Path(directory) / 'other.py'
            selected(path, 'three', None)
            selected(path, 'keyword', raw=b'code')
            self.assertEqual(calls, [((path, 'three', None), {}), ((path, 'keyword'), {'raw': b'code'})])
            with self.assertRaises(ValueError):
                selected(path, 'invalid', b'a', raw=b'b')

    def test_late_bytes_mode_and_equal_byte_replacement_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            for change in ('bytes', 'mode', 'replacement'):
                with self.subTest(change=change):
                    path = Path(directory) / change
                    path.write_bytes(b'original')
                    provider = source_only_provider(directory)
                    provider.capture(path)
                    if change == 'bytes':
                        path.write_bytes(b'other')
                    elif change == 'mode':
                        path.chmod(0o600)
                    else:
                        replacement = Path(directory) / 'replacement-new'
                        replacement.write_bytes(b'original')
                        replacement.replace(path)
                    with self.assertRaises(ValueError):
                        provider.capture(path)

    def test_symbolic_and_multiple_links_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / 'original'
            original.write_bytes(b'original')
            symbolic, hard = Path(directory) / 'symbolic', Path(directory) / 'hard'
            symbolic.symlink_to(original)
            with self.assertRaises(ValueError):
                API.read(symbolic)
            os.link(original, hard)
            with self.assertRaises(ValueError):
                API.read(original)

    def test_exact_original_budget_boundary(self):
        value = API.Provider.__new__(API.Provider)
        value.started_ns = 50
        with mock.patch.object(API.time, 'monotonic_ns', return_value=50 + 299_999_999_999):
            self.assertEqual(value.check_budget(), 299_999_999_999)
        for now in (49, 50 + 300_000_000_000, 50 + 300_000_000_001):
            with mock.patch.object(API.time, 'monotonic_ns', return_value=now):
                with self.assertRaises(ValueError):
                    value.check_budget()

    def test_only_explicit_new_cli_option_is_removed(self):
        old = ['--runtime', '/runtime/hia', '--hepta', '/hepta', '--cold', '/cold.json', '--output', '/out',
               '--runtime-commit', 'a' * 40, '--runtime-tree', 'b' * 40, '--producer-commit', 'a' * 40]
        self.assertEqual(ENTRY.retained_arguments([*old, '--compiler-profile', API.PROFILE]), old)
        self.assertEqual(ENTRY.retained_arguments(['--compiler-profile=' + API.PROFILE, *old]), old)
        for arguments in (old, [*old, '--compiler-profile'],
                          [*old, '--compiler-profile', 'native/current_hia_compiler_d5e29598.json'],
                          [*old, '--compiler-profile', API.PROFILE, '--compiler-profile', API.PROFILE]):
            with self.assertRaises(ValueError):
                ENTRY.retained_arguments(arguments)

    def test_source_binding_composes_exact_capture_and_provider_additions(self):
        raw = API.read(RUNTIME / 'native/runtime_mcp_sources.json')
        original = API.binding_predecessor(raw)
        self.assertEqual(API.pin(original), API.PRIOR_BINDING)
        before, after = json.loads(original), json.loads(raw)
        self.assertEqual(len(before['sources']), 2594)
        self.assertEqual(len(after['sources']), 2613 + len(API.SELECTION_ADDITIONS))
        self.assertEqual(set(after['sources']) - set(before['sources']),
                         set(API.BINDING_ADDITIONS + API.CAPTURE_ADDITIONS + API.SELECTION_ADDITIONS))
        for name in API.BINDING_ADDITIONS + API.CAPTURE_ADDITIONS + API.SELECTION_ADDITIONS:
            self.assertEqual(after['sources'][name], API.pin(API.read(RUNTIME / name)))
        capture_before = json.loads(API.capture_binding_predecessor(raw))
        self.assertEqual({key: value for key, value in before.items() if key != 'sources'},
                         {key: value for key, value in capture_before.items() if key != 'sources'})
        self.assertEqual(after['public_hia_service_extension']['source_relation'],
                         API.pin(API.read(RUNTIME / API.CAPTURE_MAP)))

    def test_binding_rejects_missing_extra_old_source_and_metadata_changes(self):
        value = json.loads(API.read(RUNTIME / 'native/runtime_mcp_sources.json'))
        mutations = []
        missing = copy.deepcopy(value); del missing['sources'][API.SELF]; mutations.append(missing)
        extra = copy.deepcopy(value); extra['sources']['native/unbound.hepta'] = API.IMAGE; mutations.append(extra)
        old = copy.deepcopy(value); old['sources']['native/current_hia_compiler_d5e29598.json'] = API.IMAGE; mutations.append(old)
        metadata = copy.deepcopy(value); metadata['provider_invented_qualification'] = True; mutations.append(metadata)
        for changed in mutations:
            with self.assertRaises(ValueError):
                API.binding_predecessor(API.encode(changed))

    def test_every_fixed_original_program_and_reader_is_physically_bound(self):
        binding = json.loads(API.read(RUNTIME / 'native/runtime_mcp_sources.json'))
        retained = {
            'qualify_root.py': (17945, 'cfc89c1ff6824900555f59b8e44713254ba5a2135b9f3f58fcb2deb85ccbe430'),
            'qualify_worker.py': (9680, '1b2b0ea3828a6b2175bf44229037fea5293760b2020f1cd6479d42969728ee39'),
            'qualify_parent.py': (11493, 'eeb0d1ad4fb25243c2b82f003ed4d6aea993683c4e1b51efce54da27a0c0d596'),
            'qualify_effects.py': (14819, 'b1e99ea63f76e60333a25d779146982396903266b8b2fdde38008e560b27725c'),
            'qualify_custody.py': (14476, 'e5a669749d8c5f49270baa7aebc21134b95b7d584e3d1e336bc2ef46b9962e50'),
            'qualify_prequeue.py': (16391, 'aaf2d35b539f5417786b2e5bb8b00946c39e415494045dad0e85b5186f30760a'),
            'qualify_spawn_error.py': (9512, '6e769059ea0f35b516d6ac89fb5e25cd63ffca6e726e507a53f851850ed393aa'),
            'read_root.py': (6700, '1b0d90db1c8b44596e5d7b8f200ed0308f78f59b5b868564039d38a8f6d20653'),
            'read_parent.py': (8908, '768a1d46e941c8642a6cd989dba49cf57d2f4ac6d345ede94258eb746a507e97'),
        }
        expected_names = {'authoring/ssh_master_async/' + name for name in retained}
        self.assertEqual(set(API.RETAINED_BINDINGS), expected_names)
        for name, fixed in retained.items():
            relative = 'authoring/ssh_master_async/' + name
            expected_pin = {'bytes': fixed[0], 'sha256': fixed[1]}
            self.assertEqual(API.pin(API.read(FOLDER / name)), expected_pin)
            self.assertEqual(binding['sources'][relative], expected_pin)
        required = (set(API.NEW_SOURCES) | set(API.READERS) | set(API.BINDING_REPLACEMENTS)
                    | {'authoring/ssh_master_async/' + name for name in API.ORIGINALS})
        self.assertLessEqual(expected_names, required)
        self.assertLessEqual(required, set(binding['sources']))
        for name in required:
            self.assertEqual(binding['sources'][name], API.pin(API.read(RUNTIME / name)))

    def test_each_missing_or_relabelled_retained_binding_is_rejected(self):
        binding = json.loads(API.read(RUNTIME / 'native/runtime_mcp_sources.json'))
        for name in API.RETAINED_BINDINGS:
            with self.subTest(name=name):
                missing = copy.deepcopy(binding)
                del missing['sources'][name]
                with self.assertRaises(ValueError):
                    API.binding_predecessor(API.encode(missing))
                renamed = copy.deepcopy(binding)
                renamed['sources'][name + '.other'] = renamed['sources'].pop(name)
                with self.assertRaises(ValueError):
                    API.binding_predecessor(API.encode(renamed))
                changed = copy.deepcopy(binding)
                changed['sources'][name]['sha256'] = '0' * 64
                with self.assertRaises(ValueError):
                    API.binding_predecessor(API.encode(changed))


    def test_partition_restores_complete_previous_source_and_every_original_guard(self):
        folder = RUNTIME / 'authoring/ssh_master_lifecycle'
        path = folder / 'author_postfork_custody.py'
        author = types.ModuleType('partition_source_relation')
        author.__file__ = str(path)
        exec(compile(API.read(path), str(path), 'exec', dont_inherit=True), author.__dict__)
        actual = API.read(folder / 'postfork_custody.pseudo')
        previous, relation = author.partition_predecessor(actual)
        self.assertEqual(API.pin(previous), author.PARTITION_PRIOR)
        self.assertTrue(relation['complete_previous_postfork_inverse_exact'])
        self.assertEqual(author.relation(folder)[0], actual)
        old = {n.name: n for n in ast.parse(previous).body}
        new = {n.name: n for n in ast.parse(actual).body}
        self.assertEqual(set(new) - set(old), {
            'postfork_spawn_failure_finish', 'postfork_tail_proof', 'admitted_spawn_failure_proof'})
        for name in set(old) - {'prequeue_custody_physical', 'postfork_spawn_failure_proof'}:
            self.assertEqual(ast.dump(old[name], include_attributes=False),
                             ast.dump(new[name], include_attributes=False))
        original = old['postfork_spawn_failure_proof']
        first, finish = new[original.name], new['postfork_spawn_failure_finish']
        self.assertEqual([arg.arg for arg in finish.args.args], ['s', 'error', 'ticket'])
        self.assertEqual([arg.annotation.id for arg in finish.args.args], ['readbuf', 'u64', 'u64'])
        self.assertEqual(ast.dump(ast.Module(body=finish.body[:9], type_ignores=[]), include_attributes=False),
                         ast.dump(ast.Module(body=original.body[:9], type_ignores=[]), include_attributes=False))
        call = first.body[-1]
        self.assertIsInstance(call, ast.Return)
        self.assertEqual(call.value.func.id, finish.name)
        self.assertEqual([n.id for n in call.value.args], ['s', 'error', 'ticket'])
        unfolded = copy.deepcopy(first)
        unfolded.body = first.body[:-1] + finish.body[9:]
        self.assertEqual(ast.dump(unfolded, include_attributes=False),
                         ast.dump(original, include_attributes=False))
        physical = old['prequeue_custody_physical']
        guard = next(n for n in physical.body if isinstance(n, ast.If)
                     and any(isinstance(x, ast.Constant) and x.value == 143104 for x in ast.walk(n)))
        tail = new['postfork_tail_proof']
        self.assertEqual(len(tail.body), 4)
        self.assertEqual([(n.targets[0].id, n.value.value) for n in tail.body[:2]],
                         [('c', 142464), ('e', 141952)])
        self.assertEqual(ast.dump(tail.body[2], include_attributes=False),
                         ast.dump(guard, include_attributes=False))
        self.assertIsInstance(tail.body[-1], ast.Return)
        self.assertEqual(tail.body[-1].value.value, 1)
        dispatch = next(n for n in ast.walk(physical) if isinstance(n, ast.If)
                        and len(n.body) == 2 and isinstance(n.body[0], ast.If)
                        and isinstance(n.body[-1], ast.Return)
                        and isinstance(n.body[-1].value, ast.Call)
                        and getattr(n.body[-1].value.func, 'id', '') == 'accepted_spawn_failure_proof')
        selected = new['admitted_spawn_failure_proof']
        self.assertEqual((selected.body[0].targets[0].id, selected.body[0].value.value), ('c', 142464))
        self.assertEqual(ast.dump(ast.Module(body=selected.body[1:], type_ignores=[]), include_attributes=False),
                         ast.dump(ast.Module(body=dispatch.body, type_ignores=[]), include_attributes=False))
        class Unfold(ast.NodeTransformer):
            def visit_If(self, node):
                if (isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Call)
                        and getattr(node.test.left.func, 'id', '') == 'postfork_tail_proof'):
                    self_outer.assertEqual(len(node.body), 1)
                    self_outer.assertEqual(node.body[0].value.value, 0)
                    return copy.deepcopy(guard)
                return self.generic_visit(node)
            def visit_Return(self, node):
                if isinstance(node.value, ast.Call) and getattr(node.value.func, 'id', '') == selected.name:
                    self_outer.assertEqual([n.id for n in node.value.args], ['s'])
                    return copy.deepcopy(dispatch.body)
                return self.generic_visit(node)
        self_outer = self
        restored = Unfold().visit(copy.deepcopy(new['prequeue_custody_physical']))
        self.assertEqual(ast.dump(restored, include_attributes=False),
                         ast.dump(physical, include_attributes=False))
        for altered in (actual + b'\n', actual.replace(b'pid>2147483647', b'pid>2147483648', 1)):
            with self.assertRaises(AssertionError):
                author.partition_predecessor(altered)

    def test_actual_partition_respects_original_2048_value_capacity(self):
        folder = RUNTIME / 'authoring/ssh_master_lifecycle'
        path = folder / 'author_postfork_custody.py'
        author = types.ModuleType('partition_capacity')
        author.__file__ = str(path)
        exec(compile(API.read(path), str(path), 'exec', dont_inherit=True), author.__dict__)
        self.assertEqual(author.NATIVE_VALUE_LIMIT, 2048)
        raw = API.read(folder / 'postfork_custody.hepta')
        proof = json.loads(API.read(folder / 'postfork_custody_composition.json'))
        self.assertEqual(API.pin(raw), proof['source'])
        counts = {}
        for body in re.split(r'(?m)(?=^fn )', raw.decode())[1:]:
            name = body.split('(', 1)[0].removeprefix('fn ')
            counts[name] = len(set(re.findall(r'\bv[0-9]+\b', body)))
        self.assertEqual(counts, proof['actual_function_value_counts'])
        self.assertEqual(len(counts), 17)
        self.assertLessEqual(max(counts.values()), 2048)
        document = {'functions': [{'name': 'f0', 'params': [{'name': 'v0'}],
            'blocks': [{'params': [], 'ops': [{'out': [{'name': 'v' + str(i)} for i in range(1, 2048)]}]}]}]}
        self.assertEqual(author.value_capacity(document), {'f0': 2048})
        document['functions'][0]['blocks'][0]['ops'][0]['out'].append({'name': 'v2048'})
        with self.assertRaises(AssertionError):
            author.value_capacity(document)

    def test_four_exact_postfork_replacements_preserve_complete_previous_binding(self):
        expected_before = {'authoring/ssh_master_lifecycle/author_postfork_custody.py': {'bytes': 6128, 'sha256': 'e32bbaca3f7004985df4cb48fb8eb824892aa1c6a9190d427a483693776bad4c'}, 'authoring/ssh_master_lifecycle/postfork_custody.pseudo': {'bytes': 21076, 'sha256': '5835fcc31adbf8f20f6e9f33e7baa20962b4313cce660656754f828b2f60b338'}, 'authoring/ssh_master_lifecycle/postfork_custody.hepta': {'bytes': 245094, 'sha256': '8dc00f1d276e64e269cd63c5954d817de00a5a9f0e24d7f8447294d14dc1b7fb'}, 'authoring/ssh_master_lifecycle/postfork_custody_composition.json': {'bytes': 4974, 'sha256': 'c2b1ea907a8070c2126a9080527b9993cc28b4139a66406d31a47ee89cda8ab4'}}
        self.assertEqual({name: row['before'] for name, row in API.BINDING_REPLACEMENTS.items()}, expected_before)
        raw = API.read(RUNTIME / 'native/runtime_mcp_sources.json')
        actual = json.loads(raw)
        previous = json.loads(API.binding_predecessor(raw))
        for name, old in expected_before.items():
            self.assertEqual(previous['sources'][name], old)
            self.assertEqual(actual['sources'][name], API.pin(API.read(RUNTIME / name)))
            self.assertEqual(actual['sources'][name], API.BINDING_REPLACEMENTS[name]['after'])
            changed = copy.deepcopy(actual)
            changed['sources'][name] = old
            with self.assertRaises(ValueError):
                API.binding_predecessor(API.encode(changed))
        retained = set(previous['sources']) - set(expected_before)
        self.assertEqual(len(retained), 2590)
        capture_before = json.loads(API.capture_binding_predecessor(raw))
        self.assertTrue(all(previous['sources'][name] == capture_before['sources'][name] for name in retained))

    def test_complete_capture_map_inverse_and_current_reader_rejections(self):
        raw = API.read(RUNTIME / 'native/runtime_mcp_sources.json')
        self.assertEqual(API.pin(API.capture_binding_predecessor(raw)), API.CAPTURE_PRIOR_BINDING)
        for name, row in API.source_capture_relation()['files'].items():
            current = API.read(RUNTIME / name)
            self.assertEqual(API.pin(API.reader_predecessor(name, current)), row['prior'])
            for altered in (current[:-1], current + b'\n', current.replace(b'os.O_NONBLOCK', b'0', 1)):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    API.reader_predecessor(name, altered)

    def test_complete_provider_source_inverse_and_tamper_rejections(self):
        fixed = API.source_capture_relation()['source_graph_preservation']['previously_unregistered_inputs']
        for name in API.PROVIDER_REPLACEMENTS:
            current = API.read(RUNTIME / name)
            self.assertEqual(API.pin(API.provider_predecessor(name, current)), fixed[name])
            for altered in (current[:-1], current + b'\n'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    API.provider_predecessor(name, altered)

    def test_capture_relation_rejects_missing_relabelled_and_unbound_inputs(self):
        value = json.loads(API.read(RUNTIME / 'native/runtime_mcp_sources.json'))
        names = set(API.CAPTURE_ADDITIONS) | set(API.source_capture_relation()['files'])
        names.update((API.CAPTURE_MAP, API.CAPTURE_OWNER, API.CAPTURE_HELPER))
        for name in sorted(names):
            for kind in ('missing', 'renamed', 'changed'):
                changed = copy.deepcopy(value)
                if kind == 'missing':
                    del changed['sources'][name]
                elif kind == 'renamed':
                    changed['sources'][name + '.other'] = changed['sources'].pop(name)
                else:
                    changed['sources'][name]['sha256'] = '0' * 64
                with self.subTest(name=name, kind=kind), self.assertRaises(ValueError):
                    API.binding_predecessor(API.encode(changed))



if __name__ == '__main__':
    unittest.main()

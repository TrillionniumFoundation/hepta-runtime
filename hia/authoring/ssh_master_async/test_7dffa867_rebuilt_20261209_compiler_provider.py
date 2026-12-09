#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and real-file refusal controls; no native postfork qualification."""
import ast
import copy
import json
from pathlib import Path
import tempfile
import types
import unittest

FOLDER = Path(__file__).resolve(strict=True).parent
ROOT = FOLDER.parents[1]


def load(relative):
    path = ROOT / relative
    value = types.ModuleType('rebuilt_control_' + path.stem)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


API = load('authoring/ssh_master_async/current_compiler_provider.py')
AUTHOR = load('authoring/ssh_master_async/author_rebuilt_20261209_campaign.py')
ENTRY = load('authoring/ssh_master_async/qualify_postfork_7dffa867_rebuilt_20261209.py')
READER = load('authoring/ssh_master_async/read_postfork_7dffa867_rebuilt_20261209.py')
OLD_READER = load('authoring/ssh_master_async/read_postfork_7dffa867.py')
FC5E_READER = load('authoring/ssh_master_async/read_postfork_fc5e.py')
OLD_TESTS = load('authoring/ssh_master_async/test_current_compiler_provider.py')


def inverse_labels(before, after, changes):
    text = after.decode()
    for row in reversed(changes):
        if text.count(row['after']) != row['count']:
            raise ValueError('complete campaign label inverse differs')
        text = text.replace(row['after'], row['before'])
    if text.encode() != before:
        raise ValueError('campaign changed a non-label source byte')
    return before


def assertion_nodes(raw):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
            if isinstance(node, (ast.Assert, ast.Raise))
            or isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr.startswith('assert')]


class RebuiltCompilerCampaign(unittest.TestCase):
    def test_same_exact_7d_source_and_image_have_distinct_actual_receipts(self):
        old = API.compiler_selection(API.PROFILE_7D)
        new = API.compiler_selection(API.PROFILE_7D_REBUILT)
        self.assertEqual(new['profile'], 'native/current_hia_compiler_7dffa867_rebuilt_20261209.json')
        self.assertEqual(new['cold'], {'bytes': 263545, 'sha256':
            '0728aad20de0855a6814f0fddd3a7c60ec869057980fea1c76f4b6cb25c399cf'})
        self.assertEqual(new['owner'], {'bytes': 464, 'sha256':
            'f38d32d910d68a232043694b06558eb0fe047e50d329da489b4ab5bb2b9ad6e6'})
        for key in ('commit', 'tree', 'image', 'profile_pin'):
            self.assertEqual(new[key], old[key])
        for key in ('profile', 'cold', 'owner', 'relation_schema'):
            self.assertNotEqual(new[key], old[key])
        self.assertEqual((ROOT / new['profile']).read_bytes(), (ROOT / old['profile']).read_bytes())
        self.assertEqual(API.compiler_selection(API.PROFILE)['cold'], {
            'bytes': 263545, 'sha256': '0befbd701183aec776391bec943f3200ab9d2ff76d723a111bd2658fea59b63d'})
        self.assertEqual(old['cold'], {
            'bytes': 263544, 'sha256': 'ca2b3ae374a0e46d5f43ba7f0cb25c5a60e0bb707b12c82ee26b256db1b33bca'})
        profile = json.loads((ROOT / new['profile']).read_bytes())
        self.assertEqual(profile['native_cold'], {
            'cleanup_wall_limit_seconds': 3, 'node_count': 479890, 'phase_count': 60,
            'qualification_wall_limit_seconds': 180, 'source_count': 1911})

    def test_actual_profile_author_is_separate_from_native_postfork_qualification(self):
        relation = API.rebuilt_relation()
        self.assertEqual(relation['actual_cold_profile_author'], {
            'bytes': 34381, 'sha256': 'fdb04d7ff7c1db3a1bba965dba8d4d6facbc4ad34aa6da84f011b95a3137f642'})
        self.assertFalse(relation['native_postfork_qualified'])
        self.assertFalse(relation['historical_qualification_transferred'])
        self.assertFalse(relation['current_product_qualified'])
        self.assertFalse(relation['production_activated'])
        self.assertFalse(relation['preparation']['old_key_value_preserved_in_place'])
        self.assertTrue(relation['preparation']['complete_old_tuple_retained'])

    def test_both_old_campaigns_all_original_suites_and_main_inverse_stay_exact(self):
        relation = API.rebuilt_relation()
        self.assertEqual(set(relation['retained_sources']), set(AUTHOR.RETAINED))
        for name, expected in relation['retained_sources'].items():
            with self.subTest(path=name):
                self.assertEqual(AUTHOR.pin((ROOT / name).read_bytes()), expected)
        self.assertEqual(API.CAPTURE_RELATION_PIN, {
            'bytes': 54287, 'sha256': '5b6e5769ef48e53876b91038da494420abeb6217039b411455e4c6fba7a92fe5'})
        self.assertEqual(AUTHOR.identity((ROOT / API.PROVIDER_RELATION).read_bytes()), {
            'bytes': 58683, 'sha256': '5f53b134df15edf2d99ce6830a0f00a081091acbef24fa9c2291b35d84d12c7f'})

    def test_new_entry_and_reader_preserve_complete_old_bodies_under_explicit_labels(self):
        relation = API.rebuilt_relation()
        for old_name, current_name, key in (
                ('qualify_postfork_7dffa867.py', AUTHOR.ENTRY, 'entry_derivation'),
                ('read_postfork_7dffa867.py', AUTHOR.READER, 'reader_derivation')):
            old, new = (FOLDER / old_name).read_bytes(), (ROOT / current_name).read_bytes()
            proof = relation[key]
            self.assertEqual(API.pin(old), proof['prior'])
            self.assertEqual(API.pin(new), proof['current'])
            self.assertEqual(inverse_labels(old, new, proof['changes']), old)
        self.assertEqual(READER.PROGRAMS, OLD_READER.PROGRAMS)
        self.assertEqual([row[2] for row in READER.PROGRAMS], [12, 32, 9, 9])
        self.assertEqual(API.ORIGINAL_LIMIT_SECONDS, 300)

    def test_exactly_one_new_explicit_cli_selection_preserves_all_original_arguments(self):
        original = ['--runtime', '/runtime', '--hepta', '/hepta', '--cold', '/cold',
                    '--output', '/output', '--runtime-commit', 'a' * 40,
                    '--runtime-tree', 'b' * 40, '--producer-commit', 'a' * 40]
        self.assertEqual(ENTRY.retained_arguments(
            original + ['--compiler-profile', API.PROFILE_7D_REBUILT]), original)
        self.assertEqual(ENTRY.retained_arguments(
            ['--compiler-profile=' + API.PROFILE_7D_REBUILT, *original]), original)
        for profile in (API.PROFILE, API.PROFILE_7D, None, '', True, 'unknown'):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                ENTRY.retained_arguments(original + ['--compiler-profile', profile])
        for suffix in ([], ['--compiler-profile'], ['--compiler-profile', API.PROFILE_7D_REBUILT,
                                                   '--compiler-profile', API.PROFILE_7D_REBUILT]):
            with self.assertRaises(ValueError):
                ENTRY.retained_arguments(original + suffix)

    def test_every_original_program_keeps_complete_inverse_and_guard_nodes(self):
        for kind in API.ORIGINALS:
            with self.subTest(program=kind):
                raw = (FOLDER / kind).read_bytes()
                body, proof = API.derive(kind, raw, compiler_profile=API.PROFILE_7D_REBUILT)
                self.assertTrue(READER.verify_program(API, kind, raw, body, proof)
                                ['complete_original_inverse_exact'])
                self.assertEqual(API.guard_nodes(body), API.guard_nodes(raw))
                for reader in (OLD_READER, FC5E_READER):
                    with self.assertRaises(ValueError):
                        reader.verify_program(API, kind, raw, body, proof)
                old_body, old_proof = API.derive(kind, raw, compiler_profile=API.PROFILE_7D)
                OLD_READER.verify_program(API, kind, raw, old_body, old_proof)
                with self.assertRaises(ValueError):
                    READER.verify_program(API, kind, raw, old_body, old_proof)
                if kind != 'qualify_root.py':
                    self.assertEqual(body, old_body)

    def test_new_loader_executes_its_actual_program_file_with_the_original_locator(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = OLD_TESTS.source_only_provider(directory)
            provider.compiler_profile = API.PROFILE_7D_REBUILT
            module = provider.load('qualify_root.py', 'actual_rebuilt_source_only_root')
            self.assertEqual(module.HEPTA_COMMIT, API.COMMIT_7D)
            self.assertEqual(module.HEPTA_TREE, API.TREE_7D)
            self.assertNotEqual(Path(module.__file__), FOLDER / 'qualify_root.py')
            self.assertEqual(Path(module.__provider_source_path__), FOLDER / 'qualify_root.py')
            row = provider.programs[-1]
            READER.verify_program(API, 'qualify_root.py', provider.originals['qualify_root.py'],
                                  Path(module.__file__).read_bytes(), row['relation'])

    def test_six_exact_new_sources_compose_all_three_complete_predecessor_bindings(self):
        exact = (
            'native/current_hia_compiler_7dffa867_rebuilt_20261209.json',
            'authoring/ssh_master_async/qualify_postfork_7dffa867_rebuilt_20261209.py',
            'authoring/ssh_master_async/read_postfork_7dffa867_rebuilt_20261209.py',
            'authoring/ssh_master_async/test_7dffa867_rebuilt_20261209_compiler_provider.py',
            'authoring/ssh_master_async/author_rebuilt_20261209_campaign.py',
            'authoring/ssh_master_async/REBUILT_20261209_SOURCE_RELATION.json')
        self.assertEqual(API.REBUILT_ADDITIONS, exact)
        self.assertEqual(API.SELECTION_ADDITIONS[:4], (
            API.PROFILE_7D, API.HERE + '/qualify_postfork_7dffa867.py',
            API.HERE + '/read_postfork_7dffa867.py', API.HERE + '/test_7dffa867_compiler_provider.py'))
        raw = (ROOT / AUTHOR.BINDING).read_bytes()
        current = json.loads(raw)
        previous = API.rebuilt_binding_predecessor(raw)
        self.assertEqual(API.pin(previous), AUTHOR.PRIOR_BINDING)
        self.assertEqual(len(current['sources']), 2623)
        self.assertEqual(len(json.loads(previous)['sources']), 2617)
        self.assertEqual(set(current['sources']) - set(json.loads(previous)['sources']), set(exact))
        self.assertEqual(API.pin(API.capture_binding_predecessor(raw)), API.CAPTURE_PRIOR_BINDING)
        self.assertEqual(API.pin(API.binding_predecessor(raw)), API.PRIOR_BINDING)
        self.assertEqual(API.PRIOR_BINDING, {
            'bytes': 543924, 'sha256': '9a4d66c855810023988f4ce9d29916c761cc2bfa2a61719ea12fa2a2db33a148'})

    def test_missing_changed_extra_and_relabelled_source_records_are_refused(self):
        raw = (ROOT / AUTHOR.BINDING).read_bytes()
        current = json.loads(raw)
        for name in API.REBUILT_ADDITIONS:
            for kind in ('missing', 'changed', 'renamed'):
                changed = copy.deepcopy(current)
                if kind == 'missing':
                    del changed['sources'][name]
                elif kind == 'changed':
                    changed['sources'][name]['sha256'] = '0' * 64
                else:
                    changed['sources'][name + '.other'] = changed['sources'].pop(name)
                with self.subTest(path=name, mutation=kind), self.assertRaises(ValueError):
                    API.rebuilt_binding_predecessor(API.encode(changed))
        changed = copy.deepcopy(current)
        changed['current_catalog_validator']['composition_identity']['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            API.rebuilt_binding_predecessor(API.encode(changed))
        changed = copy.deepcopy(current)
        changed['native_postfork_qualified'] = True
        with self.assertRaises(ValueError):
            API.rebuilt_binding_predecessor(API.encode(changed))
        self.assertEqual(json.loads(raw), current)

    def test_full_provider_and_capture_source_endpoints_reject_tampering(self):
        for name, expected in API.REBUILT_PRIOR_SOURCES.items():
            raw = (ROOT / name).read_bytes()
            self.assertEqual(API.pin(API.rebuilt_source_predecessor(name, raw)), expected)
            for changed in (raw[:-1], raw + b'\n', raw.replace(b'300', b'301', 1)):
                if changed == raw:
                    continue
                with self.subTest(path=name), self.assertRaises(ValueError):
                    API.rebuilt_source_predecessor(name, changed)
        with self.assertRaises(ValueError):
            API.rebuilt_source_predecessor('unknown.py', b'')

    def test_all_twentyfive_original_capture_assertion_nodes_survive(self):
        current = (ROOT / AUTHOR.CONTROL).read_bytes()
        previous = API.rebuilt_source_predecessor(AUTHOR.CONTROL, current)
        self.assertEqual(assertion_nodes(current), assertion_nodes(previous))
        def methods(raw):
            return {node.name: ast.dump(node, include_attributes=False)
                    for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.FunctionDef)
                    and node.name.startswith('test_')}
        old, new = methods(previous), methods(current)
        self.assertEqual(len(old), 25)
        self.assertEqual(set(new), set(old))
        for name in old:
            if name != 'test_source_regeneration_preserves_the_complete_prior_domain':
                self.assertEqual(new[name], old[name])
        self.assertEqual(API.pin(previous), AUTHOR.PRIOR_CONTROL)

    def test_preparation_retains_the_complete_old_tuple_and_all_original_function_bodies(self):
        raw = (ROOT / AUTHOR.PREPARE).read_bytes()
        entries = AUTHOR.profile_entries(raw)
        old = entries[AUTHOR.RETAINED_KEY]
        self.assertEqual({key: {field: value[field] for field in ('bytes', 'sha256')}
                          for key, value in old.items()}, {
            'binding': AUTHOR.PRIOR_BINDING, 'helper': AUTHOR.PRIOR_OWNER, 'map': AUTHOR.PRIOR_MAP})
        current = {'binding': AUTHOR.pin((ROOT / AUTHOR.BINDING).read_bytes()),
                   'helper': AUTHOR.pin((ROOT / AUTHOR.OWNER).read_bytes()),
                   'map': AUTHOR.pin((ROOT / AUTHOR.MAP).read_bytes())}
        self.assertEqual(entries[AUTHOR.CURRENT_KEY], current)
        before = AUTHOR.profile_block(AUTHOR.CURRENT_KEY, old)
        after = (AUTHOR.profile_block(AUTHOR.CURRENT_KEY, current)
                 + AUTHOR.profile_block(AUTHOR.RETAINED_KEY, old))
        text = raw.decode()
        self.assertEqual(text.count(after), 1)
        previous = text.replace(after, before, 1).encode()
        self.assertEqual(AUTHOR.identity(previous), AUTHOR.PRIOR_PREPARE)
        replay, proof = AUTHOR.derive_prepare(previous, current)
        self.assertEqual(replay, raw)
        self.assertEqual(proof['prior'], AUTHOR.PRIOR_PREPARE)
        def functions(body):
            return [ast.dump(node, include_attributes=False) for node in ast.parse(body).body
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.assertEqual(functions(previous), functions(raw))

    def test_physical_current_and_retained_preparation_tuples_pass_and_all_mixes_fail(self):
        controls = load('.github/scripts/test_hia_native_prepare.py')
        prepare = controls.prepare
        case = controls.PublicHiaServiceInputControls(
            'test_complete_successor_physical_projection_preserves_every_original_domain')
        try:
            case.setUp()
            names = (AUTHOR.BINDING, AUTHOR.OWNER, AUTHOR.MAP)
            current = {name: (case.source / name).read_bytes() for name in names}
            prior_binding = API.rebuilt_binding_predecessor(current[AUTHOR.BINDING])
            mapping = json.loads(current[AUTHOR.MAP])
            old_sources = {}
            for name in API.REBUILT_PRIOR_SOURCES:
                old_sources[name] = API.rebuilt_source_predecessor(name, (case.source / name).read_bytes())
                mapping['additions'][name] = {**AUTHOR.pin(old_sources[name]), 'mode': 0o644}
            for name in API.REBUILT_ADDITIONS:
                del mapping['additions'][name]
            prior_map = API.encode(mapping)
            current_line = 'MAP_PIN = ' + repr(API.pin(current[AUTHOR.MAP])) + '\n'
            old_line = 'MAP_PIN = ' + repr(AUTHOR.PRIOR_MAP) + '\n'
            self.assertEqual(current[AUTHOR.OWNER].decode().count(current_line), 1)
            prior_owner = current[AUTHOR.OWNER].decode().replace(current_line, old_line, 1).encode()
            previous = {AUTHOR.BINDING: prior_binding, AUTHOR.OWNER: prior_owner, AUTHOR.MAP: prior_map}
            for expected, alternate, expected_count in ((current, previous, 2623), (previous, current, 2617)):
                for name, raw in expected.items():
                    (case.source / name).write_bytes(raw)
                if expected_count == 2617:
                    for name, raw in old_sources.items():
                        (case.source / name).write_bytes(raw)
                    for name in API.REBUILT_ADDITIONS:
                        (case.source / name).unlink()
                restored, excluded, report = prepare.historical_native_graph(case.source)
                self.assertEqual(report['current_binding'], {**AUTHOR.pin(expected[AUTHOR.BINDING]), 'mode': 0o644})
                self.assertEqual(len(json.loads(expected[AUTHOR.BINDING])['sources']), expected_count)
                self.assertEqual(report['public_extension_prior_source_count'], 1554)
                self.assertEqual(report['complete_prior_bound_sources'], 1539)
                self.assertEqual(report['historical_input_native_sources'], 296)
                self.assertTrue(restored)
                self.assertTrue(excluded)
                for name in names:
                    (case.source / name).write_bytes(alternate[name])
                    try:
                        with self.subTest(source_count=expected_count, member=name), self.assertRaises(ValueError):
                            prepare.historical_native_graph(case.source)
                    finally:
                        (case.source / name).write_bytes(expected[name])
        finally:
            case.doCleanups()


if __name__ == '__main__':
    unittest.main()

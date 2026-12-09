#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit campaign and complete original-gate controls, not native evidence."""
import ast
import copy
import json
from pathlib import Path
import tempfile
import types
import unittest

FOLDER = Path(__file__).resolve(strict=True).parent
RUNTIME = FOLDER.parents[1]


def load(name):
    path = FOLDER / name
    module = types.ModuleType('selection_test_' + path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


API = load('current_compiler_provider.py')
OLD_READER = load('read_postfork_fc5e.py')
READER = load('read_postfork_7dffa867.py')
ENTRY = load('qualify_postfork_7dffa867.py')
OLD_TESTS = load('test_current_compiler_provider.py')


class SeparateCompilerCampaign(unittest.TestCase):
    def test_exact_campaigns_share_image_but_never_source_or_receipts(self):
        old, new = API.compiler_selection(API.PROFILE), API.compiler_selection(API.PROFILE_7D)
        self.assertEqual(old['profile_pin'], {'bytes': 734, 'sha256':
            'dc5fa540fe3138186aaf2f91035dc013f351b1cec4dc31d27c64ceb9e4e07ed2'})
        self.assertEqual(old['commit'], 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562')
        self.assertEqual(old['tree'], '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0')
        self.assertEqual(old['cold'], {'bytes': 263545, 'sha256':
            '0befbd701183aec776391bec943f3200ab9d2ff76d723a111bd2658fea59b63d'})
        self.assertEqual(old['owner'], {'bytes': 464, 'sha256':
            '6d9e908aeb9ed48e57e417c2fd72a22a0feac8aec8389e8700e50ba7780242d4'})
        self.assertEqual(new['commit'], '7dffa867f8fa6cea68ecc1eafb373196850c0468')
        self.assertEqual(new['tree'], '130667e9d57b92df699d141ce003bfbfa786fa96')
        self.assertEqual(new['cold'], {'bytes': 263544, 'sha256':
            'ca2b3ae374a0e46d5f43ba7f0cb25c5a60e0bb707b12c82ee26b256db1b33bca'})
        self.assertEqual(new['owner'], {'bytes': 464, 'sha256':
            '37a10974221cce57556246272876aad19841c749acb7868ddf38d47a7f1b0cc6'})
        self.assertEqual(new['image'], old['image'])
        for key in ('profile', 'profile_pin', 'commit', 'tree', 'cold', 'owner', 'relation_schema'):
            self.assertNotEqual(new[key], old[key])
        for selection in (old, new):
            raw = API.read(RUNTIME / selection['profile'])
            self.assertEqual(API.pin(raw), selection['profile_pin'])
            profile = json.loads(raw)
            self.assertEqual(profile['source_commit'], selection['commit'])
            self.assertEqual(profile['source_tree'], selection['tree'])
            self.assertEqual(profile['compiler'], selection['image'])
        before = json.loads(API.read(RUNTIME / API.PROFILE))
        after = json.loads(API.read(RUNTIME / API.PROFILE_7D))
        self.assertEqual(dict(after, source_commit=before['source_commit'],
                              source_tree=before['source_tree']), before)

    def test_every_complete_program_preserves_guards_and_exact_old_inverse(self):
        for kind in API.ORIGINALS:
            with self.subTest(kind=kind):
                raw = API.read(FOLDER / kind)
                body, relation = API.derive(kind, raw, compiler_profile=API.PROFILE_7D)
                self.assertTrue(READER.verify_program(API, kind, raw, body, relation)
                                ['complete_original_inverse_exact'])
                self.assertEqual(API.guard_nodes(body), API.guard_nodes(raw))
                old_body, old_relation = API.derive(kind, raw)
                OLD_READER.verify_program(API, kind, raw, old_body, old_relation)
                with self.assertRaises(ValueError):
                    OLD_READER.verify_program(API, kind, raw, body, relation)
                with self.assertRaises(ValueError):
                    READER.verify_program(API, kind, raw, old_body, old_relation)
                if kind != 'qualify_root.py':
                    self.assertEqual(body, old_body)

    def test_unknown_campaign_or_old_profile_cannot_enter_new_cli(self):
        arguments = ['--runtime', '/runtime', '--hepta', '/hepta', '--cold', '/cold',
                     '--output', '/out', '--runtime-commit', 'a' * 40,
                     '--runtime-tree', 'b' * 40, '--producer-commit', 'a' * 40]
        self.assertEqual(ENTRY.retained_arguments(
            [*arguments, '--compiler-profile', API.PROFILE_7D]), arguments)
        for profile in (None, True, '', API.PROFILE, 'native/current_hia_compiler_other.json'):
            with self.assertRaises(ValueError):
                ENTRY.retained_arguments([*arguments, '--compiler-profile', profile])
        for profile in (None, True, '', 'native/current_hia_compiler_other.json'):
            with self.assertRaises(ValueError):
                API.compiler_selection(profile)
            with self.assertRaises(ValueError):
                API.derive('qualify_root.py', API.read(FOLDER / 'qualify_root.py'),
                           compiler_profile=profile)
        with self.assertRaises(ValueError):
            ENTRY.retained_arguments([*arguments, '--compiler-profile', API.PROFILE_7D,
                                      '--compiler-profile', API.PROFILE_7D])

    def test_new_reader_preserves_all_original_domains_and_limits(self):
        old_raw = API.read(FOLDER / 'read_postfork_fc5e.py')
        new_raw = API.read(FOLDER / 'read_postfork_7dffa867.py')
        expected = old_raw.decode().replace('fc5e', '7dffa867').replace('FC5E', '7DFFA867')
        expected = expected.replace("'7dffa867_", "'compiler_7dffa867_")
        expected = expected.replace('api.derive(kind, original)',
                                    'api.derive(kind, original, compiler_profile=api.PROFILE_7D)')
        self.assertEqual(new_raw, expected.encode())
        self.assertEqual(READER.PROGRAMS, OLD_READER.PROGRAMS)
        self.assertEqual([row[2] for row in READER.PROGRAMS], [12, 32, 9, 9])
        old_entry = API.read(FOLDER / 'qualify_postfork_fc5e.py').decode()
        expected_entry = old_entry.replace('fc5e8e05', '7dffa867').replace('fc5e', '7dffa867')
        expected_entry = expected_entry.replace('FC5E', '7DFFA867')
        expected_entry = expected_entry.replace("'7dffa867_", "'compiler_7dffa867_")
        self.assertEqual(API.read(FOLDER / 'qualify_postfork_7dffa867.py'), expected_entry.encode())
        self.assertEqual(API.ORIGINAL_LIMIT_SECONDS, 300)

    def test_selected_loader_uses_actual_new_root_and_distinct_programs(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = OLD_TESTS.source_only_provider(directory)
            provider.compiler_profile = API.PROFILE_7D
            root = provider.load('qualify_root.py', 'actual_7d_root')
            self.assertEqual(root.HEPTA_COMMIT, API.COMMIT_7D)
            self.assertEqual(root.HEPTA_TREE, API.TREE_7D)
            self.assertNotEqual(Path(root.__file__), FOLDER / 'qualify_root.py')
            self.assertEqual(Path(root.__provider_source_path__), FOLDER / 'qualify_root.py')
            row = provider.programs[-1]
            READER.verify_program(API, 'qualify_root.py', provider.originals['qualify_root.py'],
                                  API.read(Path(root.__file__)), row['relation'])

    def test_selection_records_preserve_complete_preceding_binding(self):
        raw = API.read(RUNTIME / 'native/runtime_mcp_sources.json')
        value = json.loads(raw)
        self.assertEqual(API.pin(API.capture_binding_predecessor(raw)), API.CAPTURE_PRIOR_BINDING)
        self.assertEqual(API.pin(API.binding_predecessor(raw)), API.PRIOR_BINDING)
        for name in API.SELECTION_ADDITIONS:
            self.assertEqual(value['sources'][name], API.pin(API.read(RUNTIME / name)))
            missing = copy.deepcopy(value)
            del missing['sources'][name]
            with self.assertRaises(ValueError):
                API.binding_predecessor(API.encode(missing))
            changed = copy.deepcopy(value)
            changed['sources'][name]['sha256'] = '0' * 64
            with self.assertRaises(ValueError):
                API.binding_predecessor(API.encode(changed))


if __name__ == '__main__':
    unittest.main()

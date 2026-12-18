# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source controls for ordinary public build selection and B3/G3 ownership.

Controlled member bytes exercise admission and reporting at the entry boundary.
They are not native compiler, full graph, packaging, or execution qualification.
The compiler's original producer controls run in test_hia_current_public_g3.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_current_member_compiler as current
import public_nine_build as public


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


class CurrentEntrySelectionControls(unittest.TestCase):
    def args(self, *extra):
        parser = argparse.ArgumentParser()
        public.add_current_compiler_arguments(parser)
        args = parser.parse_args(['--current-public-compiler',
            '--expected-runtime-commit', 'a' * 40, '--expected-runtime-tree', 'b' * 40,
            '--expected-hepta-commit', 'c' * 40, '--expected-hepta-tree', 'd' * 40,
            '--service-compiler-profile', 'native/current_compiler_v2.json', *extra])
        args.service_hepta = Path('/selected/hepta')
        args.service_cold = Path('/selected/cold.json')
        return args

    def test_both_original_g3_directories_reach_the_selected_owner(self):
        args = self.args('--service-g3-baseline', '/selected/baseline',
                         '--service-g3-generations', '/selected/generations')
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(current, 'CurrentPublicCompiler') as constructor:
            output = Path(temporary) / 'build'
            result = public.current_compiler_from_arguments(args, ROOT, output)
            self.assertIs(result, constructor.return_value)
            constructor.assert_called_once_with(ROOT, args.service_hepta, args.service_cold,
                output / 'current-public-compiler', compiler_profile=args.service_compiler_profile,
                expected_runtime_commit='a' * 40, expected_runtime_tree='b' * 40,
                expected_hepta_commit='c' * 40, expected_hepta_tree='d' * 40,
                g3_baseline=Path('/selected/baseline'), g3_generations=Path('/selected/generations'))

    def test_partial_lineage_refuses_before_creating_output_or_owner(self):
        for option in ('--service-g3-baseline', '--service-g3-generations'):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as temporary, \
                    mock.patch.object(current, 'CurrentPublicCompiler') as constructor:
                output = Path(temporary) / 'unused'
                with self.assertRaisesRegex(ValueError, 'both original'):
                    public.current_compiler_from_arguments(self.args(option, '/selected/record'), ROOT, output)
                self.assertFalse(output.exists())
                constructor.assert_not_called()

    def test_service_only_g3_selection_does_not_change_public_owner(self):
        args = self.args('--service-g3-baseline', '/selected/baseline',
                         '--service-g3-generations', '/selected/generations')
        args.current_public_compiler = False
        for name in ('expected_runtime_commit', 'expected_runtime_tree',
                     'expected_hepta_commit', 'expected_hepta_tree'):
            setattr(args, name, None)
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(current, 'CurrentPublicCompiler') as constructor:
            output = Path(temporary) / 'unused'
            self.assertIsNone(public.current_compiler_from_arguments(args, ROOT, output))
            self.assertFalse(output.exists())
            constructor.assert_not_called()


class CurrentMemberEntryControls(unittest.TestCase):
    def fixture(self, temporary):
        root = Path(temporary) / 'runtime'
        folder = Path(temporary) / 'build/member'
        source = b'controlled source bytes; no native qualification\n'
        image = b'controlled image bytes; never executed'
        put(root / 'native/example.hepta', source)
        put(folder / 'member.hepta', source)
        put(folder / 'module.image.bin', image)
        data = {'schema': 'hepta.runtime.native-module.v2', 'source': 'member.hepta',
            'source_sha256': sha(source), 'image': 'module.image.bin', 'image_sha256': sha(image),
            'compiler_commit': 'c' * 40, 'compiler_custody_sha256': 'e' * 64,
            'buffer_profile': 'history.v1', 'standalone': None,
            'producer_path': 'current-g3-controlled-source-test',
            'producer_receipts': {'compilation': {'path': '/controlled/report.json',
                                                'bytes': 10, 'sha256': 'f' * 64}}}
        manifest = put(folder / 'manifest.json', json.dumps(data).encode())
        owner = object.__new__(current.CurrentPublicCompiler)
        owner._v2 = True
        owner.identity = {'commit': 'c' * 40}
        owner.admit_member = mock.Mock(return_value=copy.deepcopy(data))
        return root, owner, manifest, data

    def test_current_member_requires_the_original_producer_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, owner, manifest, data = self.fixture(temporary)
            row, image = public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)
            owner.admit_member.assert_called_once_with(manifest)
            self.assertEqual(image, manifest.parent / 'module.image.bin')
            self.assertEqual(row['manifest_sha256'], sha(manifest.read_bytes()))
            for name in ('compiler_custody_sha256', 'producer_path', 'producer_receipts'):
                self.assertEqual(row[name], data[name])
            self.assertNotIn('compiler_image_sha256', row)
            self.assertNotIn('compiler_sha256', row)

    def test_unregistered_or_changed_producer_refusal_is_not_caught(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, owner, manifest, _ = self.fixture(temporary)
            owner.admit_member.side_effect = ValueError('original producer directory changed')
            with self.assertRaisesRegex(ValueError, 'original producer directory changed'):
                public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)
            owner.admit_member.assert_called_once_with(manifest)

    def test_changed_metadata_cannot_reuse_a_previous_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, owner, manifest, data = self.fixture(temporary)
            data['producer_path'] = 'another-producer'
            manifest.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'ownership differs'):
                public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)

    def test_ordinary_public_source_image_and_profile_checks_remain_required(self):
        changes = [('schema', 'hepta.runtime.native-module.v1'), ('compiler_commit', '0' * 40),
                   ('buffer_profile', 'standard'), ('standalone', True), ('compiler_sha256', '1' * 64)]
        for key, value in changes:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temporary:
                root, owner, manifest, data = self.fixture(temporary)
                data[key] = value
                manifest.write_text(json.dumps(data))
                owner.admit_member.return_value = copy.deepcopy(data)
                with self.assertRaises(ValueError):
                    public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)
        for role in ('source', 'image', 'runtime-source'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as temporary:
                root, owner, manifest, data = self.fixture(temporary)
                path = (root / 'native/example.hepta' if role == 'runtime-source' else
                        manifest.parent / data[role])
                path.write_bytes(b'different bound bytes')
                with self.assertRaisesRegex(ValueError, 'actual public member differs'):
                    public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)

    def test_legacy_member_still_requires_its_exact_single_compiler(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _, manifest, data = self.fixture(temporary)
            data['schema'] = 'hepta.runtime.native-module.v1'
            data['compiler_sha256'] = 'a' * 64
            manifest.write_text(json.dumps(data))
            owner = types.SimpleNamespace(identity={'commit': 'c' * 40}, compiler_sha256='a' * 64)
            row, _ = public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)
            self.assertNotIn('producer_receipts', row)
            self.assertNotIn('compiler_custody_sha256', row)
            owner.compiler_sha256 = 'b' * 64
            with self.assertRaisesRegex(ValueError, 'actual public member differs'):
                public.checked_member(owner, root, 'member', 'example', 'history.v1', manifest)


class CurrentCompilerReportControls(unittest.TestCase):
    def fixture(self):
        descriptor = {'schema': 'hepta.runtime.current-service-compiler-bootstrap.v2',
            'record': '/actual/compiler/COMPILER_CUSTODY.json',
            'pin': {'bytes': 4567, 'sha256': 'e' * 64}}
        owner = object.__new__(current.CurrentPublicCompiler)
        owner._v2 = True
        owner.identity = {'commit': 'c' * 40, 'tree': 'd' * 40, 'admission': dict(descriptor['pin']),
            'compiler_custody_sha256': 'e' * 64, 'mode': current.CURRENT_MODE}
        owner._core = types.SimpleNamespace(bootstrap=mock.Mock(return_value=copy.deepcopy(descriptor)))
        return owner, descriptor

    def test_final_report_retains_actual_custody_without_accessing_single_image_property(self):
        owner, descriptor = self.fixture()
        row = public.compiler_report(owner, descriptor)
        self.assertEqual(row, {'compiler_commit': 'c' * 40, 'compiler_tree': 'd' * 40,
            'compiler_mode': current.CURRENT_MODE, 'compiler_custody': descriptor,
            'compiler_custody_sha256': 'e' * 64})
        owner._core.bootstrap.assert_called_once_with()

    def test_final_report_rechecks_the_actual_owner_and_propagates_refusal(self):
        owner, descriptor = self.fixture()
        owner._core.bootstrap.side_effect = ValueError('live source custody changed')
        with self.assertRaisesRegex(ValueError, 'live source custody changed'):
            public.compiler_report(owner, descriptor)

    def test_replaced_bootstrap_and_foreign_owner_cannot_be_reported(self):
        owner, descriptor = self.fixture()
        previous = copy.deepcopy(descriptor)
        previous['pin']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'custody differs'):
            public.compiler_report(owner, previous)
        for key, value in [('admission', {'bytes': 1, 'sha256': 'e' * 64}),
                           ('compiler_custody_sha256', '0' * 64), ('mode', 'single-b3')]:
            with self.subTest(key=key):
                owner, descriptor = self.fixture()
                owner.identity[key] = value
                with self.assertRaisesRegex(ValueError, 'custody differs'):
                    public.compiler_report(owner, descriptor)

    def test_legacy_final_report_keeps_its_exact_existing_shape(self):
        owner = types.SimpleNamespace(identity={'commit': 'c' * 40}, compiler_sha256='a' * 64)
        self.assertEqual(public.compiler_report(owner, Path('/legacy/B3.image.bin')),
            {'compiler_commit': 'c' * 40, 'compiler_image_sha256': 'a' * 64})


if __name__ == '__main__':
    unittest.main()

# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real source/Git/whole-AST controls with explicitly synthetic native products."""
from __future__ import annotations
import ast
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'authoring/public_hia_service_current')]
import public_current_member_compiler as current

SELF = 'authoring/current_authority_g3/authority_sources.py'
INPUTS = 'authoring/current_authority_g3/RETAINED_INPUTS.json'
PROFILE = 'native/caller_owner_export_profile.json'
DERIVER = 'authoring/current_authority/qualify_packing.py'


class AuthoritySourceControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='hia-authority-source-control-')
        self.addCleanup(temporary.cleanup)
        self.area = Path(temporary.name).resolve()
        self.runtime = self.area / 'runtime'; self.runtime.mkdir()
        self.profile = json.loads((ROOT / PROFILE).read_bytes())
        contract = json.loads((ROOT / INPUTS).read_bytes())
        selected = {SELF, INPUTS, PROFILE, DERIVER}
        selected.update(name for name in contract['source_files']
            if name.endswith(('/scope_entropy_fixture.hepta', '/scope_hex_transport.hepta',
                              '/authority_loader_probe_packer.hepta',
                              '/caller_owner_export_packer.hepta', '/caller_owner_export_profile.json')))
        selected.update(row['source'] for row in self.profile['members'])
        for name in selected:
            path = self.runtime / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes()); path.chmod(0o644)
        def git(*args):
            return subprocess.check_output(['git', '-C', str(self.runtime), *args], stderr=subprocess.PIPE).decode().strip()
        git('init', '-q'); git('add', '.')
        git('-c', 'user.name=Source Control', '-c', 'user.email=source-control@example.invalid', 'commit', '-qm', 'fixture')
        self.owner = object.__new__(current.CurrentPublicCompiler)
        self.owner._v2 = True
        self.owner.runtime = self.runtime
        self.owner.hepta = self.area / 'hepta'
        self.owner._core = types.SimpleNamespace(area=self.area / 'compiler')
        self.owner.public_root = self.area / 'public'; self.owner.public_root.mkdir()
        self.owner.runtime_tuple = {'commit': git('rev-parse', 'HEAD'), 'tree': git('rev-parse', 'HEAD^{tree}')}
        self.owner.identity = {'commit': '1' * 40, 'tree': '2' * 40}
        self.owner.binding = {'sources': {name: current.pin((self.runtime / name).read_bytes()) for name in selected}}
        self.owner._recheck = mock.Mock()
        self.owner.bootstrap = mock.Mock(return_value={'schema': 'synthetic-source-control',
            'record': str(self.area / 'custody.json'), 'pin': current.pin(b'synthetic custody')})
        self.owner.manifests = {}; self.metadata = {}
        self.owner.admit_member = mock.Mock(side_effect=lambda p: self.metadata[str(p)])
        self.owner.admit_members = mock.Mock(side_effect=lambda paths: tuple(self.metadata[str(p)] for p in paths))
        self.owner._compile_admitted = mock.Mock(side_effect=self.compile_fixture)
        self.owner.open_module = mock.Mock(side_effect=lambda p: mock.MagicMock())
        self.sources = self.owner.authority_sources(self.area / 'derived')

    def compile_fixture(self, name, path, source, profile):
        self.assertEqual(path.read_bytes(), source)
        target = self.owner.public_root / name; target.mkdir()
        manifest = target / 'current-public.manifest.json'
        manifest.write_bytes(b'{"synthetic_native_product":true}\n')
        image = b'synthetic image ' + name.encode()
        source_pin = current.pin(source)
        self.metadata[str(manifest)] = {'source_sha256': source_pin['sha256'],
            'image_sha256': current.pin(image)['sha256'], 'buffer_profile': profile}
        self.owner.manifests[str(manifest)] = {
            'schema': 'hepta.runtime.current-public-member.v2', 'source': source_pin,
            'image': current.pin(image), 'buffer_profile': profile,
            'complete_original_producer_directory_preserved': True,
            'public_manifest': {'path': str(manifest), **current.pin(manifest.read_bytes())},
            'original_native_manifest': {'path': 'synthetic', **current.pin(b'original')},
            'original_build_receipt': current.pin(b'synthetic receipt'),
            'original_build_receipt_path': 'synthetic/build.json'}
        return manifest

    def nine(self):
        return [self.compile_fixture('nine-' + str(row['id']), self.runtime / row['source'],
                    (self.runtime / row['source']).read_bytes(), 'standard') for row in self.profile['members']]

    def test_all_four_fixed_fixtures_keep_original_source_and_registered_opener(self):
        for role in ('serial-entropy', 'cache-entropy', 'cache-hex', 'os-loader-probe'):
            manifest, proof = self.sources.fixture(role)
            self.assertIs(proof['source_relation']['whole_original_source_bytes_exact'], True)
            self.assertIs(proof['original_producer_directory_unchanged'], True)
            self.assertIs(proof['native_target_executed'], False)
            with self.sources.open(manifest):
                pass
        self.assertEqual(self.owner._compile_admitted.call_count, 4)

    def test_unlisted_fixture_and_arbitrary_public_path_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'fixture role'):
            self.sources.fixture('../caller-controlled.hepta')
        path = self.area / 'caller-controlled.hepta'; path.write_bytes(b'not admitted')
        with self.assertRaisesRegex(ValueError, 'outside Runtime'):
            current.CurrentPublicCompiler.compile(self.owner, 'arbitrary', path)
        self.owner._compile_admitted.assert_not_called()

    def test_full_153_context_packer_keeps_all_original_capabilities(self):
        manifests = self.nine()
        profile = self.sources.candidate(manifests)
        self.assertNotIn('compiler_sha256', profile)
        self.assertEqual(profile['compiler_custody'], self.owner.bootstrap())
        packed, proof, path, relation, same = self.sources.packer(manifests)
        self.assertEqual(profile, same)
        self.assertEqual(len(relation['identity_constants']), 153)
        self.assertIs(relation['whole_original_ast_inverse_exact'], True)
        self.assertIs(relation['mechanical_elf_adapter_unchanged'], True)
        self.assertEqual(proof['source'], current.pin(path.read_bytes()))
        with self.sources.open(packed):
            pass

    def test_changed_nine_image_source_order_refuses_before_packer_compile(self):
        manifests = self.nine()
        with self.assertRaisesRegex(ValueError, 'image order'):
            self.sources.packer(list(reversed(manifests)))
        self.owner._compile_admitted.assert_not_called()

    def test_missing_or_duplicate_nine_image_refuses(self):
        manifests = self.nine()
        for selected in (manifests[:8], manifests[:8] + [manifests[0]]):
            with self.assertRaisesRegex(ValueError, 'exact nine'):
                self.sources.candidate(selected)

    def test_actual_image_source_and_capacity_metadata_must_match(self):
        manifests = self.nine()
        self.owner.manifests[str(manifests[0])]['buffer_profile'] = 'history.v1'
        with self.assertRaisesRegex(ValueError, 'source or capacity'):
            self.sources.candidate(manifests)

    def test_late_original_or_generated_source_drift_refuses_at_boundary(self):
        manifest, _ = self.sources.fixture('serial-entropy')
        proof = self.sources.products[str(manifest)]['proof']
        (self.runtime / proof['source_relation']['original_path']).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'source or output changed'):
            self.sources.recheck()

    def test_packer_generated_source_is_retained_after_public_registration(self):
        manifest, _, path, _, _ = self.sources.packer(self.nine())
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'source or output changed'):
            with self.sources.open(manifest):
                pass

    def test_v1_and_unbound_registry_source_are_rejected_before_execution(self):
        self.owner._v2 = False
        with self.assertRaisesRegex(ValueError, 'actual v2'):
            self.owner.authority_sources(self.area / 'unused')
        self.owner._v2 = True
        marker = self.area / 'unbound-executed'
        (self.runtime / SELF).write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
        with self.assertRaisesRegex(ValueError, 'registry source is not bound'):
            self.owner.authority_sources(self.area / 'unused')
        self.assertFalse(marker.exists())

    def test_cached_registry_substitute_is_not_used(self):
        substitute = types.ModuleType('_captured_current_authority_sources')
        substitute.AuthoritySources = mock.Mock(side_effect=AssertionError('cached code executed'))
        with mock.patch.dict(sys.modules, {substitute.__name__: substitute}):
            value = self.owner.authority_sources(self.area / 'independent')
            self.assertIs(sys.modules[substitute.__name__], substitute)
        substitute.AuthoritySources.assert_not_called()
        value.recheck()

    def test_output_cannot_enter_original_or_public_producer_directories(self):
        for path in (self.runtime / 'new-output', self.owner.public_root / 'new-output'):
            with self.assertRaisesRegex(ValueError, 'independent authority source output'):
                self.owner.authority_sources(path)
            self.assertFalse(path.exists())

    def test_fixed_source_full_git_blob_is_checked_after_runtime_binding(self):
        name = 'tests/hia_native/public_authority_ci/owner-reference/tests/hia_native/scope_entropy_fixture.hepta'
        path = self.runtime / name
        path.write_bytes(path.read_bytes() + b'\n')
        self.owner.binding['sources'][name] = current.pin(path.read_bytes())
        with self.assertRaisesRegex(ValueError, 'differs from actual Git'):
            self.owner.authority_sources(self.area / 'independent')


if __name__ == '__main__':
    unittest.main()

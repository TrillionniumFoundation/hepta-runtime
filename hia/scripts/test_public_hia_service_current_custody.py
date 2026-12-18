#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Receipt-boundary controls; these fixtures do not assert native execution."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import public_hia_service_external as service


class CurrentServiceCustodyTests(unittest.TestCase):
    def setUp(self):
        self.storage = tempfile.TemporaryDirectory(prefix='hia-current-custody-')
        self.addCleanup(self.storage.cleanup)
        self.root = Path(self.storage.name)
        self.source, self.image = b'receipt-source-fixture\n', b'\xc3'
        self.build = SimpleNamespace(identity={'commit': 'a' * 40, 'tree': 'b' * 40},
            sources={'tools/source.py': {'bytes': 3, 'sha256': 'c' * 64,
                                       'mode': '100644', 'git_blob': 'd' * 40}},
            _recheck=mock.Mock())
        self.custody = {
            'schema': 'hepta.runtime.current-service-compiler-custody.v2',
            'mode': 'cold-b3-and-recursive-bool-g3.v1',
            'source_identity': self.build.identity, 'source_manifest': self.build.sources,
            'owners': {name: {'fixture': name} for name in ('graph', 'frontend', 'object', 'linker')},
            **{name: {'fixture': name} for name in ('cold_compiler', 'baseline', 'generations', 'slot_packer')},
        }
        self.descriptor = self.write_custody(self.custody)
        self.build.bootstrap = mock.Mock(return_value=self.descriptor)
        self.compiler = service.admit_compiler_bootstrap(self.build, service.CURRENT_PROFILE)
        self.records = {}
        for name in ('compilation', 'projection', 'bridge'):
            path = self.root / (name + '.json')
            raw = json.dumps({'fixture': name}).encode()
            path.write_bytes(raw)
            self.records[name] = {'path': str(path), **service.pin(raw)}
        self.receipt = {
            'schema': 'hepta.runtime.native-module.v2',
            'source_sha256': service.pin(self.source)['sha256'],
            'image_sha256': service.pin(self.image)['sha256'], 'standalone': None,
            'compiler_custody': copy.deepcopy(self.descriptor),
            'compiler_custody_sha256': self.descriptor['pin']['sha256'],
            'compiler_commit': self.build.identity['commit'],
            'abi': 'hepta.runtime.borrowed-bytes.linux-x86_64.v1', 'target': 'linux-x86_64',
            'entry_offset': 0, 'buffer_profile': 'history.v1',
            'input_capacity': 128 << 20, 'output_capacity': 128 << 20,
            'workspace_capacity': 256 << 20, 'producer_path': 'recursive-bool-g3',
            'producer_receipts': self.records,
        }

    def write_custody(self, value):
        path = self.root / 'COMPILER_CUSTODY.json'
        raw = (json.dumps(value, sort_keys=True) + '\n').encode()
        path.write_bytes(raw)
        return {'schema': 'hepta.runtime.current-service-compiler-bootstrap.v2',
                'record': str(path), 'pin': service.pin(raw)}

    def admit(self, receipt=None):
        return service.admit_component_receipt(self.receipt if receipt is None else receipt,
            self.source, self.image, self.compiler, service.CURRENT_PROFILE, self.build)

    def test_both_explicit_producer_receipt_domains(self):
        self.assertEqual(self.admit()['producer_path'], 'recursive-bool-g3')
        row = copy.deepcopy(self.receipt)
        row['producer_path'] = 'cold-b3'
        row['producer_receipts'] = {'compilation': self.records['compilation']}
        self.assertEqual(self.admit(row)['producer_path'], 'cold-b3')

    def test_current_profile_refuses_a_single_b3_executable(self):
        self.build.bootstrap.return_value = self.root / 'compiler.bin'
        with self.assertRaisesRegex(ValueError, 'explicit compiler custody'):
            service.admit_compiler_bootstrap(self.build, service.CURRENT_PROFILE)

    def test_other_source_or_missing_owner_cannot_be_relabelled_by_rehashing(self):
        for change in ('source_identity', 'source_manifest', 'owners', 'slot_packer'):
            value = copy.deepcopy(self.custody)
            if change == 'source_identity':
                value[change]['commit'] = '0' * 40
            elif change == 'owners':
                del value[change]['object']
            else:
                value[change] = {}
            with self.subTest(change=change):
                self.build.bootstrap.return_value = self.write_custody(value)
                with self.assertRaises(ValueError):
                    service.admit_compiler_bootstrap(self.build, service.CURRENT_PROFILE)

    def test_every_g3_producer_record_is_required(self):
        for key in self.records:
            row = copy.deepcopy(self.receipt)
            del row['producer_receipts'][key]
            with self.subTest(missing=key), self.assertRaisesRegex(ValueError, 'receipt domain'):
                self.admit(row)

    def test_changed_record_and_symlink_alias_are_refused(self):
        record = self.records['bridge']
        path = Path(record['path'])
        original = path.read_bytes()
        path.write_bytes(original + b' ')
        with self.assertRaisesRegex(ValueError, 'actual producer record differs'):
            self.admit()
        path.write_bytes(original)
        alias = self.root / 'bridge-alias.json'
        alias.symlink_to(path)
        row = copy.deepcopy(self.receipt)
        row['producer_receipts']['bridge']['path'] = str(alias)
        with self.assertRaisesRegex(ValueError, 'not canonical'):
            self.admit(row)

    def test_duplicate_members_in_bound_json_are_refused(self):
        path = Path(self.records['projection']['path'])
        raw = b'{"native":true,"native":false}'
        path.write_bytes(raw)
        row = copy.deepcopy(self.receipt)
        row['producer_receipts']['projection'] = {'path': str(path), **service.pin(raw)}
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.admit(row)

    def test_module_binding_and_abi_cannot_drift(self):
        changes = {'source_sha256': '0' * 64, 'image_sha256': '0' * 64,
            'compiler_commit': '0' * 40, 'compiler_custody_sha256': '0' * 64,
            'compiler_sha256': '0' * 64, 'entry_offset': True,
            'workspace_capacity': 1 << 30, 'standalone': 'linux-x86_64',
            'producer_path': 'automatic-fallback', 'buffer_profile': 'larger'}
        for key, value in changes.items():
            row = copy.deepcopy(self.receipt)
            row[key] = value
            with self.subTest(changed=key), self.assertRaises(ValueError):
                self.admit(row)

    def test_original_profile_still_binds_the_actual_b3_image(self):
        path = self.root / 'original-b3.bin'
        path.write_bytes(b'original-b3-fixture')
        build = SimpleNamespace(bootstrap=mock.Mock(return_value=path), _recheck=mock.Mock(),
                                compiler_sha256=service.pin(path.read_bytes())['sha256'])
        compiler = service.admit_compiler_bootstrap(build, None)
        row = {'source_sha256': service.pin(self.source)['sha256'],
               'image_sha256': service.pin(self.image)['sha256'], 'standalone': None,
               'compiler_sha256': build.compiler_sha256}
        self.assertEqual(service.admit_component_receipt(row, self.source, self.image,
                                                       compiler, None, build), {})
        service.recheck_compiler_bootstrap(build, compiler, None)
        build._recheck.assert_called_once()
        path.write_bytes(b'different-b3-fixture')
        with self.assertRaisesRegex(ValueError, 'original compiler changed'):
            service.recheck_compiler_bootstrap(build, compiler, None)

    def test_custody_is_copied_and_rechecked_at_completion(self):
        self.descriptor['pin']['sha256'] = '0' * 64
        self.assertNotEqual(self.compiler['descriptor'], self.descriptor)
        with self.assertRaisesRegex(ValueError, 'custody changed'):
            service.recheck_compiler_bootstrap(self.build, self.compiler, service.CURRENT_PROFILE)
        self.build._recheck.assert_not_called()


if __name__ == '__main__':
    unittest.main()

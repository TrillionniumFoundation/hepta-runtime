#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pure file/data controls; no native image, compiler, process or network gate."""
from pathlib import Path
import ast
import hashlib
import importlib.util
import json
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
COMPOSITION_SHA='e18b6953198744ad68c14daa9bec7bc544851bb2b716fe723e2360d8d2d98716'

def load(name):
    path=ROOT/'scripts'/name
    spec=importlib.util.spec_from_file_location(name.removesuffix('.py'),path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

pack=load('prepare_hia_process_page_artifacts.py')
sync=load('sync_hia_process_page_sources.py')

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def composition():
    raw=(ROOT/'hia/authoring/public_process_list_page_native_v1/SOURCE_COMPOSITION.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=COMPOSITION_SHA:raise ValueError('complete composition identity differs')
    return json.loads(raw)

def project(path,raw):
    row=next(row for row in composition()['changed_existing'] if row['path']==path)
    if pin(raw)!={key:row['after'][key] for key in ('bytes','sha256')}:raise ValueError('complete current postimage differs')
    text=raw.decode()
    for change in reversed(row['replacements']):
        if text.count(change['after'])!=1:raise ValueError('inverse hunk not unique')
        text=text.replace(change['after'],change['before'])
    if pin(text.encode())!={key:row['before'][key] for key in ('bytes','sha256')}:raise ValueError('complete predecessor differs')
    return text.encode()

class ProcessPageSourceControls(unittest.TestCase):
    def test_all_four_existing_production_images_restore_complete_666_sources(self):
        data=composition();self.assertEqual(len(data['changed_existing']),4)
        for row in data['changed_existing']:project(row['path'],(ROOT/row['path']).read_bytes())

    def test_all_new_implementation_and_package_bytes_match_reviewed_composition(self):
        for path,expected in composition()['new_source_pins'].items():
            self.assertEqual(pin((ROOT/path).read_bytes()),expected,path)

    def test_lease_budget_rejection_cannot_be_deleted_or_changed(self):
        path='src/mcp/runtime/jobs_inventory_cache.rs';raw=(ROOT/path).read_bytes()
        for token in (b'budget.check()?;',b'*lease = renewed;',b'self.invalidated.store(true, Ordering::Release);'):
            self.assertIn(token,raw)
            with self.assertRaisesRegex(ValueError,'postimage'):project(path,raw.replace(token,b'',1))

    def test_two_render_sites_and_pending_consumption_cannot_be_moved(self):
        path='src/mcp/runtime/jobs_inventory_cache.rs';raw=(ROOT/path).read_bytes()
        old=project(path,raw)
        for name in (b'fn prepare_validation_page(',b'fn request_at(',b'fn render('):
            start=old.index(name);end=old.find(b'\nfn ',start+1)
            body=old[start:end if end!=-1 else len(old)]
            self.assertIn(body,raw)
        current=(ROOT/'src/mcp/runtime/jobs_inventory_pending.rs').read_bytes()
        self.assertEqual(pin(current),composition()['unchanged_pending_pin'])

    def test_original_reference_error_texts_cannot_be_weakened(self):
        path='src/mcp/runtime/jobs_inventory_cache.rs';raw=(ROOT/path).read_bytes()
        for text in (b'invalid inventory step',b'inventory cursor unavailable',b'one durable job identity exceeds the inventory page budget'):
            with self.assertRaisesRegex(ValueError,'postimage'):project(path,raw.replace(text,b'accepted',1))

    def test_old_build_profile_order_is_wholly_preserved(self):
        old=project('build.rs',(ROOT/'build.rs').read_bytes())
        names=[b'HEPTA_HIA_USAGE_PROFILE',b'HEPTA_HIA_REQUEST_HISTORY_PROFILE',b'HEPTA_HIA_AUDIT_CODEC_PROFILE',b'HEPTA_HIA_ARCHIVE_CODEC_PROFILE',b'HEPTA_HIA_PENDING_VIEW_PROFILE',b'HEPTA_HIA_BUILD_CONTRACT_PROFILE']
        positions=[old.index(name) for name in names];self.assertEqual(positions,sorted(positions))

    def test_canonical_package_sources_are_complete_and_exact(self):
        self.assertEqual(sync.run(ROOT,False),3)
        records={};sources=pack.source_inputs(ROOT,records)
        self.assertEqual(set(sources),{'cursor','render','wire'});self.assertEqual(len(records),6)

    def test_canonical_mutation_is_rejected_before_any_package_write(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);directory=root/'hia/native';directory.mkdir(parents=True)
            for role in sync.SOURCES:
                leaf='process_list_page_'+role+'_v1.hepta'
                (directory/leaf).write_bytes((ROOT/'hia/native'/leaf).read_bytes())
            path=directory/'process_list_page_render_v1.hepta';path.write_bytes(path.read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError,'canonical'):sync.run(root,True)
            self.assertFalse((root/'src').exists())

    def test_packaged_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            for role in sync.SOURCES:
                leaf='process_list_page_'+role+'_v1.hepta'
                for part in ('hia/native','src/mcp/runtime/fixtures/hia_process_list_page_v1'):
                    path=root/part/leaf;path.parent.mkdir(parents=True,exist_ok=True)
                    path.write_bytes((ROOT/'hia/native'/leaf).read_bytes())
            path=root/'src/mcp/runtime/fixtures/hia_process_list_page_v1/process_list_page_wire_v1.hepta'
            path.write_bytes(path.read_bytes()[:-1])
            with self.assertRaisesRegex(ValueError,'packaged'):pack.source_inputs(root,{})

    def test_numeric_count_admission_rejects_bool_float_and_missing(self):
        for value in (True,1.0,None,'1'):
            with self.assertRaises(ValueError):pack.integer({'count':value},'count',1)
        pack.integer({'count':1},'count',1)

    def test_byte_pin_count_admission_is_type_exact(self):
        raw=b'x';expected=pin(raw);pack.exact_pin(expected,raw,'fixture')
        for value in (True,1.0,None,'1'):
            with self.assertRaises(ValueError):pack.exact_pin({**expected,'bytes':value},raw,'fixture')

    def test_byte_pin_mismatch_is_rejected(self):
        with self.assertRaises(ValueError):pack.exact_pin(pin(b'first'),b'second','fixture')

    def test_artifact_output_cannot_overwrite_existing_directory(self):
        with tempfile.TemporaryDirectory() as name:
            with self.assertRaisesRegex(ValueError,'new private'):pack.prepare(ROOT,{},Path(name))

    def test_read_guard_retains_complete_bytes_and_physical_identity(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'data';value=bytes(range(256))*7;path.write_bytes(value)
            records={};self.assertEqual(pack.read(path,records),value)
            self.assertEqual(records[str(path)]['native9'],pack.identity(path.lstat()))

    def test_read_guard_rejects_symlink_without_following_it(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);target=root/'value';target.write_bytes(b'original')
            link=root/'alias';link.symlink_to(target)
            with self.assertRaisesRegex(ValueError,'regular'):pack.read(link,{})

    def test_artifact_preparer_has_no_process_network_or_native_loader(self):
        raw=(ROOT/'scripts/prepare_hia_process_page_artifacts.py').read_bytes()
        tree=ast.parse(raw)
        imports={alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node,ast.Import) for alias in node.names}
        imports|={node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node,ast.ImportFrom) and node.module}
        self.assertFalse(imports & {'subprocess','ctypes','mmap','socket','urllib','requests'})
        self.assertNotIn(b'exec(',raw);self.assertNotIn(b'eval(',raw)

if __name__=='__main__':unittest.main(verbosity=2)

"""Actual temporary Git source controls for the collector; zero native calls."""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest

path=Path(__file__).with_name('readonly_collect.py')
program=types.ModuleType('_collector_source_test');program.__file__=str(path)
exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),program.__dict__)


class CollectionSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'source';self.root.mkdir()
        subprocess.run(['/usr/bin/git','init','-q',str(self.root)],check=True)
        self.git('config','user.name','HIA fixture');self.git('config','user.email','fixture@example.invalid')
        (self.root/'empty').write_bytes(b'');(self.root/'full').write_bytes(b'full original source\n')
        (self.root/'tool').write_bytes(b'#!/bin/false\n');(self.root/'tool').chmod(0o755)
        for name in ('empty','full'): (self.root/name).chmod(0o644)
        self.git('add','--','empty','full','tool');self.git('commit','-qm','source fixture')
        self.identity={'commit':self.git('rev-parse','HEAD').decode().strip(),
                       'tree':self.git('rev-parse','HEAD^{tree}').decode().strip()}

    def git(self,*args):
        return subprocess.check_output(['/usr/bin/git','-C',str(self.root),*args])

    def capture(self,names=('empty','full','tool'),expected=None):
        return program.git_capture(self.root,expected or self.identity,set(names),Path.read_bytes)

    def test_complete_real_git_blobs_and_modes(self):
        result=self.capture()
        self.assertEqual(set(result['files']),{'empty','full','tool'})
        self.assertEqual(result['files']['tool']['mode'],'100755')
        self.assertEqual(result['files']['empty']['git_blob'],hashlib.sha1(b'blob 0\0').hexdigest())
        self.assertTrue(result['complete_live_git_source_checked_by_collector'])

    def test_assume_unchanged_does_not_hide_same_length_changed_source(self):
        self.git('update-index','--assume-unchanged','full')
        p=self.root/'full';p.write_bytes(p.read_bytes().replace(b'full',b'evil'))
        self.assertEqual(self.git('status','--porcelain=v1'),b'')
        with self.assertRaisesRegex(ValueError,'bytes or mode'):self.capture()

    def test_hidden_wrong_physical_read_mode_is_rejected(self):
        (self.root/'full').chmod(0o600)
        with self.assertRaisesRegex(ValueError,'bytes or mode'):self.capture()

    def test_omitted_original_git_member_rejected(self):
        with self.assertRaisesRegex(ValueError,'Git domain'):self.capture(('empty','missing'))

    def test_different_tree_is_rejected_before_read(self):
        with self.assertRaisesRegex(ValueError,'identity or clean'):
            program.git_capture(self.root,{**self.identity,'tree':'0'*40},{'full'},
                lambda p:self.fail('wrong tree reached physical bytes'))

    def test_noncanonical_names_rejected_before_git(self):
        with self.assertRaisesRegex(ValueError,'before Git'):self.capture(('../full',))

    def test_duplicate_product_preserves_exact_original_record(self):
        row={'path':'/actual/product/manifest.json','bytes':1,'sha256':'1'*64}
        result=program.registered_products({'one':{'original_native_manifest':row},'two':[{'original_native_manifest':dict(row)}]})
        self.assertEqual(result,{row['path']:row})

    def test_conflicting_duplicate_product_is_rejected(self):
        row={'path':'/actual/product/manifest.json','bytes':1,'sha256':'1'*64}
        with self.assertRaisesRegex(ValueError,'inconsistent repeated'):
            program.registered_products([{'original_native_manifest':row},{'original_native_manifest':{**row,'bytes':2}}])

    def test_incomplete_original_product_record_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'complete original manifest'):
            program.registered_products({'original_native_manifest':{'path':'/not-a-complete-record'}})

    def reference(self):
        return {'schema':'hepta.runtime.current-authority-original-reference.v2',
            'status':'COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS', 'source_clean_after':True,
            'source':{'runtime_source':dict(self.identity),
                'input_profile_relation':{'current_runtime_source':dict(self.identity)}}}

    def test_reference_uses_its_complete_original_source_envelope(self):
        value=self.reference()
        self.assertNotIn('runtime_source',value)
        self.assertIs(program.phase_identity('reference',value,self.identity),value)

    def test_reference_cannot_borrow_a_top_level_identity(self):
        for field in ('runtime_source','input_profile_relation'):
            value=self.reference(); value['runtime_source']=dict(self.identity)
            if field=='runtime_source': value['source'][field]['tree']='f'*40
            else:value['source'][field]['current_runtime_source']['tree']='f'*40
            with self.assertRaisesRegex(ValueError,'reference'):
                program.phase_identity('reference',value,self.identity)

    def test_reference_failed_or_unclean_report_is_rejected(self):
        for key,value in (('error','actual failure'),('source_clean_after',False),('status','INCOMPLETE')):
            record=self.reference();record[key]=value
            with self.assertRaises(ValueError):program.phase_identity('reference',record,self.identity)

    def test_other_phase_uses_its_actual_top_level_identity(self):
        for name in ('serial','packing','os','clear','cache','controller'):
            record={'runtime_source':dict(self.identity)}
            self.assertIs(program.phase_identity(name,record,self.identity),record)
            record['runtime_source']['tree']='f'*40
            with self.assertRaisesRegex(ValueError,'Runtime'):program.phase_identity(name,record,self.identity)


if __name__=='__main__':unittest.main()

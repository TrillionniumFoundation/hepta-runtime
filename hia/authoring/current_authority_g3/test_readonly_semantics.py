"""Real source-preload lifecycle fixtures; zero business/native qualification."""
from __future__ import annotations
import ast
import concurrent.futures
import hashlib
import copy
import json
import re
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
SOURCE=Path(os.environ.get('HIA_READONLY_REFERENCE_SOURCE',str(HERE.parents[1])))

def load(name,path):
    value=types.ModuleType(name);value.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),value.__dict__)
    return value

program=load('_readonly_semantics_source_controls',HERE/'readonly_semantics.py')
capsule=load('_readonly_semantics_capsule_controls',HERE/'readonly_capsule.py')


class SemanticSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name).resolve()
        self.collector=capsule.Collector(self.base/'capture')
        for name in program.HELPERS:
            self.collector.add(HERE/name,'collector-source/'+name)
        prefix=program.REF+'/'+program.CASE+'/'
        names=[prefix+name for name in ('common.py','cases.py','custody.py','reader.py',
                                      'controls.py','verify_readonly.py','qualify.py')]
        names += [program.REF+'/scripts/'+name for name in
                  ('hia_native_owner_export_reference.py','hia_native_authority_layout.py')]
        names += [program.RET+'/scripts/hia_native_entropy_qualification.py']
        for name in names:self.collector.add(SOURCE/name,'runtime-source/'+name)
        self.core_sources={
            '__init__.py':b'"""Explicit synthetic import fixture; no Core qualification."""\n',
            'hia_agent_assembly.py':b'from .dependency import value\ndef _parse_assembly_document(raw): return (value,raw)\ndef render_assembly(raw): return raw\ndef import_opcode_template():\n    from ._module import _member\n    return _member\n',
            'dependency.py':b'value = 713\n'}
        for name,raw in self.core_sources.items():
            path=self.base/('core-source-'+name);path.write_bytes(raw)
            self.collector.add(path,'compiler-source/hepta/'+name)
        self.seal=self.collector.seal({'synthetic_source_preload_only':True})['source']['sha256']
        self.driver=None
        self.addCleanup(self.close)

    def close(self):
        if self.driver is not None and not self.driver.closed:
            try:self.driver.close()
            except ValueError:pass

    def open(self):
        self.driver=program.Driver(self.collector.root,self.seal)
        return self.driver

    def test_complete_actual_original_sources_preload_without_execution_authority(self):
        d=self.open()
        self.assertEqual(len(d.sources),16)
        self.assertEqual(set(d.reference_functions),{'lines','process','attributed','original_evidence'})
        self.assertEqual(set(d.qualification_functions),{'qualification'})
        self.assertEqual(tuple(d.original_reader.LIMITS[name] for name in
            ('native-replay','legacy-replay','kernel-replay','cargo-build','original-replay')),(60,60,60,300,60))
        d.recheck();d.close()
        self.assertNotIn('common',sys.modules);self.assertNotIn('reader',sys.modules)
        self.assertNotIn('hepta',sys.modules)

    def test_actual_complete_serial_qualifier_imports_under_original_guard(self):
        qualifier=SOURCE/'authoring/current_authority_g3/run_authority.py'
        raw=qualifier.read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),
            (16910,'ceb5f1e9bc210f14029733fd45c08946f688b5761ee58c38731e13603940d2c5'))
        program_path=HERE/'readonly_semantics.py'
        code=('import json,sys,types\n'+
              'p='+repr(str(program_path))+'\n'+
              'r='+repr(program_path.read_bytes())+'\n'+
              'n={"__name__":"_fresh_guard_import_reader","__file__":p}\n'+
              'exec(compile(r,p,"exec",dont_inherit=True),n)\n'+
              'd=n["Driver"]('+repr(str(self.collector.root))+','+repr(self.seal)+')\n'+
              'q='+repr(raw)+'\n'+
              'f='+repr(str(qualifier))+'\n'+
              'try:\n'+
              '    assert "traceback" in sys.modules\n'+
              '    def operation():\n'+
              '        scope={"__name__":"_actual_captured_serial_qualifier","__file__":f}\n'+
              '        exec(compile(q,f,"exec",dont_inherit=True),scope)\n'+
              '        assert callable(scope["derive"])\n'+
              '        return "complete-source-imported"\n'+
              '    result=d.guard.guarded(operation,roots=[d.root],foreign_path=d.root.parent/"foreign")\n'+
              '    assert result["before"]==result["after"] and result["reader_writes"]==0\n'+
              '    assert len(result["probes"])==11 and result["evidence"]=="complete-source-imported"\n'+
              '    print("COMPLETE_CAPTURED_IMPORT_GUARD_PASS 11")\n'+
              'finally:d.close()\n')
        result=subprocess.run([sys.executable,'-I','-B','-c',code],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        self.assertEqual(result.stdout,b'COMPLETE_CAPTURED_IMPORT_GUARD_PASS 11\n')
        self.assertEqual(result.stderr,b'')

    def test_captured_core_dependency_executes_only_fixed_full_bytes(self):
        d=self.open()
        self.assertEqual(d.assembly._parse_assembly_document(b'actual-input'),(713,b'actual-input'))
        for name,raw in self.core_sources.items():
            self.assertEqual(d.sources['compiler-source/hepta/'+name],raw)
        self.assertIs(sys.modules['hepta.hia_agent_assembly'],d.assembly)

    def test_unbound_core_body_refused_before_execution_and_names_released(self):
        path=self.collector.root/'compiler-source/hepta/dependency.py'
        path.write_bytes(b'raise RuntimeError("unbound Core body executed")\n')
        with self.assertRaisesRegex(ValueError,'fixed artifact inventory'):self.open()
        for name in ('hepta','hepta.hia_agent_assembly','hepta.dependency','common','reader'):
            self.assertNotIn(name,sys.modules)

    def test_existing_core_namespace_is_not_replaced_or_removed(self):
        previous=types.ModuleType('hepta');sys.modules['hepta']=previous
        try:
            with self.assertRaisesRegex(ValueError,'namespace is already owned'):self.open()
            self.assertIs(sys.modules['hepta'],previous)
        finally:sys.modules.pop('hepta',None)

    def test_native_helper_selection_is_refused_before_core_body(self):
        with mock.patch.dict(os.environ,{'HEPTA_HIA_JSON_PREFLIGHT_MANIFEST':'/not-a-profile'}):
            with self.assertRaisesRegex(ValueError,'cannot select a native helper'):self.open()
        self.assertNotIn('hepta',sys.modules)

    def test_core_module_cache_replacement_refused(self):
        d=self.open();original=sys.modules['hepta.hia_agent_assembly']
        sys.modules['hepta.hia_agent_assembly']=types.ModuleType('hepta.hia_agent_assembly')
        try:
            with self.assertRaisesRegex(ValueError,'reader module was replaced'):d.recheck()
        finally:sys.modules['hepta.hia_agent_assembly']=original

    def test_nonexistent_import_template_cannot_become_a_late_import(self):
        d=self.open();before=set(sys.modules)
        with self.assertRaisesRegex(ValueError,'not captured before the read-only guard'):
            d.assembly.import_opcode_template()
        self.assertEqual(set(sys.modules),before)
        d.recheck()

    def test_unowned_core_module_cache_entry_is_refused(self):
        d=self.open();sys.modules['hepta.unowned']=types.ModuleType('hepta.unowned')
        try:
            with self.assertRaisesRegex(ValueError,'unowned module'):d.recheck()
        finally:sys.modules.pop('hepta.unowned')

    def test_sealed_core_importer_cannot_be_removed_during_admission(self):
        d=self.open();position=sys.meta_path.index(d.core_finder);sys.meta_path.remove(d.core_finder)
        try:
            with self.assertRaisesRegex(ValueError,'importer was removed'):d.recheck()
        finally:sys.meta_path.insert(position,d.core_finder)

    def test_bound_helper_tampering_rejected_before_source_exec(self):
        path=self.collector.root/'collector-source/readonly_capsule.py'
        path.write_bytes(path.read_bytes()+b'\nraise RuntimeError("unbound helper executed")\n')
        with self.assertRaisesRegex(ValueError,'pinned offline helper'):self.open()
        self.assertNotIn('common',sys.modules)

    def test_unbound_original_source_rejected_before_its_body(self):
        path=self.collector.root/'runtime-source'/program.REF/program.CASE/'common.py'
        path.write_bytes(b'raise RuntimeError("unbound original body executed")\n')
        with self.assertRaisesRegex(ValueError,'fixed artifact inventory'):self.open()
        self.assertNotIn('common',sys.modules)

    def test_wrong_fixed_seal_rejected(self):
        with self.assertRaisesRegex(ValueError,'fixed source seal'):
            program.Driver(self.collector.root,'0'*64)

    def test_late_preload_failure_releases_only_owned_module_names(self):
        path=self.collector.root/'runtime-source'/program.REF/program.CASE/'qualify.py'
        path.write_bytes(b'raise RuntimeError("unbound qualification body executed")\n')
        with self.assertRaisesRegex(ValueError,'fixed artifact inventory'):self.open()
        for name in ('common','cases','custody','reader','controls','verify_readonly'):
            self.assertNotIn(name,sys.modules)

    def test_same_source_bytes_inode_replacement_refused_at_close(self):
        d=self.open();name=next(iter(d.sources));path=d.root/name
        replacement=self.base/'replacement';replacement.write_bytes(path.read_bytes())
        replacement.chmod(path.stat().st_mode&0o777);os.replace(replacement,path)
        with self.assertRaisesRegex(ValueError,'physical identity'):d.close()
        self.assertTrue(d.closed);self.assertNotIn('common',sys.modules)

    def test_same_length_executed_source_change_refused(self):
        d=self.open();path=d.root/next(iter(d.sources));raw=path.read_bytes()
        path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaisesRegex(ValueError,'actually executed source'):d.recheck()

    def test_closed_reader_refuses_before_path_access(self):
        d=self.open();d.close()
        class NoPath:
            def __fspath__(self):raise AssertionError('closed reader accessed a path')
        with self.assertRaisesRegex(ValueError,'closed'):
            d.read_capture(NoPath(),NoPath(),self.seal)

    def test_cross_thread_refuses_before_path_access(self):
        d=self.open()
        class NoPath:
            def __fspath__(self):raise AssertionError('cross-thread reader accessed a path')
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(d.read_capture,NoPath(),NoPath(),self.seal)
            with self.assertRaisesRegex(ValueError,'another thread'):future.result(timeout=3)

    def test_other_driver_context_cannot_supply_reads_or_directory(self):
        d=self.open();token=program.ACTIVE.set(types.SimpleNamespace(driver=object()))
        try:
            with self.assertRaisesRegex(ValueError,'another offline driver'):d.dispatch_read('/unused')
            with self.assertRaisesRegex(ValueError,'another offline driver'):d.dispatch_tree('/unused')
        finally:program.ACTIVE.reset(token)

    def test_active_semantic_context_cannot_be_reentered(self):
        d=self.open();token=program.ACTIVE.set(object())
        try:
            with self.assertRaisesRegex(ValueError,'active context'):
                d.read_capture(d.root,d.root/'source',self.seal)
        finally:program.ACTIVE.reset(token)

    def test_fixed_helper_preloader_is_usable_under_original_eleven_probe_guard(self):
        d=self.open();name=next(iter(d.sources))
        result=d.guard.guarded(lambda:program.pin(d.original_read(d.root/name)),
            roots=[d.root],foreign_path=self.base/'outside')
        self.assertEqual(len(result['probes']),11)
        self.assertEqual(result['before'],result['after'])
        self.assertEqual(result['evidence'],program.pin(d.sources[name]))

    def test_whole_original_function_inverse_refuses_unreviewed_body_change(self):
        raw=b'profile = 1\ndef semantic(x):\n    return x + 1\n'
        out,proof=program.derive(raw,[('profile = 1','profile = 2')],('semantic',))
        self.assertTrue(proof['whole_original_byte_inverse_exact'])
        self.assertEqual(out.replace(b'profile = 2',b'profile = 1'),raw)
        with self.assertRaisesRegex(ValueError,'semantic function'):
            program.derive(raw,[('return x + 1','return x + 2')],('semantic',))


class CanonicalDirectoryProjectionTests(unittest.TestCase):
    def setUp(self):
        self.raw=(HERE/'readonly_cold_producers.py').read_bytes()
        self.projected,self.proof=program.cold_directory_projection(self.raw)
        self.old=program.captured('_original_cold_directory',HERE/'readonly_cold_producers.py',self.raw)
        self.new=program.captured('_projected_cold_directory',HERE/'readonly_cold_producers.py',self.projected)
        self.names=['/','//','/a','/a/file','/a/deep/value','/ab/file','/a-b/file',
                    '//a','//a/file','//ab/file','/世界/目录/文件','/世界/目/文件',
                    '/white space/line\nname','/a/[literal]']

    def reader(self,module,names=None):
        reader=module.CapturedPaths.__new__(module.CapturedPaths)
        reader.view=types.SimpleNamespace(check=mock.Mock())
        reader.by_origin={name:['synthetic-copy'] for name in (self.names if names is None else names)}
        calls=[]
        def read(name):
            calls.append(str(name));return ('complete bytes for '+str(name)).encode()
        reader.read=read
        return reader,calls

    def compare(self,folder,names=None):
        old,old_calls=self.reader(self.old,names);new,new_calls=self.reader(self.new,names)
        try:expected=old.directory(folder)
        except ValueError as error:
            with self.assertRaisesRegex(ValueError,str(error)):new.directory(folder)
        else:self.assertEqual(new.directory(folder),expected)
        self.assertEqual(new_calls,old_calls)

    def test_whole_original_helper_inverse_and_other_bodies_unchanged(self):
        restored=self.projected
        for before,after in reversed(self.proof['edits']):
            self.assertEqual(restored.count(after.encode()),1)
            restored=restored.replace(after.encode(),before.encode())
        self.assertEqual(restored,self.raw)
        self.assertTrue(self.proof['whole_original_byte_inverse_exact'])
        self.assertTrue(self.proof['complete_directory_reads_unchanged'])
        self.assertFalse(self.proof['source_or_admission_cache'])

    def test_posix_single_and_double_root_anchors_are_distinct(self):
        self.compare('/');self.compare('//')
        reader,calls=self.reader(self.new);reader.directory('/')
        self.assertNotIn('//a/file',calls)
        reader,calls=self.reader(self.new);reader.directory('//')
        self.assertNotIn('/a/file',calls)

    def test_equal_name_descendants_and_similar_prefixes_match_original(self):
        for folder in ('/a','//a','/ab','/a-b','/a/deep','/a/file'):
            with self.subTest(folder=folder):self.compare(folder)

    def test_unicode_whitespace_and_literal_components_match_original(self):
        for folder in ('/世界','/世界/目录','/世界/目','/white space','/a/[literal]'):
            with self.subTest(folder=folder):self.compare(folder)

    def test_empty_and_noncanonical_directories_keep_original_rejections(self):
        for folder in ('/missing','relative','/a/../ab','/a/','/a//deep','/a/./deep','/a\\b'):
            with self.subTest(folder=folder):self.compare(folder)

    def test_complete_many_origin_domain_is_equal_without_irrelevant_path_objects(self):
        names=['/selected/file'+str(i) for i in range(13)]
        names+=['/elsewhere'+str(i)+'/value' for i in range(4000)]
        self.compare('/selected',names)
        reader,calls=self.reader(self.new,names)
        with mock.patch.object(self.new,'Path',wraps=Path) as paths:
            reader.directory('/selected')
        self.assertEqual(len(calls),13)
        self.assertLess(paths.call_count,30)

    def test_each_call_reads_every_actual_member_again(self):
        reader,calls=self.reader(self.new)
        first=reader.directory('/a');width=len(calls)
        reader.read=lambda name:(calls.append(str(name)) or b'changed actual bytes')
        second=reader.directory('/a')
        self.assertEqual(len(calls),width*2)
        self.assertEqual(set(first),set(second));self.assertNotEqual(first,second)

    def test_changed_member_inventory_is_not_hidden_by_a_selection_cache(self):
        reader,calls=self.reader(self.new);first=reader.directory('/a')
        reader.by_origin['/a/new-file']=['synthetic-copy']
        second=reader.directory('/a')
        self.assertEqual(set(second),set(first)|{'new-file'})
        self.assertIn('/a/new-file',calls)

    def test_actual_read_failure_propagates_without_partial_result(self):
        reader,calls=self.reader(self.new)
        def denied(name):raise RuntimeError('actual producer read failed')
        reader.read=denied
        with self.assertRaisesRegex(RuntimeError,'actual producer read failed'):reader.directory('/a')

    def test_closed_or_foreign_thread_view_refuses_before_path_selection(self):
        reader,calls=self.reader(self.new)
        reader.view.check.side_effect=ValueError('closed or foreign thread')
        class NoPath:
            def __str__(self):raise AssertionError('path converted before view check')
        with self.assertRaisesRegex(ValueError,'closed or foreign thread'):reader.directory(NoPath())
        self.assertEqual(calls,[])

    def test_changed_original_selection_expression_cannot_be_silently_projected(self):
        changed=self.raw.replace(b'Path(name).is_relative_to(folder)',b'Path(name) == folder')
        with self.assertRaisesRegex(ValueError,'one complete explicit reader boundary'):
            program.cold_directory_projection(changed)


class AuthorityIdentityProjectionTests(unittest.TestCase):
    def source(self):
        return (b'PACKER_SHA = "'+b'1'*64+b'"\nPROVENANCE_SHA = "'+b'2'*64+
                b'"\nPROFILE_SHA = "'+b'3'*64+b'"\n'+
                b'def first(value):\n    return value == PACKER_SHA\n'+
                b'def second(value):\n    return value == PROVENANCE_SHA\n')

    def test_two_actual_identity_constants_and_all_function_bodies(self):
        raw=self.source();out,proof=program.authority_identity_projection(raw,b'whole packer',b'whole provenance')
        module=program.captured('_fixture_identity','/fixture/identity.py',out)
        self.assertTrue(module.first(program.pin(b'whole packer')['sha256']))
        self.assertTrue(module.second(program.pin(b'whole provenance')['sha256']))
        self.assertEqual(module.PROFILE_SHA,'3'*64)
        self.assertEqual(proof['complete_unchanged_functions'],['first','second'])
        restored=out
        for before,after in reversed(proof['edits']):restored=restored.replace(after.encode(),before.encode())
        self.assertEqual(restored,raw)
        self.assertTrue(proof['all_complete_original_function_asts_exact'])

    def test_missing_duplicate_or_nonliteral_declaration_is_rejected(self):
        for raw in (self.source().replace(b'PACKER_SHA =',b'OTHER ='),
                    self.source()+b'PACKER_SHA = "'+b'4'*64+b'"\n',
                    self.source().replace(b'"'+b'1'*64+b'"',b'function()')):
            with self.subTest(raw=raw[:80]),self.assertRaises((ValueError,TypeError)):
                program.authority_identity_projection(raw,b'packer',b'provenance')

    def test_noncanonical_original_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'canonical original identity'):
            program.authority_identity_projection(self.source().replace(b'1'*64,b'1'*63),b'p',b'v')

    def test_incomplete_or_nonbytes_actual_source_is_rejected(self):
        for packer,provenance in ((b'',b'v'),(b'p',b''),('p',b'v'),(b'p','v')):
            with self.subTest(packer=packer,provenance=provenance),self.assertRaisesRegex(ValueError,'complete actual'):
                program.authority_identity_projection(self.source(),packer,provenance)

    def test_original_source_is_not_relabelled_as_already_current(self):
        raw=self.source().replace(b'1'*64,program.pin(b'p')['sha256'].encode())
        with self.assertRaisesRegex(ValueError,'actual historical difference'):
            program.authority_identity_projection(raw,b'p',b'v')

    def test_function_inverse_checks_parse_each_complete_document_once(self):
        raw=b'identity = 1\n'+b''.join(('def f'+str(i)+'(x):\n    return x + '+str(i)+'\n').encode() for i in range(50))
        with mock.patch.object(program.ast,'parse',wraps=ast.parse) as parsing:
            _,proof=program.derive(raw,[('identity = 1','identity = 2')],tuple('f'+str(i) for i in range(50)))
        self.assertEqual(parsing.call_count,2)
        self.assertEqual(len(proof['complete_unchanged_functions']),50)

    def test_missing_or_duplicate_named_function_still_refused(self):
        for raw in (b'identity = 1\n',b'identity = 1\ndef f():return 1\ndef f():return 1\n'):
            with self.subTest(raw=raw),self.assertRaisesRegex(ValueError,'one original semantic function'):
                program.derive(raw,[('identity = 1','identity = 2')],('f',))

    def test_unnamed_complete_text_inverse_does_not_gain_a_python_requirement(self):
        raw=b'whole non-Python: old value\n'
        out,proof=program.derive(raw,[('old value','new value')])
        self.assertEqual(out,b'whole non-Python: new value\n')
        self.assertEqual(proof['complete_unchanged_functions'],[])


class CurrentFixtureReaderTests(unittest.TestCase):
    def setUp(self):
        retained=SOURCE/program.RET
        self.raw=(retained/'scripts/hia_native_authority_qualification.py').read_bytes()
        self.fixture=(retained/'tests/hia_native/scope_entropy_fixture.hepta').read_bytes()
        self.harness=(retained/'tests/hia_native/authority_native_harness.py').read_bytes()
        self.image=b'complete current fixture image bytes!'
        self.projected,self.relation=program.entropy_fixture_projection(self.raw,self.fixture,self.image)

    def direct(self):
        profile={'compiler_sha256':'5'*64,'members':[]};members=[]
        root=Path('/fixture')
        for i in range(9):
            effective={'id':i,'name':'member-'+str(i),'source_sha256':str(i)*64,'flags':0,'call_mask':0,
                       'input_capacity':48,'output_capacity':128,'workspace_capacity':128}
            profile['members'].append(dict(effective,image_sha256='a'*64,image_bytes=37))
            if i==7:
                effective=dict(effective,name='scope-entropy-fixture',source_sha256=program.pin(self.fixture)['sha256'])
            members.append({'id':i,'manifest_sha256':'b'*64,'source_sha256':effective['source_sha256'],
                'image_sha256':program.pin(self.image)['sha256'] if i==7 else 'a'*64,
                'image_bytes':len(self.image) if i==7 else 37,'compiler_commit':'current-compiler',
                'compiler_sha256':'5'*64,'effective_profile':effective})
        hashes={root/'native/authority_profile.json':'6'*64,
                root/'tests/hia_native/scope_entropy_fixture.hepta':program.pin(self.fixture)['sha256']}
        ns={'re':re,'json':json,'PROFILE_SHA':'6'*64,'HEPTA_COMMIT':'current-compiler',
            'sha':lambda path:hashes[path],'object_at':lambda path:profile}
        program.functions(self.projected,('require','same','json_bytes','integer','hex_digest','direct_loaded_evidence'),ns,'<original-fixture-reader>')
        observation={'schema':'hepta.runtime.authority.loaded-fixture.v1','authority_profile_sha256':'6'*64,
            'fixture_entropy':True,'fixture_scope_manifest_sha256':'7'*64,'members':members}
        return ns,root,observation

    def test_whole_source_inverse_and_only_two_identity_constants(self):
        raw=self.projected
        for before,after in reversed(self.relation['edits']):raw=raw.replace(after.encode(),before.encode())
        self.assertEqual(raw,self.raw)
        self.assertTrue(self.relation['complete_original_nonidentity_function_ast_exact'])
        self.assertEqual(self.relation['actual_complete_fixture_image'],program.pin(self.image))

    def test_actual_original_direct_reader_accepts_current_fixture(self):
        ns,root,observation=self.direct()
        self.assertIs(ns['direct_loaded_evidence'](root,observation),observation)

    def test_old_fixture_or_changed_length_is_still_refused(self):
        for key,value in (('image_sha256','e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d'),
                          ('image_bytes',22396)):
            ns,root,observation=self.direct();observation['members'][7][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'direct native'):
                ns['direct_loaded_evidence'](root,observation)

    def test_all_original_field_compiler_and_capability_refusals_remain(self):
        changes=(('compiler_commit','foreign'),('compiler_sha256','6'*64),('source_sha256','0'*64),
                 ('manifest_sha256','not-a-digest'),('id',False),('extra',1))
        for key,value in changes:
            ns,root,observation=self.direct();observation['members'][7][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):ns['direct_loaded_evidence'](root,observation)
        ns,root,observation=self.direct();observation['members'][7]['effective_profile']['call_mask']=1
        with self.assertRaisesRegex(ValueError,'effective buffer/call'):ns['direct_loaded_evidence'](root,observation)

    def test_incomplete_fixture_bytes_and_wrong_source_refused(self):
        for source,image in ((b'foreign source',self.image),(self.fixture,b''),(self.fixture,'text'),(self.fixture,bytes((1<<20)+1))):
            with self.subTest(source=source[:20],length=len(image)),self.assertRaisesRegex(ValueError,'complete original fixture'):
                program.entropy_fixture_projection(self.raw,source,image)

    def test_changed_original_identity_anchor_cannot_be_reinterpreted(self):
        changed=self.raw.replace(b"row['image_bytes'] == 22396",b"row['image_bytes'] >= 22396")
        with self.assertRaisesRegex(ValueError,'one complete explicit reader boundary'):
            program.entropy_fixture_projection(changed,self.fixture,self.image)

    def test_harness_six_reads_have_whole_source_inverse(self):
        raw,proof=program.loaded_harness_projection(self.harness)
        for before,after in reversed(proof['edits']):raw=raw.replace(after.encode(),before.encode())
        self.assertEqual(raw,self.harness);self.assertEqual(proof['actual_reads'],6)
        self.assertTrue(proof['complete_original_nonread_ast_exact'])

    def test_missing_harness_read_boundary_is_refused(self):
        with self.assertRaisesRegex(ValueError,'one complete explicit reader boundary'):
            program.loaded_harness_projection(self.harness.replace(b'scope_path.read_bytes()',b'scope_path.read_text()'))

    def harness_fixture(self):
        root=Path('/original/source');composition=Path('/original/composition');scope=Path('/original/scope')
        data={};profile={'compiler_commit':'current-compiler','compiler_sha256':'5'*64,'members':[]}
        effective=[]
        for i in range(9):
            source=self.fixture if i==7 else ('whole source '+str(i)).encode()
            image=self.image if i==7 else ('whole image '+str(i)).encode()
            name='tests/hia_native/scope_entropy_fixture.hepta' if i==7 else 'native/source-'+str(i)+'.hepta'
            row={'id':i,'name':'member-'+str(i),'source':name,'source_sha256':program.pin(source)['sha256'],
                 'image_sha256':program.pin(image)['sha256'],'image_bytes':len(image),'flags':0,'call_mask':0,
                 'input_capacity':48,'output_capacity':128,'workspace_capacity':128}
            profile['members'].append(row);data[root/name]=source
            cap={k:row[k] for k in ('id','name','source_sha256','flags','call_mask','input_capacity','output_capacity','workspace_capacity')}
            if i==7:cap['name']='scope-entropy-fixture'
            effective.append(cap)
            folder=composition if i in (0,8) else scope
            metadata={'schema':'hepta.runtime.native-module.v1','abi':'hepta.runtime.borrowed-bytes.linux-x86_64.v1',
                'target':'linux-x86_64','compiler_commit':'current-compiler','compiler_sha256':'5'*64,
                'input_capacity':8<<20,'output_capacity':8<<20,'workspace_capacity':32<<20,'standalone':None,
                'source':'source-'+str(i)+'.hepta','image':'image-'+str(i)+'.bin',
                'source_sha256':row['source_sha256'],'image_sha256':row['image_sha256']}
            data[folder/metadata['source']]=source;data[folder/metadata['image']]=image
            data[folder/('module_'+str(i).zfill(2)+'.json')]=program.encoded(metadata)
        profile_raw=program.encoded(profile);data[root/'native/authority_profile.json']=profile_raw
        scoped=[dict(row) for row in effective[:8]]
        scoped[0].update(name='scope-hex-fixture',call_mask=192,source_sha256='b4a6aab4cb9657db2c3cd3879ab2492565d636c6cbfeb345e4d81ad7a6713eb5')
        scoped[3]['output_capacity']=32
        children=[{}]
        for i in range(1,8):
            path=scope/('module_'+str(i).zfill(2)+'.json');m=json.loads(data[path])
            children.append({'manifest':path.name,'manifest_sha256':program.pin(data[path])['sha256'],
                'source_sha256':m['source_sha256'],'image_sha256':m['image_sha256']})
        data[scope/'manifest.json']=program.encoded({'schema':'hepta.runtime.native-composition.v1',
            'members':children,'profile':scoped,'compiler_commit':'current-compiler','compiler_sha256':'5'*64})
        raw=self.harness.replace(b'1bc46dd775110425c5350efa66cc1ccef3d393cd190a335e6717e013b369e367',program.pin(profile_raw)['sha256'].encode())
        raw=raw.replace(b'e7fd77ba95a5f8ad13de09e1e06455437002b8305b5533b4f9ba9d7a97ed632d',program.pin(self.image)['sha256'].encode())
        projected,_=program.loaded_harness_projection(raw);reads=[]
        def read(path):reads.append(path);return data[path]
        ns={'ROOT':root,'Path':Path,'hashlib':hashlib,'json':json,'read_captured':read}
        program.functions(projected,('sha','inspect_loaded'),ns,'<captured-harness-data-fixture>')
        return ns,data,reads,(composition/'module_00.json',composition/'module_08.json',scope/'manifest.json')

    def test_full_original_loaded_inspector_reconstructs_nine_from_complete_bytes(self):
        ns,data,reads,args=self.harness_fixture()
        paths,profile,observation=ns['inspect_loaded'](*args)
        self.assertEqual(len(paths),9);self.assertEqual(len(observation['members']),9)
        self.assertEqual(observation['members'][7]['image_sha256'],program.pin(self.image)['sha256'])
        self.assertEqual(observation['members'][7]['image_bytes'],len(self.image))
        self.assertGreater(len(reads),30);self.assertTrue(all(path in data for path in reads))

    def test_changed_loaded_image_or_manifest_is_not_accepted_from_report(self):
        for kind in ('image','manifest','escape'):
            ns,data,reads,args=self.harness_fixture();path=Path('/original/scope/module_07.json')
            if kind=='image':data[path.parent/'image-7.bin']=b'changed whole image'
            else:
                m=json.loads(data[path]);m['source']='../outside' if kind=='escape' else 'absent-source.hepta'
                data[path]=program.encoded(m)
            with self.subTest(kind=kind),self.assertRaises((ValueError,KeyError)):ns['inspect_loaded'](*args)

    def test_original_packer_suite_reads_all_seven_paths_from_complete_source_root(self):
        definitions={n.targets[0].id:ast.literal_eval(n.value) for n in ast.parse(self.raw).body
            if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)
            and n.targets[0].id in ('PACKER_SOURCES','PACKER_COUNTS')}
        root=Path('/capture/cache-source');report_path=Path('/capture/packer.json')
        artifact={'compiler_image_sha256':'1'*64,'manifest_sha256':'2'*64,'executable_sha256':'3'*64}
        data={root/name:('complete '+name).encode() for name in definitions['PACKER_SOURCES']}
        report={'status':'PASS','schema':'hepta.runtime.authority-packer.tests.v1','tests_run':4,'expected_tests':4,
            'failures':0,'errors':0,'skipped':0,'expected_failures':0,'unexpected_successes':0,'counts_match':True,
            'counts':definitions['PACKER_COUNTS'],'expected_counts':definitions['PACKER_COUNTS'],
            'sources':{name:program.pin(data[root/name])['sha256'] for name in definitions['PACKER_SOURCES']},
            'compiler_commit':'current-compiler','compiler_sha256':'1'*64,'manifest_sha256':'2'*64,
            'executable_sha256':'3'*64,'profile_sha256':'4'*64,'whole_runtime_replaced':False}
        data[report_path]=program.encoded(report);seen=[]
        def read(path):seen.append(path);return data[path]
        ns={'json':json,'hashlib':hashlib,'read':read,'object_at':lambda path:json.loads(read(path)),
            'HEPTA_COMMIT':'current-compiler','PROFILE_SHA':'4'*64,**definitions}
        entropy=(SOURCE/program.RET/'scripts/hia_native_entropy_qualification.py').read_bytes()
        program.functions(entropy,('completion','digest'),ns,'<original-strict-completion>')
        program.functions(self.raw,('require','same','json_bytes','sha','suite_report','packer_evidence'),ns,'<original-packer-reader>')
        result=ns['packer_evidence'](root,report_path,artifact)
        self.assertEqual(result['status'],'PASS')
        self.assertTrue(all(root/name in seen for name in definitions['PACKER_SOURCES']))
        with self.assertRaises(KeyError):ns['packer_evidence'](root/'tests/hia_native',report_path,artifact)
        data[root/'scripts/hia_native_authority_build.py']=b'changed complete builder source'
        with self.assertRaisesRegex(ValueError,'source identity'):ns['packer_evidence'](root,report_path,artifact)


if __name__=='__main__':unittest.main()

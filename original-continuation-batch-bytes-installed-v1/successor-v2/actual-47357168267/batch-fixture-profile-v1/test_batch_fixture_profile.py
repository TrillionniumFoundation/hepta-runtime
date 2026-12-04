"""Physical source/namespace/alias controls; native/Rust producers are not run."""
from __future__ import annotations
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).absolute().parent
IMPL = HERE / 'after/.github/scripts'
sys.path.insert(0, str(IMPL))
import hia_native_batch_fixture_copy_profile as profile


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='batch-profile-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source, self.output = self.root/'source', self.root/'output'
        self.source.mkdir();self.output.mkdir(mode=0o700)
        names = (*profile.ORIGINAL, *profile.SUPPORT, profile.PIPELINE_SOURCE)
        for name in names:
            target = self.source/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((HERE/'before'/name).read_bytes());target.chmod(0o644)
        self.inventory = profile.preparation.snapshot(self.source)
        self.saved_modules, self.saved_path = sys.modules.copy(), sys.path[:]
        self.addCleanup(self.restore)
        for name in tuple(sys.modules):
            if name.startswith(('hia_native_batch_', 'hia_native_view_call_')):
                if name != profile.__name__:sys.modules.pop(name)
        self.q = self.module('qualify_hia_runtime_native')
        self.q.ROOT = self.source
        self.q.json_bytes = profile.view.encoded
        self.p = self.module('hia_native_pipeline')
        self.p.read_json = lambda path: json.loads(Path(path).read_bytes())
        self.p.digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        self.r = self.module('compare_hia_runtime_rust')
        self.r.storage_pipeline = types.SimpleNamespace(KEYS=(
            'request_storage_json','request_record_validation','request_safe_dto','request_retention',
            'request_record_io','request_store_directory','request_archive_metadata',
            'request_archive_publish','request_archive_store'))
        self.r.result_qualification = types.SimpleNamespace(KEYS=())
        self.r.PARALLEL_RUST_RECIPES = {}
        self.r.RUST_RECIPE_DEPENDENCIES = {}
        for name in ('hia_native_request_context_reference','hia_native_result_publication_reference',
                     'hia_native_request_scope_reference','hia_native_runtime_mcp_fixtures'):
            self.module(name)
        self.pipeline = self.module('hia_native_rust_pipeline')
        self.pipeline.__file__ = str(self.source/profile.PIPELINE_SOURCE)
        raw = (self.source/profile.PIPELINE_SOURCE).read_bytes()
        exec(compile(raw,self.pipeline.__file__,'exec',dont_inherit=True),self.pipeline.__dict__)
        self.r.RECIPES = {key:None for keys in self.pipeline.GROUPS.values() for key in keys}
        self.assertEqual(set(self.pipeline.groups()), profile.GROUPS)

    def module(self, name):
        value=types.ModuleType(name);sys.modules[name]=value;return value

    def restore(self):
        sys.path[:] = self.saved_path
        for name in tuple(sys.modules):
            if name not in self.saved_modules:sys.modules.pop(name)
        sys.modules.update(self.saved_modules)

    def binding(self, phase='shard', group='batch'):
        arguments=[phase,'--output',str(self.output),'--hepta',str(self.root),
                   '--invocation','original-producer-1','--native-sha256','a'*64]
        if phase=='shard':arguments += ['--group',group,'--export',str(self.root/'export')]
        if phase=='collect':
            for item in sorted(profile.GROUPS):arguments += ['--shard-sha256',item+'='+'b'*64]
        return profile.Binding(self.pipeline,self.source,self.output,self.inventory,arguments)

    def receipt(self, binding, group):
        identity = self.pipeline.shard_binding(group,'a'*64,'original-producer-1')
        report={'original_shard':identity,'original_rust_comparisons':{}}
        files={};directories=[]
        if group=='batch':
            binding.selection.ensure(create=True)
            files={profile.TRANSPORT+'/'+name:{**profile.view.pin(raw),'mode':0o400}
                   for name,raw in binding.selection.values.items()}
            directories=sorted(profile.TRANSPORT+('/'+name if name else '')
                               for name in profile.directory_names())
            report['original_rust_comparisons']={kind:{'qualified':{
                'fixture_execution_profile':binding.selection.evidence(kind)}} for kind in profile.KINDS}
        seal={'schema':'hepta.runtime.original-shard.v1','binding':identity,
              'files':files,'directories':directories,
              'report_sha256':hashlib.sha256(profile.view.encoded(report)).hexdigest()}
        return seal,report

    def qualification_fixture(self, kind):
        """Real reader body and raw files; only pre-existing native evidence is mocked."""
        binding=self.binding();binding.__enter__()
        self.addCleanup(binding.__exit__,None,None,None)
        selection=binding.selection;selection.ensure(create=True)
        original=binding.original_qualifications['hia_native_'+kind+'_pipeline']
        test,reader,_=profile.paths(kind)
        base=self.output/('batch-edit-params' if kind=='batch_edit_params' else 'batch-diff')
        capture=base/('controls' if kind=='batch_edit_params' else 'batch-diff-controls')
        capture.mkdir(parents=True)
        baseline={'source_sha256':{},'artifact_sha256':{},'native':{'source_control_only':True},
                  'native_evidence_sha256':'a'*64}
        expected={'status':'PASS','test_groups':2,'refusal_controls':12,'relocations':2,'completed_controls':14,
          'skipped':0,'errors':0,'failures':0,'test_sha256':profile.SELECTED[test]['sha256'],
          'reader_sha256':profile.ORIGINAL[reader]['sha256'],
          'baseline_sha256':hashlib.sha256(profile.view.encoded(baseline)).hexdigest(),
          'native_cases_added_by_replay':0,'original_processes_added_by_replay':0,
          'original_paths_removed':False,'old_path_reads_forbidden':True}
        def save(path,value):path.write_bytes(profile.view.encoded(value))
        save(capture/'baseline.json',baseline);save(capture/'result.json',expected)
        stdout=profile.view.encoded(expected);stderr=b'Ran 2 tests in 0.001s\n\nOK\n'
        (base/'controls.stdout').write_bytes(stdout);(base/'controls.stderr').write_bytes(stderr)
        command=selection.command(kind,sys.executable,self.source)
        envstem='HIA_BATCH_EDIT_PARAMS' if kind=='batch_edit_params' else 'HIA_BATCH_DIFF'
        process={'name':'controls','command':command,'cwd':str(self.source),'exit_code':0,'timed_out':False,
          'timeout_seconds':180,'elapsed_seconds':0.1,'start_error':None,
          'source_before':{test:profile.ORIGINAL[test]['sha256'],reader:profile.ORIGINAL[reader]['sha256']},
          'source_after':{test:profile.ORIGINAL[test]['sha256'],reader:profile.ORIGINAL[reader]['sha256']},
          'controlled_env':{envstem+'_QUALIFICATION_OUTPUT':str(base),envstem+'_EVIDENCE_CAPTURE_DIR':str(capture)},
          'stdout':{'path':'controls.stdout',**profile.view.pin(stdout)},
          'stderr':{'path':'controls.stderr',**profile.view.pin(stderr)}}
        save(base/'controls.process.json',process)
        if kind=='batch_edit_params':
            (base/'native').mkdir()
            save(base/'native/result.json',{'manifest':str(base/'build/modules/demo/manifest.json')})
            save(base/'processes.json',[{'name':'native','command':[sys.executable,'-I','-B',str(
                self.source/'tests/hia_native/test_batch_edit_params.py')]}])
        else:
            save(capture/'execution.json',{'source_root':str(self.source),'output_root':str(base),
                'capture_root':str(capture),'python':sys.executable,'command':command,
                'sources':{test:profile.SELECTED[test]['sha256'],reader:profile.ORIGINAL[reader]['sha256']}})
        labels=['boolean-exit','timeout','deadline','wrong-command','missing-semantic-case','image-bytes','missing-call',
                'resigned-refusal-output','resigned-growth-extent','resigned-original-body','original-source-bytes','missing-rust-process']
        controls=[{'name':name,'rejected':True,'error_type':'ValueError','error':'source-control physical refusal'}
                  for name in labels]
        tree=ast.parse(selection.original[test]);node=next(n for n in tree.body if isinstance(n,ast.Assign)
               and any(isinstance(t,ast.Name) and t.id=='WORKER' for t in n.targets))
        worker=ast.literal_eval(node.value).encode();(capture/'worker.py').write_bytes(worker)
        rows=[]
        for index in range(2):
            folder=self.root/(('batch-params-relocated-' if kind=='batch_edit_params' else 'batch-diff-relocated-')+str(index))
            summary={'status':'PASS','source':str(folder/'source'),'output':str(folder/'output'),
                'old_path_reads_forbidden':True,'semantic_execution_forbidden':True,'new_native_calls':0,'new_rust_processes':0}
            row={'name':'relocated-'+str(index),'command':[sys.executable,'-I','-B',str(folder/'worker.py'),
                str(folder/'source'),str(folder/'output'),str(self.source),str(base),str(folder/'result.json')],
                'cwd':str(folder/'source'),'timeout_seconds':180,'timed_out':False,'exit_code':0,'elapsed_seconds':0.1,
                'worker_sha256':hashlib.sha256(worker).hexdigest()}
            for label,raw in [('stdout',profile.view.encoded(summary)),('stderr',b''),('evidence',profile.view.encoded(baseline))]:
                name=str(index)+('.result.json' if label=='evidence' else '.'+label)
                (capture/name).write_bytes(raw);row[label]={'path':name,**profile.view.pin(raw)}
            rows.append(row);controls.append({'name':'relocated-'+str(index),'same_complete_object':True,
                'old_path_reads_forbidden':True,'new_native_calls':0,'new_rust_processes':0})
        save(capture/'controls.json',controls);save(capture/'processes.json',rows)
        namespace=dict(original.__dict__,_fixture=selection,
            original_evidence=lambda *_a,**_k:copy.deepcopy(baseline))
        _,functions=profile.definitions(selection.successors[reader],str(selection.private/reader),
                                        namespace,profile.FUNCTIONS[reader])
        return functions['qualification_evidence'],base,capture,expected,selection

    def test_complete_six_sources_inverse_and_all_original_test_methods(self):
        selection=profile.Selection(self.source,self.output,self.inventory)
        self.assertFalse(selection.private.exists())
        for name,raw in selection.successors.items():
            text=raw.decode()
            for old,new,count in reversed(profile.EDITS[name]):
                self.assertEqual(text.count(new),count);text=text.replace(new,old)
            self.assertEqual(text.encode(),selection.original[name])
            if name.startswith('tests/'):
                trees=[ast.parse(value) for value in (selection.original[name],raw)]
                classes=[next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='EvidenceTests')
                         for tree in trees]
                self.assertEqual(ast.get_source_segment(selection.original[name].decode(),classes[0]),
                                 ast.get_source_segment(raw.decode(),classes[1]))

    def test_real_private_path_command_sha_and_original_root_are_distinct(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        for kind in profile.KINDS:
            test,_,_=profile.paths(kind)
            command=s.command(kind,sys.executable,self.source)
            self.assertEqual(command,[sys.executable,'-I','-B',str(s.private/test),str(self.source)])
            self.assertNotEqual(command[3],str(self.source/test))
            self.assertEqual(s.test_sha256(kind,test,profile.ORIGINAL[test]['sha256']),
                             hashlib.sha256((s.private/test).read_bytes()).hexdigest())
            self.assertNotEqual(profile.SELECTED[test]['sha256'],profile.ORIGINAL[test]['sha256'])

    def test_exact_seven_members_and_reopen(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        self.assertEqual(set(profile.closure(s.private)),set(profile.MEMBERS))
        reopened=profile.Selection(self.source,self.output,self.inventory);reopened.ensure(create=False)
        self.assertEqual(reopened.description,s.description)

    def test_missing_member_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        (s.private/profile.MEMBERS[0]).unlink()
        with self.assertRaisesRegex(ValueError,'namespace'):s.verify()

    def test_extra_member_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        (s.private/'extra').write_bytes(b'undeclared')
        with self.assertRaisesRegex(ValueError,'namespace'):s.verify()

    def test_changed_selected_bytes_refuse(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        p=s.private/next(iter(profile.ORIGINAL));p.chmod(0o600);p.write_bytes(p.read_bytes()+b'\n');p.chmod(0o400)
        with self.assertRaisesRegex(ValueError,'member bytes'):s.verify()

    def test_changed_selected_mode_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        (s.private/profile.MEMBERS[0]).chmod(0o600)
        with self.assertRaisesRegex(ValueError,'mode'):s.verify()

    def test_same_byte_selected_inode_replacement_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        p=s.private/profile.MEMBERS[0];raw=p.read_bytes();p.unlink();p.write_bytes(raw);p.chmod(0o400)
        with self.assertRaisesRegex(ValueError,'physical identity'):s.verify()

    def test_selected_symlink_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        p=s.private/profile.MEMBERS[0];raw=p.read_bytes();p.unlink();outside=self.root/'outside';outside.write_bytes(raw);p.symlink_to(outside)
        with self.assertRaises(ValueError):s.verify()

    def test_selected_hardlink_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        os.link(s.private/profile.MEMBERS[0],self.root/'alias')
        with self.assertRaisesRegex(ValueError,'alias'):s.verify()

    def test_original_same_byte_inode_replacement_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory)
        p=self.source/next(iter(profile.ORIGINAL));raw=p.read_bytes();p.unlink();p.write_bytes(raw);p.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'source identity'):s.verify_source()

    def test_original_hardlink_lifecycle_refuses(self):
        s=profile.Selection(self.source,self.output,self.inventory)
        p=self.source/next(iter(profile.ORIGINAL));alias=self.root/'alias';os.link(p,alias);alias.unlink()
        with self.assertRaisesRegex(ValueError,'source identity'):s.verify_source()

    def test_original_byte_and_inventory_drift_refuse(self):
        p=self.source/next(iter(profile.ORIGINAL));p.write_bytes(p.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'source differs'):profile.Selection(self.source,self.output,self.inventory)

    def test_prepare_keeps_original_exports_and_creates_no_private_files(self):
        before=(self.pipeline.export,self.pipeline.admit_shard)
        with self.binding('prepare') as binding:
            binding.require_output();self.assertFalse(binding.selection.private.exists())
            self.assertEqual((self.pipeline.export,self.pipeline.admit_shard),before)

    def test_every_nonbatch_group_keeps_source_and_no_private_closure(self):
        for group in sorted(profile.GROUPS-{'batch'}):
            with self.subTest(group=group),self.binding('shard',group) as binding:
                seal,report=self.receipt(binding,group)
                self.assertEqual(binding.selection.identities,None)
                binding.admit_receipt(seal,report,group)
                self.assertFalse(binding.selection.private.exists())

    def test_prepare_cannot_execute_selected_fixture(self):
        with self.binding('prepare') as binding:
            for module in binding.selected.values():
                with self.assertRaisesRegex(ValueError,'unexpected or repeated'):
                    module.execute_original(self.source,self.output,{},Path('/rustc'))
            self.assertFalse(binding.selection.private.exists())

    def test_nonbatch_cannot_read_original_batch_evidence(self):
        with self.binding('shard','bytes') as binding:
            for module in binding.selected.values():
                with self.assertRaisesRegex(ValueError,'nonbatch phase'):
                    module.retained_original(self.source,self.output,{})

    def test_original_native_and_original_reader_functions_are_reused(self):
        with self.binding('prepare') as binding:
            for name,selected in binding.selected.items():
                original=binding.originals[name]
                self.assertIs(selected.native_evidence,original.native_evidence)
                self.assertIs(selected.reader.original_evidence,original.reader.original_evidence)
                self.assertIs(selected.reader.native_evidence,original.reader.native_evidence)
                self.assertIsNot(selected.reader.qualification_evidence,original.reader.qualification_evidence)

    def test_selected_definition_actual_filename_positions_are_bound(self):
        with self.binding('prepare') as binding:
            for function,code,_,_ in binding.derived_functions:
                self.assertTrue(Path(code.co_filename).is_relative_to(binding.selection.private))
                self.assertGreater(code.co_firstlineno,1)
            function,code,_,_=binding.derived_functions[0]
            function.__code__=code.replace(co_firstlineno=code.co_firstlineno+1)
            try:
                with self.assertRaisesRegex(ValueError,'definition code'):binding._verify_owner()
            finally:function.__code__=code

    def test_unknown_module_and_qualified_alias_are_refused(self):
        with self.binding('prepare') as binding:
            name=next(iter(binding.selected));selected=binding.selected[name]
            sys.modules[name]=types.ModuleType(name)
            try:
                with self.assertRaisesRegex(ValueError,'ownership'):binding._verify_owner()
            finally:sys.modules[name]=selected
            old=selected.reader.qualification_evidence
            selected.reader.qualification_evidence=lambda *_a,**_k:{}
            try:
                with self.assertRaisesRegex(ValueError,'globals'):binding._verify_owner()
            finally:selected.reader.qualification_evidence=old

    def test_wrapper_default_cannot_select_another_function(self):
        with self.binding('prepare') as binding:
            wrapper=next(iter(binding.selected.values())).execute_original
            self.assertIsNone(wrapper.__defaults__);self.assertIsNone(wrapper.__kwdefaults__)
            with self.assertRaisesRegex(ValueError,'unexpected or repeated'):
                wrapper(self.source,self.output,{},_function=lambda *_a: {'status':'PASS'})

    def test_original_module_replacement_restores_only_owned_aliases(self):
        binding=self.binding('prepare');binding.__enter__()
        name=next(iter(binding.selected));foreign=types.ModuleType(name);sys.modules[name]=foreign
        with self.assertRaisesRegex(ValueError,'ownership'):binding.__exit__(None,None,None)
        self.assertIs(sys.modules[name],foreign)
        for other,old in binding.saved_modules.items():
            if other!=name:self.assertIs(sys.modules[other],old)

    def test_first_exception_survives_restoration_error_and_overridden_add_note(self):
        class First(RuntimeError):
            def add_note(self,*_args):raise AssertionError('virtual add_note must not run')
        error=First('original business error');binding=self.binding('prepare');binding.__enter__()
        name=next(iter(binding.selected));sys.modules[name]=types.ModuleType(name)
        self.assertFalse(binding.__exit__(First,error,None))
        self.assertEqual(str(error),'original business error');self.assertIn('ownership',error.__notes__[0])

    def test_repeated_admission_is_identical_and_drift_refuses(self):
        with self.binding() as binding:
            seal,report=self.receipt(binding,'batch')
            binding.admit_receipt(seal,report,'batch');binding.admit_receipt(copy.deepcopy(seal),copy.deepcopy(report),'batch')
            changed=copy.deepcopy(report);changed['other']='late'
            with self.assertRaisesRegex(ValueError,'between complete admissions'):
                binding.admit_receipt(seal,changed,'batch')

    def test_receipt_selected_sha_command_or_original_root_tamper_refuses(self):
        with self.binding() as binding:
            seal,report=self.receipt(binding,'batch')
            for field in ('private_fixture_root','required_original_root_argument','old_consumer_pass'):
                changed=copy.deepcopy(report)
                changed['original_rust_comparisons']['batch_diff']['qualified']['fixture_execution_profile'][field]='wrong'
                with self.subTest(field=field),self.assertRaisesRegex(ValueError,'execution receipt'):
                    binding.admit_receipt(seal,changed,'batch')

    def test_nonbatch_cannot_seal_a_batch_member(self):
        with self.binding('shard','bytes') as binding:
            seal,report=self.receipt(binding,'bytes')
            seal['files'][profile.TRANSPORT+'/unexpected']={'bytes':0,'sha256':'a'*64,'mode':0o400}
            with self.assertRaisesRegex(ValueError,'omitted or mixed'):binding.admit_receipt(seal,report,'bytes')

    def test_collect_requires_eight_explicit_hashes_without_execution(self):
        binding=self.binding('collect')
        self.assertEqual(set(binding.expected_shards),profile.GROUPS)
        with self.assertRaisesRegex(ValueError,'all eight'):
            profile.Binding(self.pipeline,self.source,self.output,self.inventory,binding.arguments[:-2])
        with binding:
            self.assertFalse(binding.selection.private.exists())
            with self.assertRaisesRegex(ValueError,'has not been produced'):binding.require_output()
            self.assertFalse(binding.executed)

    def test_collection_requires_all_eight_actual_retained_seals(self):
        with self.binding('collect') as binding:
            for group in sorted(profile.GROUPS):
                seal,report=self.receipt(binding,group)
                folder=self.output/'original-qualification-shards'/group;folder.mkdir(parents=True)
                raw=profile.view.encoded(report);(folder/self.pipeline.SHARD_REPORT).write_bytes(raw)
                seal['report_sha256']=hashlib.sha256(raw).hexdigest()
                raw=profile.view.encoded(seal);(folder/self.pipeline.SHARD_SEAL).write_bytes(raw)
                binding.expected_shards[group]=hashlib.sha256(raw).hexdigest()
            report={'status':'PASS','phase':'complete','rust_comparison_status':'PASS',
                    'original_qualification_pipeline':{'shards':binding.expected_shards}}
            (self.output/'result.json').write_bytes(profile.view.encoded(report))
            binding.require_output();self.assertEqual(set(binding.admitted),profile.GROUPS)
            victim=self.output/'original-qualification-shards/system'/self.pipeline.SHARD_REPORT
            victim.unlink()
            with self.assertRaises(FileNotFoundError):binding.require_output()

    def test_private_fixture_rejects_missing_root_before_capture(self):
        s=profile.Selection(self.source,self.output,self.inventory);s.ensure(create=True)
        for kind in profile.KINDS:
            test,_,_=profile.paths(kind)
            child=subprocess.run([sys.executable,'-I','-B',str(s.private/test)],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5,check=False)
            self.assertNotEqual(child.returncode,0);self.assertEqual(child.stdout,b'')
            self.assertIn(b'explicit original source root',child.stderr)
        s.verify()

    def test_actual_params_consumer_body_admits_new_command_and_sha(self):
        function,base,_capture,_expected,_selection=self.qualification_fixture('batch_edit_params')
        value=function(self.source,base)
        self.assertEqual(value['status'],'PASS');self.assertEqual(value['refusal_controls'],12)
        self.assertEqual(value['relocations'],2)
        self.assertEqual(value['source_sha256']['tests/hia_native/test_batch_edit_params_original_evidence.py'],
                         profile.ORIGINAL['tests/hia_native/test_batch_edit_params_original_evidence.py']['sha256'])

    def test_actual_diff_consumer_body_admits_new_command_and_sha(self):
        function,base,_capture,_expected,_selection=self.qualification_fixture('batch_diff')
        value=function(self.source,base)
        self.assertEqual(value['status'],'PASS');self.assertEqual(value['refusal_controls'],12)
        self.assertEqual(value['relocations'],2)

    def test_params_consumer_retains_all_complete_stream_and_control_guards(self):
        function,base,capture,expected,selection=self.qualification_fixture('batch_edit_params')
        for filename,key,value in [('result.json','test_sha256',profile.ORIGINAL[profile.paths('batch_edit_params')[0]]['sha256']),
                                   ('result.json','refusal_controls',11),('result.json','failures',1)]:
            path=capture/filename;raw=path.read_bytes();changed=json.loads(raw);changed[key]=value
            path.write_bytes(profile.view.encoded(changed))
            try:
                with self.subTest(key=key),self.assertRaises(ValueError):function(self.source,base)
            finally:path.write_bytes(raw)
        path=base/'controls.process.json';raw=path.read_bytes()
        for key,value in [('command',[sys.executable,'-I','-B',str(self.source/profile.paths('batch_edit_params')[0])]),
                          ('timeout_seconds',181),('timed_out',True),('exit_code',False)]:
            changed=json.loads(raw);changed[key]=value;path.write_bytes(profile.view.encoded(changed))
            try:
                with self.subTest(key=key),self.assertRaises(ValueError):function(self.source,base)
            finally:path.write_bytes(raw)
        path=base/'controls.stderr';raw=path.read_bytes();path.write_bytes(raw+b'changed')
        try:
            with self.assertRaises(ValueError):function(self.source,base)
        finally:path.write_bytes(raw)

    def test_diff_consumer_retains_true_execution_receipt_and_all_two_relocations(self):
        function,base,capture,expected,selection=self.qualification_fixture('batch_diff')
        path=capture/'execution.json';raw=path.read_bytes()
        for key,value in [('command',[sys.executable,'-I','-B',str(self.source/profile.paths('batch_diff')[0])]),
                          ('source_root',str(self.root/'other')),
                          ('sources',{profile.paths('batch_diff')[0]:profile.ORIGINAL[profile.paths('batch_diff')[0]]['sha256']})]:
            changed=json.loads(raw);changed[key]=value;path.write_bytes(profile.view.encoded(changed))
            try:
                with self.subTest(key=key),self.assertRaises(ValueError):function(self.source,base)
            finally:path.write_bytes(raw)
        path=capture/'processes.json';raw=path.read_bytes();path.write_bytes(profile.view.encoded(json.loads(raw)[:1]))
        try:
            with self.assertRaisesRegex(ValueError,'process count'):function(self.source,base)
        finally:path.write_bytes(raw)
        path=capture/'worker.py';raw=path.read_bytes();path.write_bytes(raw+b'\n')
        try:
            with self.assertRaisesRegex(ValueError,'worker source'):function(self.source,base)
        finally:path.write_bytes(raw)


if __name__=='__main__':unittest.main(verbosity=2)

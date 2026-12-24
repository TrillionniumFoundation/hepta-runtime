#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls using temporary Git repositories and inert binary fixtures.

These tests never execute native images and do not produce release qualification.
"""
import copy
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('hia_release_bundle',ROOT/'scripts/hia_release_bundle.py')
release=importlib.util.module_from_spec(spec);spec.loader.exec_module(release)


class ReleaseSourceControls(unittest.TestCase):
    def setUp(self):
        self.root=Path(tempfile.mkdtemp(prefix='hia-release-controls-')).resolve()
        self.addCleanup(shutil.rmtree,self.root)
        self.core=self.root/'Core';self.runtime=self.root/'Runtime'
        self.git_env={**os.environ,'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
            'GIT_TERMINAL_PROMPT':'0','GIT_AUTHOR_DATE':'2026-12-21T00:00:00+00:00',
            'GIT_COMMITTER_DATE':'2026-12-21T00:00:00+00:00'}
        self.catalog=b'{"tools":[]}\n'
        self.core.mkdir();self.runtime.mkdir()
        self.write(self.core/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',self.catalog)
        self.write(self.core/'hepta/input.py',b'VALUE = 1\n')
        self.core_sha,self.core_tree=self.initialize(self.core)
        self.write(self.runtime/'src/mcp/hia_tool_catalog.json',self.catalog)
        self.write(self.runtime/'Cargo.toml',b'[package]\nname="fixture"\nversion="0.0.0"\n')
        self.write(self.runtime/'Cargo.lock',b'# fixture lock\n')
        self.write(self.runtime/'build.rs',b'fn main() {}\n')
        self.write(self.runtime/'vendor/decoder.rs',b'// source fixture\n')
        self.write(self.runtime/'hia/input.bin',b'\x00\x01source')
        selected=json.loads((ROOT/release.CONTRACT).read_bytes())
        selected['core'].update(commit=self.core_sha,tree=self.core_tree)
        self.write(self.runtime/release.CONTRACT,release.canonical(selected))
        self.runtime_sha,self.runtime_tree=self.initialize(self.runtime)
        self.github={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':'TrillionniumFoundation/hepta-runtime',
            'GITHUB_SHA':self.runtime_sha,'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}

    def write(self,path,raw,mode=0o644):
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(mode)

    def git(self,root,*args):
        return subprocess.check_output(['git','-c','core.hooksPath=/dev/null','-C',str(root),*args],
            env=self.git_env,stderr=subprocess.PIPE).decode().strip()

    def initialize(self,root):
        self.git(root,'init','-q');return self.commit(root)

    def commit(self,root):
        self.git(root,'add','--all')
        self.git(root,'-c','user.name=Release fixture','-c','user.email=fixture@example.invalid',
                 'commit','-q','-m','temporary source fixture')
        return self.git(root,'rev-parse','HEAD'),self.git(root,'rev-parse','HEAD^{tree}')

    def source(self):
        return release.snapshot(self.runtime,self.core,self.runtime_sha)

    def fixture_build(self):
        directory=self.root/'transferred';directory.mkdir()
        source=self.source();source_raw=release.canonical(source)
        header=bytearray(128);header[:6]=b'\x7fELF\x02\x01';header[18:20]=(62).to_bytes(2,'little')
        files={}
        for index,name in enumerate(release.BINARIES):
            raw=bytes(header)+bytes([index]);self.write(directory/name,raw)
            files[name]={**release.pin(raw),'mode':'0755'}
        with patch.dict(os.environ,self.github):context=release.workflow_context(self.runtime_sha)
        build={'schema':release.SCHEMA+'.build','workflow':context,'source_before':release.pin(source_raw),
            'source':source,'build':release.contract(self.runtime)[0]['build'],'files':files,
            'cargo_lock':release.pin((self.runtime/'Cargo.lock').read_bytes()),'whole_release_qualified':False}
        build['cargo_output_observations']={name:{'path':'target/release/'+name,**row,
            'observed_links':1,'device':(directory/name).stat().st_dev,'inode':(directory/name).stat().st_ino,
            'capture':'stable-readonly-descriptor','private_copy_links':1} for name,row in files.items()}
        build['jobctl_argument_refusal']={'scope':'extra argument refused before privileged control',
            'timeout_seconds':5,'binary':{k:files['hepta-runtime-jobctl'][k] for k in ('bytes','sha256')},
            'returncode':1,'stdout':release.pin(b''),
            'stderr':release.pin(b'jobctl: control requires exact no-argument sudo capability\n')}
        self.write(directory/'build.json',release.canonical(build))
        self.write(directory/'source-before.json',source_raw)
        return directory,build

    def test_full_tree_covers_build_vendor_and_native_inputs(self):
        result=self.source();names={r['path'] for r in result['sources']['runtime']['files']}
        self.assertTrue({'build.rs','vendor/decoder.rs','hia/input.bin',release.CONTRACT}<=names)
        self.assertEqual(result['sources']['hepta']['tree'],self.core_tree)
        self.assertEqual(result['catalog'],release.pin(self.catalog))

    def test_assume_unchanged_cannot_hide_modified_build_input(self):
        self.git(self.runtime,'update-index','--assume-unchanged','build.rs')
        self.write(self.runtime/'build.rs',b'fn main() { panic!("changed"); }\n')
        self.assertEqual(self.git(self.runtime,'status','--porcelain','--untracked-files=no'),'')
        with self.assertRaisesRegex(ValueError,'actual source bytes'):self.source()

    def test_skip_worktree_cannot_hide_modified_native_input(self):
        self.git(self.runtime,'update-index','--skip-worktree','hia/input.bin')
        self.write(self.runtime/'hia/input.bin',b'changed')
        with self.assertRaisesRegex(ValueError,'actual source bytes'):self.source()

    def test_source_mode_and_foreign_commit_are_refused(self):
        (self.core/'hepta/input.py').chmod(0o755)
        with self.assertRaisesRegex(ValueError,'actual source bytes or mode'):self.source()
        with self.assertRaisesRegex(ValueError,'source HEAD'):
            release.capture_tree(self.runtime,'0'*40)

    def test_committed_catalog_drift_between_pair_is_refused(self):
        self.write(self.runtime/'src/mcp/hia_tool_catalog.json',b'{"tools":[1]}\n')
        self.runtime_sha,_=self.commit(self.runtime)
        with self.assertRaisesRegex(ValueError,'catalog bytes differ'):self.source()

    def test_floating_core_and_changed_execution_budget_are_refused(self):
        path=self.runtime/release.CONTRACT;original=path.read_bytes()
        for key,value in [('commit','main'),('tree','1'*7)]:
            selected=json.loads(original);selected['core'][key]=value;self.write(path,release.canonical(selected))
            with self.assertRaises(ValueError):release.contract(self.runtime)
        selected=json.loads(original);selected['qualification']['cold_seconds']=181
        self.write(path,release.canonical(selected))
        with self.assertRaises(ValueError):release.contract(self.runtime)

    def test_symlink_hardlink_and_fifo_are_refused_before_read(self):
        regular=self.root/'regular';self.write(regular,b'input')
        alias=self.root/'alias';alias.symlink_to(regular)
        with self.assertRaises(ValueError):release.regular(alias)
        alias.unlink();os.link(regular,alias)
        with self.assertRaises(ValueError):release.regular(alias)
        alias.unlink();os.mkfifo(alias)
        with self.assertRaises(ValueError):release.regular(alias)

    def test_duplicate_json_and_output_overwrite_are_refused(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):release.decode(b'{"x":1,"x":2}')
        path=self.root/'kept';self.write(path,b'original',0o600)
        with self.assertRaises(FileExistsError):release.write_new(path,b'replacement')
        self.assertEqual(path.read_bytes(),b'original')

    def cargo_fixture(self):
        outputs={}
        for index,name in enumerate(release.BINARIES):
            header=bytearray(128);header[:6]=b'\x7fELF\x02\x01';header[18:20]=(62).to_bytes(2,'little')
            raw=bytes(header)+bytes([index]);path=self.runtime/'target/release'/name
            self.write(path,raw,0o755);alias=path.parent/'deps'/(name+'-inert')
            alias.parent.mkdir(exist_ok=True);os.link(path,alias)
            outputs[name]=(path,alias,raw,release.identity(path.stat()))
        return outputs

    def test_fixed_cargo_aliases_are_captured_without_relaxing_ordinary_inputs(self):
        outputs=self.cargo_fixture()
        for name,(path,alias,raw,before) in outputs.items():
            with self.assertRaises(ValueError):release.regular(path)
            fd,captured,info=release.opened_cargo_binary(self.runtime,name)
            try:
                self.assertEqual(captured,raw);self.assertEqual(info.st_nlink,2)
                self.assertEqual(release.identity(os.fstat(fd)),before)
                self.assertEqual(release.identity(alias.stat()),before)
            finally:os.close(fd)
            self.assertEqual(release.identity(path.stat()),before)
        with self.assertRaises(ValueError):release.opened_cargo_binary(self.runtime,'unselected')

    def test_mutated_cargo_hardlink_is_refused_and_capture_descriptor_closes(self):
        path,alias,raw,before=self.cargo_fixture()['hepta-runtime']
        original_read=os.read;captured=[]
        def mutate(fd,size):
            result=original_read(fd,size)
            if not captured:
                captured.append(fd);alias.write_bytes(raw[:-1]+b'changed')
            return result
        with patch.object(release.os,'read',mutate),self.assertRaisesRegex(ValueError,'Cargo output'):
            release.opened_cargo_binary(self.runtime,'hepta-runtime')
        self.assertEqual(len(captured),1)
        with self.assertRaises(OSError):os.fstat(captured[0])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o755)

    def test_replaced_cargo_path_never_changes_foreign_permissions(self):
        path,alias,raw,before=self.cargo_fixture()['hepta-runtime']
        foreign=self.root/'foreign';self.write(foreign,b'foreign bytes',0o640)
        original_open=os.open;captured=[]
        def replace(value,*args,**kwargs):
            fd=original_open(value,*args,**kwargs)
            if Path(value)==path:
                captured.append(fd);path.unlink();path.symlink_to(foreign)
            return fd
        with patch.object(release.os,'open',replace),self.assertRaisesRegex(ValueError,'Cargo output'):
            release.opened_cargo_binary(self.runtime,'hepta-runtime')
        self.assertEqual(foreign.read_bytes(),b'foreign bytes')
        self.assertEqual(stat.S_IMODE(foreign.stat().st_mode),0o640)
        with self.assertRaises(OSError):os.fstat(captured[0])

    def test_original_cargo_executable_mode_is_not_repaired_in_place(self):
        path,alias,raw,before=self.cargo_fixture()['hepta-runtime']
        for mode in (0o700,0o644,0o4755):
            path.chmod(mode)
            with self.subTest(mode=mode),self.assertRaises(ValueError):
                release.opened_cargo_binary(self.runtime,'hepta-runtime')
            self.assertEqual(stat.S_IMODE(alias.stat().st_mode),mode)

    def test_build_capture_probes_only_new_private_copy_and_preserves_cargo_aliases(self):
        outputs=self.cargo_fixture();before_path=self.root/'before.json'
        self.write(before_path,release.canonical(self.source()));output=self.root/'private-build'
        original_run=subprocess.run;original_output=subprocess.check_output;probed=[]
        def run(args,*pos,**kwargs):
            if args==[str(output/'hepta-runtime-jobctl'),'--help']:
                path=Path(args[0]);info=path.stat();probed.append(path)
                self.assertEqual(info.st_nlink,1);self.assertEqual(stat.S_IMODE(info.st_mode),0o755)
                self.assertEqual(path.read_bytes(),outputs['hepta-runtime-jobctl'][2])
                self.assertEqual(kwargs,{'input':b'','capture_output':True,'timeout':5,'check':False})
                return subprocess.CompletedProcess(args,1,b'',b'jobctl: control requires exact no-argument sudo capability\n')
            self.assertNotIn(args[0],[str(item[0]) for item in outputs.values()])
            return original_run(args,*pos,**kwargs)
        def version(args,*pos,**kwargs):
            if args[0] in ('rustc','cargo'):return 'inert version fixture\n'
            return original_output(args,*pos,**kwargs)
        env={**self.github,'HEPTA_HIA_PENDING_VIEW_PROFILE':'reference','HEPTA_HIA_BUILD_CONTRACT_PROFILE':'default'}
        with patch.dict(os.environ,env,clear=True),patch.object(release.subprocess,'run',run),\
                patch.object(release.subprocess,'check_output',version):
            report=release.record_build(self.runtime,self.core,self.runtime_sha,before_path,output)
            release.admit_build(self.runtime,self.core,self.runtime_sha,output)
        self.assertEqual(probed,[output/'hepta-runtime-jobctl'])
        for name,(path,alias,raw,before) in outputs.items():
            self.assertEqual(release.identity(path.stat()),before)
            self.assertEqual(release.identity(alias.stat()),before)
            self.assertEqual(release.regular(output/name),raw)
            self.assertEqual((output/name).stat().st_nlink,1)
            observation=report['cargo_output_observations'][name]
            self.assertEqual(observation['observed_links'],2)
            self.assertEqual(observation['capture'],'stable-readonly-descriptor')
        self.assertFalse(report['whole_release_qualified'])

    def test_build_admission_requires_both_original_capture_observations(self):
        directory,build=self.fixture_build();original=(directory/'build.json').read_bytes()
        for mutate in (lambda value:value.pop('cargo_output_observations'),
                       lambda value:value['cargo_output_observations'].pop('hepta-runtime'),
                       lambda value:value['cargo_output_observations']['hepta-runtime'].update(private_copy_links=2),
                       lambda value:value['cargo_output_observations']['hepta-runtime'].update(sha256='0'*64)):
            changed=json.loads(original);mutate(changed);self.write(directory/'build.json',release.canonical(changed))
            with patch.dict(os.environ,self.github),self.assertRaises(ValueError):
                release.admit_build(self.runtime,self.core,self.runtime_sha,directory,True)

    def test_transferred_modes_are_restored_only_after_both_pins_match(self):
        directory,build=self.fixture_build()
        with patch.dict(os.environ,self.github):
            actual,_=release.admit_build(self.runtime,self.core,self.runtime_sha,directory,True)
        self.assertEqual(actual,build)
        self.assertTrue(all(stat.S_IMODE((directory/n).stat().st_mode)==0o755 for n in release.BINARIES))

    def test_second_binary_tamper_keeps_first_nonexecutable(self):
        directory,_=self.fixture_build();second=directory/release.BINARIES[1]
        self.write(second,second.read_bytes()+b'changed')
        with patch.dict(os.environ,self.github),self.assertRaisesRegex(ValueError,'binary differs'):
            release.admit_build(self.runtime,self.core,self.runtime_sha,directory,True)
        self.assertEqual(stat.S_IMODE((directory/release.BINARIES[0]).stat().st_mode),0o644)

    def test_other_workflow_attempt_cannot_supply_build(self):
        directory,_=self.fixture_build()
        with patch.dict(os.environ,{**self.github,'GITHUB_RUN_ATTEMPT':'2'}),self.assertRaises(ValueError):
            release.admit_build(self.runtime,self.core,self.runtime_sha,directory,True)

    def test_changed_source_after_binary_build_is_refused(self):
        directory,_=self.fixture_build();self.write(self.runtime/'vendor/decoder.rs',b'new source\n')
        with patch.dict(os.environ,self.github),self.assertRaises(ValueError):
            release.admit_build(self.runtime,self.core,self.runtime_sha,directory,True)

    def mcp_fixture(self):
        sources={'runtime':{'commit':self.runtime_sha,'tree':self.runtime_tree},
                 'hepta':{'commit':self.core_sha,'tree':self.core_tree}}
        binding={'compiler_sha256':'c'*64}
        report={'schema':'hepta.runtime.hia-native-helper-integration.v1','status':'PASS',
            'sources':sources,'sources_after':copy.deepcopy(sources),'runtime_binary_sha256':'a'*64,
            'cold_report_sha256':'b'*64,'cold_source_binding':binding,'cleanup_errors':[],
            'checks':{name:True for name in release.MCP_REQUIRED},'installation':{'catalog_sha256':'d'*64},
            'scope':{'worker_json_and_journal':'hosted_python','whole_worker_native':False,'production_deployed':False}}
        args=(sources,'a'*64,'d'*64,'b'*64,binding)
        return report,args

    def test_original_mcp_binary_pair_and_cold_binding_are_required(self):
        original,args=self.mcp_fixture();release.validate_mcp(original,*args)
        for field,value in [('runtime_binary_sha256','e'*64),('cold_report_sha256','e'*64),
                            ('status','HOLD'),('cleanup_errors',['unreaped']),('cold_source_binding',{})]:
            with self.subTest(field=field):
                changed=copy.deepcopy(original);changed[field]=value
                with self.assertRaises(ValueError):release.validate_mcp(changed,*args)
        changed=copy.deepcopy(original);changed['sources_after']['runtime']['commit']='f'*40
        with self.assertRaises(ValueError):release.validate_mcp(changed,*args)

    def test_each_original_cli_consumer_and_recovery_check_is_required(self):
        original,args=self.mcp_fixture()
        for name in release.MCP_REQUIRED:
            with self.subTest(check=name):
                changed=copy.deepcopy(original);del changed['checks'][name]
                with self.assertRaises(ValueError):release.validate_mcp(changed,*args)
        changed=copy.deepcopy(original);changed['scope']['whole_worker_native']=True
        with self.assertRaises(ValueError):release.validate_mcp(changed,*args)

    def test_archive_preserves_all_selected_bytes_and_modes(self):
        output=self.root/'out';output.mkdir();bundle=output/'bundle';bundle.mkdir()
        entries={'bin/fixture':(b'inert fixture',0o500),'core/source/input':(b'source fixture',0o644)}
        files={}
        for name,(raw,mode) in entries.items():
            self.write(bundle/name,raw,mode);files[name]={**release.pin(raw),'mode':format(mode,'04o')}
        report={'schema':'test-only.inert-archive.v1','files':files,'scope':{'actual_release_binary_qualified':False}}
        receipt=release.seal_bundle(output,bundle,report)
        self.assertEqual(receipt['members'],3)
        with tarfile.open(output/'hepta-core-runtime-release.tar.gz','r:gz') as archive:
            self.assertEqual({m.name for m in archive.getmembers()},
                {'hepta-core-runtime/'+n for n in (*files,'manifest.json')})
            for name,(raw,mode) in entries.items():
                member=archive.getmember('hepta-core-runtime/'+name)
                self.assertEqual(archive.extractfile(member).read(),raw)
                self.assertEqual((member.mode,member.uid,member.gid,member.mtime),(mode,0,0,0))

    def test_changed_staged_mode_does_not_emit_success_receipt(self):
        output=self.root/'out';output.mkdir();bundle=output/'bundle';bundle.mkdir()
        self.write(bundle/'input',b'unchanged',0o600)
        report={'files':{'input':{**release.pin(b'unchanged'),'mode':'0400'}},'scope':{}}
        with self.assertRaisesRegex(ValueError,'bytes or mode changed'):
            release.seal_bundle(output,bundle,report)
        self.assertFalse((output/'archive.json').exists())

    def test_replaced_binary_path_never_changes_foreign_mode(self):
        directory,_=self.fixture_build();first=directory/'hepta-runtime'
        foreign=self.root/'unrelated';self.write(foreign,b'inert unrelated file',0o644)
        actual_fchmod=os.fchmod;captured=[]
        def replace_at_fchmod(fd,mode):
            if not captured:
                captured.append(fd);first.rename(directory/'original-admitted-file')
                first.symlink_to(foreign)
            return actual_fchmod(fd,mode)
        with patch.dict(os.environ,self.github),patch.object(release.os,'fchmod',replace_at_fchmod):
            with self.assertRaisesRegex(ValueError,'admitted object'):
                release.admit_build(self.runtime,self.core,self.runtime_sha,directory,True)
        self.assertTrue(captured)
        self.assertEqual(stat.S_IMODE(foreign.stat().st_mode),0o644)
        self.assertEqual(stat.S_IMODE((directory/'hepta-runtime-jobctl').stat().st_mode),0o644)
        with self.assertRaises(OSError):os.fstat(captured[0])

    def archive_fixture(self):
        output=self.root/'out';output.mkdir();bundle=output/'bundle';bundle.mkdir()
        raw=b'inert source';self.write(bundle/'input',raw,0o644)
        return output,bundle,{'files':{'input':{**release.pin(raw),'mode':'0644'}},
                             'scope':{'actual_release_binary_qualified':False}}

    def test_changed_staged_manifest_does_not_emit_success_receipt(self):
        output,bundle,report=self.archive_fixture();actual_regular=release.regular;changed=[]
        def mutate(path,limit=256 << 20):
            if Path(path)==bundle/'manifest.json' and not changed:
                value=json.loads(Path(path).read_bytes());value['scope']['actual_release_binary_qualified']=True
                Path(path).write_bytes(release.canonical(value));changed.append(True)
            return actual_regular(path,limit)
        with patch.object(release,'regular',mutate):
            with self.assertRaisesRegex(ValueError,'staged manifest'):
                release.seal_bundle(output,bundle,report)
        self.assertTrue(changed);self.assertFalse((output/'archive.json').exists())

    def test_changed_output_manifest_before_receipt_is_refused(self):
        output,bundle,report=self.archive_fixture();actual_regular=release.regular;changed=[]
        def mutate(path,limit=256 << 20):
            if Path(path)==output/'manifest.json' and not changed:
                Path(path).write_bytes(b'{}\n');changed.append(True)
            return actual_regular(path,limit)
        with patch.object(release,'regular',mutate):
            with self.assertRaisesRegex(ValueError,'original release manifest changed'):
                release.seal_bundle(output,bundle,report)
        self.assertTrue(changed);self.assertFalse((output/'archive.json').exists())

    def test_changed_archive_and_staged_member_still_refuses_original_pin(self):
        output,bundle,report=self.archive_fixture();actual_regular=release.regular;changed=[]
        archive_path=output/'hepta-core-runtime-release.tar.gz'
        def mutate(path,limit=256 << 20):
            if Path(path)==archive_path and not changed:
                with tarfile.open(archive_path,'r:gz') as original:
                    entries=[(m,original.extractfile(m).read()) for m in original.getmembers()]
                replacement=io.BytesIO()
                with tarfile.open(fileobj=replacement,mode='w:gz') as archive:
                    for member,raw in entries:
                        if member.name=='hepta-core-runtime/input':
                            raw=b'changed inert source';member.size=len(raw)
                            (bundle/'input').write_bytes(raw)
                        archive.addfile(member,io.BytesIO(raw))
                archive_path.write_bytes(replacement.getvalue());changed.append(True)
            return actual_regular(path,limit)
        with patch.object(release,'regular',mutate):
            with self.assertRaisesRegex(ValueError,'original selected bytes'):
                release.seal_bundle(output,bundle,report)
        self.assertTrue(changed);self.assertFalse((output/'archive.json').exists())


class ColdNestedReportRetentionTests(unittest.TestCase):
    """Retention controls; these inert bytes never confer cold qualification."""

    def setUp(self):
        self.root=Path(tempfile.mkdtemp(prefix='hia-cold-retention-')).resolve()
        self.addCleanup(shutil.rmtree,self.root)
        self.evidence=self.root/'evidence';self.evidence.mkdir()
        self.directory=self.evidence/'cold.cold';self.directory.mkdir()
        self.path=self.directory/'qualification.json'

    def fixture(self,raw=b'{"inert_retention_fixture":true}\n'):
        self.path.write_bytes(raw)
        digest=release.pin(raw)['sha256']
        return raw,{'nested_report':str(self.path),'nested_report_sha256':digest},{'nested_report_sha256':digest}

    def test_complete_report_above_32_mib_is_retained_and_archived_byte_exactly(self):
        raw,cold,binding=self.fixture(b' '*((32 << 20)+1)+b'{"inert_retention_fixture":true}\n')
        with self.assertRaisesRegex(ValueError,'bounded ordinary input'):
            release.regular(self.path,32 << 20)
        retained=release.retain_cold_nested_report(self.evidence,cold,binding)
        self.assertEqual(retained,raw)
        self.assertEqual(release.retain_cold_nested_report(self.evidence,cold,binding),raw)
        output=self.root/'output';output.mkdir();bundle=output/'bundle';bundle.mkdir()
        target=bundle/'qualification/cold-nested.json';target.parent.mkdir()
        release.write_new(target,retained)
        report={'files':{'qualification/cold-nested.json':{**release.pin(raw),'mode':'0600'}},
                'scope':{'actual_release_binary_qualified':False}}
        receipt=release.seal_bundle(output,bundle,report)
        self.assertEqual(receipt['members'],2)
        with tarfile.open(output/'hepta-core-runtime-release.tar.gz','r:gz') as archive:
            self.assertEqual(archive.extractfile('hepta-core-runtime/qualification/cold-nested.json').read(),raw)

    def test_format_limit_plus_one_refuses_before_open(self):
        _,cold,binding=self.fixture()
        with self.path.open('r+b') as stream:stream.truncate(release.COLD_NESTED_REPORT_LIMIT+1)
        with patch.object(release.os,'open',side_effect=AssertionError('oversize file must not open')):
            with self.assertRaisesRegex(ValueError,'bounded ordinary input'):
                release.retain_cold_nested_report(self.evidence,cold,binding)

    def test_both_original_admission_pins_are_required_before_read(self):
        _,cold,binding=self.fixture()
        cases=[({},binding),(cold,{}),(cold,{'nested_report_sha256':'0'*64}),
               ({**cold,'nested_report_sha256':'A'*64},{'nested_report_sha256':'A'*64}),
               ({**cold,'nested_report_sha256':True},{'nested_report_sha256':True}),
               ({**cold,'nested_report_sha256':'f'*63},{'nested_report_sha256':'f'*63})]
        for selected,admitted in cases:
            with self.subTest(selected=selected,admitted=admitted),patch.object(release,'regular',
                    side_effect=AssertionError('unbound bytes must not be read')):
                with self.assertRaisesRegex(ValueError,'admission pin'):
                    release.retain_cold_nested_report(self.evidence,selected,admitted)

    def test_changed_original_bytes_refuse_after_initial_capture(self):
        raw,cold,binding=self.fixture()
        self.assertEqual(release.retain_cold_nested_report(self.evidence,cold,binding),raw)
        for altered in (raw[:-1]+b' ',raw[:-1],raw+b' '):
            self.path.write_bytes(altered)
            with self.subTest(bytes=len(altered)),self.assertRaisesRegex(ValueError,'bytes changed'):
                release.retain_cold_nested_report(self.evidence,cold,binding)

    def test_original_cold_directory_is_required_before_read(self):
        raw,cold,binding=self.fixture()
        sibling=self.evidence/'cold.cold-foreign';sibling.mkdir()
        foreign=sibling/'qualification.json';foreign.write_bytes(raw)
        for name in (str(foreign),'relative/cold.cold/qualification.json'):
            with self.subTest(name=name),patch.object(release,'regular',
                    side_effect=AssertionError('foreign bytes must not be read')):
                with self.assertRaisesRegex(ValueError,'cold directory'):
                    release.retain_cold_nested_report(self.evidence,{**cold,'nested_report':name},binding)

    def test_symlink_hardlink_and_fifo_remain_refused(self):
        raw,cold,binding=self.fixture()
        other=self.directory/'other.json';other.write_bytes(raw)
        for kind in ('symlink','hardlink','fifo'):
            self.path.unlink()
            if kind=='symlink':self.path.symlink_to(other)
            elif kind=='hardlink':os.link(other,self.path)
            else:os.mkfifo(self.path)
            with self.subTest(kind=kind),patch.object(release.os,'open',
                    side_effect=AssertionError('non-ordinary bytes must not open')):
                with self.assertRaises(ValueError):release.retain_cold_nested_report(self.evidence,cold,binding)

    def test_changed_file_during_capture_refuses_and_closes_its_descriptor(self):
        raw,cold,binding=self.fixture()
        original_read=os.read;observed=[]
        def mutate(fd,size):
            part=original_read(fd,size)
            if not observed:
                observed.append(fd);self.path.write_bytes(raw+b'changed during capture')
            return part
        with patch.object(release.os,'read',mutate),self.assertRaisesRegex(ValueError,'input grew|input changed'):
            release.retain_cold_nested_report(self.evidence,cold,binding)
        self.assertEqual(len(observed),1)
        with self.assertRaises(OSError):os.fstat(observed[0])

    def package_fixture(self):
        # Only the staging orchestration is under test.  Admission authorities
        # are inert stubs; no native/compiler/qualification code is executed.
        raw,cold,binding=self.fixture()
        runtime=self.root/'Runtime';core=self.root/'Core';build_dir=self.root/'build'
        formal_dir=self.root/'formal';output=self.root/'out'
        for root in (runtime,core,build_dir,formal_dir):root.mkdir()
        def put(path,raw):
            path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        formal=b"def admit_all(*args):\n    return {'profiles':{}}\n"
        inspector=(b"from pathlib import Path\nimport json\nfrom hashlib import sha256\n"
                   b"def admit_cold_compiler(core, report):\n"
                   b"    raw=report.read_bytes();cold=json.loads(raw);compiler=report.parent/'cold.cold/B3'\n"
                   b"    return (compiler,raw,{'nested_report_sha256':cold['nested_report_sha256'],"
                   b"'compiler_sha256':sha256(compiler.read_bytes()).hexdigest()})\n")
        source={'sources':{},'catalog':release.pin(b'inert catalog')}
        names={'runtime':{'scripts/hia_release_formal.py':formal,
                          'tests/hia_native_helper_mcp_integration.py':inspector},
               'hepta':{'docs/HIA_SELFHOST_LANGUAGE_COVERAGE.json':b'inert inventory'}}
        # Only staging is exercised here; the original execution admissions stay
        # explicit inert stubs. Include the actual new source import closure.
        helper_path=ROOT/'deploy/release_package.py'
        namespace={'__file__':str(helper_path),'__name__':'_fixture_operator_client'}
        exec(compile(helper_path.read_bytes(),str(helper_path),'exec'),namespace)
        for member in namespace['SOURCE_REQUIRED']:
            names['runtime'][member]=(ROOT/member).read_bytes()
        for kind,root in (('runtime',runtime),('hepta',core)):
            rows=[]
            for name,data in names[kind].items():
                put(root/name,data);rows.append({'path':name,**release.pin(data),'mode':'100644'})
            source['sources'][kind]={'commit':'a'*40,'tree':'b'*40,'files':rows}
        cold.update(profile='inert profile',source_manifest={name:release.pin(data)['sha256']
                    for name,data in names['hepta'].items()})
        put(self.evidence/'cold.json',release.canonical(cold));put(self.directory/'B3',b'inert B3')
        binding['compiler_sha256']=release.pin(b'inert B3')['sha256']
        language={'schema':'hepta.hia.selfhost-language-qualification.v1',
                  'status':'SELFHOST_LANGUAGE_COVERAGE_PASS','profile':cold['profile'],
                  'source_manifest':cold['source_manifest'],'checks':{'inert':True},
                  'inventory_sha256':cold['source_manifest']['docs/HIA_SELFHOST_LANGUAGE_COVERAGE.json']}
        language_raw=release.canonical(language);put(self.evidence/'language.json',language_raw)
        put(self.evidence/'language.assertions.json',release.canonical({
            'schema':'hepta.hia.selfhost-language-native-assertions.v1','report_sha256':release.pin(language_raw)['sha256'],
            'passed':True,'tests_run':10,'failures':[],'errors':[],'skipped':[]}))
        files={}
        for name in release.BINARIES:
            put(build_dir/name,b'inert binary');files[name]={**release.pin(b'inert binary'),'mode':'0755'}
        sources={name:{key:row[key] for key in ('commit','tree')} for name,row in source['sources'].items()}
        mcp={'schema':'hepta.runtime.hia-native-helper-integration.v1','status':'PASS',
             'sources':sources,'sources_after':sources,'runtime_binary_sha256':files['hepta-runtime']['sha256'],
             'cold_report_sha256':release.pin((self.evidence/'cold.json').read_bytes())['sha256'],
             'cold_source_binding':binding,'cleanup_errors':[],'checks':dict.fromkeys(release.MCP_REQUIRED,True),
             'installation':{'catalog_sha256':source['catalog']['sha256']},
             'scope':{'worker_json_and_journal':'hosted_python','whole_worker_native':False,'production_deployed':False},
             'client_sha256':release.pin(inspector)['sha256']}
        put(self.evidence/'mcp/report.json',release.canonical(mcp));put(self.evidence/'mcp/calls.jsonl',b'inert calls\n')
        build={'source':source,'files':files}
        return (runtime,core,'a'*40,build_dir,self.evidence,output,formal_dir),build,source,raw

    def run_inert_package(self,args,build,source):
        with (patch.object(release,'admit_build',return_value=(build,b'inert build')),
             patch.object(release,'contract',return_value=({'profile':'inert profile'},b'inert contract')),
             patch.object(release,'snapshot',return_value=source),
              patch.object(release,'seal_bundle',side_effect=AssertionError('changed input must not be sealed'))):
            release.package(*args)

    def test_package_refuses_initial_drift_before_creating_output(self):
        args,build,source,raw=self.package_fixture();self.path.write_bytes(raw+b'changed')
        with self.assertRaisesRegex(ValueError,'nested report bytes changed'):
            self.run_inert_package(args,build,source)
        self.assertFalse(args[5].exists())

    def test_package_rechecks_original_after_staging_and_never_seals_drift(self):
        args,build,source,raw=self.package_fixture();original=release.write_new;changed=[]
        def mutate(path,data,mode=0o600):
            original(path,data,mode)
            if Path(path)==args[5]/'bundle/qualification/cold-nested.json':
                self.path.write_bytes(raw+b'changed after staging');changed.append(True)
        with patch.object(release,'write_new',mutate),self.assertRaisesRegex(ValueError,'nested report bytes changed'):
            self.run_inert_package(args,build,source)
        self.assertEqual(changed,[True])
        self.assertFalse((args[5]/'archive.json').exists())


class ColdCompilerRetentionTests(unittest.TestCase):
    """Exercise original package staging with inert, explicitly pinned B3 bytes."""

    def fixture(self):
        fixture=ColdNestedReportRetentionTests('test_package_refuses_initial_drift_before_creating_output')
        fixture.setUp();self.addCleanup(fixture.doCleanups)
        args,build,source,_=fixture.package_fixture()
        compiler=fixture.directory/'B3'
        return args,build,source,compiler,compiler.read_bytes()

    def run_package(self,args,build,source,seal):
        with (patch.object(release,'admit_build',return_value=(build,b'inert build')),
              patch.object(release,'contract',return_value=({'profile':'inert profile'},b'inert contract')),
              patch.object(release,'snapshot',return_value=source),
              patch.object(release,'seal_bundle',side_effect=seal)):
            return release.package(*args)

    def assert_closed(self,descriptors):
        self.assertTrue(descriptors)
        for fd in descriptors:
            with self.assertRaises(OSError) as caught:os.fstat(fd)
            self.assertEqual(caught.exception.errno,errno.EBADF)

    def test_original_admitted_bytes_are_staged_and_reported(self):
        args,build,source,compiler,raw=self.fixture();opened=[];sealed=[]
        original=release.opened_regular
        def capture(path,*rest):
            result=original(path,*rest)
            if Path(path)==compiler:opened.append(result[0])
            return result
        def seal(output,bundle,report):
            self.assert_closed(opened)
            self.assertEqual((bundle/'core/cold-B3.bin').read_bytes(),raw)
            self.assertEqual(report['qualification']['cold_B3'],release.pin(raw))
            self.assertEqual(report['files']['core/cold-B3.bin'],{**release.pin(raw),'mode':'0400'})
            self.assertEqual(stat.S_IMODE((bundle/'core/cold-B3.bin').stat().st_mode),0o400)
            sealed.append(True);return {'inert_seal_observed':True}
        with patch.object(release,'opened_regular',capture):
            self.assertEqual(self.run_package(args,build,source,seal),{'inert_seal_observed':True})
        self.assertEqual(sealed,[True]);self.assert_closed(opened)
        self.assertFalse((args[5]/'archive.json').exists())

    def test_mismatched_compiler_capture_refuses_before_output(self):
        args,build,source,compiler,raw=self.fixture();changed=[];sealed=[];opened=[]
        original=release.opened_regular
        def capture(path,*rest):
            if Path(path)==compiler and not changed:
                compiler.write_bytes(b'BAD B3!!');changed.append(True)
            result=original(path,*rest)
            if Path(path)==compiler:opened.append(result[0])
            return result
        with patch.object(release,'opened_regular',capture),self.assertRaisesRegex(ValueError,'original cold compiler'):
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertEqual(len(raw),8);self.assertEqual(changed,[True]);self.assertEqual(sealed,[])
        self.assertFalse(args[5].exists());self.assert_closed(opened)

    def test_changed_admitted_compiler_before_staging_is_refused(self):
        args,build,source,compiler,raw=self.fixture();changed=[];sealed=[]
        original=release.validate_mcp
        def validate(*parameters):
            original(*parameters)
            self.assertEqual(parameters[-1]['compiler_sha256'],release.pin(raw)['sha256'])
            compiler.write_bytes(b'BAD B3!!');changed.append(True)
        with patch.object(release,'validate_mcp',validate),self.assertRaisesRegex(ValueError,'original cold compiler'):
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertEqual(changed,[True]);self.assertEqual(sealed,[])
        self.assertEqual((args[5]/'bundle/core/cold-B3.bin').read_bytes(),raw)
        self.assertFalse((args[5]/'archive.json').exists())

    def test_same_bytes_new_inode_after_admission_is_refused(self):
        args,build,source,compiler,raw=self.fixture();sealed=[];opened=[]
        original_validate=release.validate_mcp;original_open=release.opened_regular
        original_inode=compiler.stat().st_ino
        def capture(path,*rest):
            result=original_open(path,*rest)
            if Path(path)==compiler:opened.append(result[0])
            return result
        def validate(*parameters):
            original_validate(*parameters)
            replacement=compiler.with_name('replacement');replacement.write_bytes(raw)
            os.replace(replacement,compiler)
            self.assertNotEqual(compiler.stat().st_ino,original_inode)
        with (patch.object(release,'opened_regular',capture),patch.object(release,'validate_mcp',validate),
              self.assertRaisesRegex(ValueError,'original cold compiler')):
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertEqual(compiler.read_bytes(),raw);self.assertEqual(sealed,[]);self.assert_closed(opened)

    def test_same_object_same_length_write_during_staging_is_refused(self):
        args,build,source,compiler,raw=self.fixture();changed=[];sealed=[]
        original=release.write_new;inode=compiler.stat().st_ino
        def write(path,data,mode=0o600):
            original(path,data,mode)
            if Path(path)==args[5]/'bundle/core/cold-B3.bin':
                compiler.write_bytes(b'BAD B3!!');changed.append(True)
        with patch.object(release,'write_new',write),self.assertRaisesRegex(ValueError,'original cold compiler'):
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertEqual(compiler.stat().st_ino,inode);self.assertEqual(compiler.stat().st_size,len(raw))
        self.assertEqual(changed,[True]);self.assertEqual(sealed,[])
        self.assertEqual((args[5]/'bundle/core/cold-B3.bin').read_bytes(),raw)

    def test_original_compiler_pin_is_required_before_output(self):
        for value in (None,True,'A'*64,'f'*63,'0'*64):
            with self.subTest(value=value):
                args,build,source,compiler,_=self.fixture();sealed=[]
                path=args[0]/'tests/hia_native_helper_mcp_integration.py'
                raw=path.read_bytes();old=b"'compiler_sha256':sha256(compiler.read_bytes()).hexdigest()"
                self.assertEqual(raw.count(old),1)
                raw=raw.replace(old,b'' if value is None else ("'compiler_sha256':"+repr(value)).encode())
                path.write_bytes(raw)
                for row in source['sources']['runtime']['files']:
                    if row['path']=='tests/hia_native_helper_mcp_integration.py':row.update(release.pin(raw))
                report_path=args[4]/'mcp/report.json';report=release.decode(report_path.read_bytes())
                report['client_sha256']=release.pin(raw)['sha256']
                if value is None:report['cold_source_binding'].pop('compiler_sha256')
                else:report['cold_source_binding']['compiler_sha256']=value
                report_path.write_bytes(release.canonical(report))
                with self.assertRaisesRegex(ValueError,'original cold compiler'):
                    self.run_package(args,build,source,lambda *args:sealed.append(True))
                self.assertEqual(sealed,[]);self.assertFalse(args[5].exists())

    def test_final_capture_error_never_seals_and_closes_original(self):
        args,build,source,compiler,_=self.fixture();sealed=[];opened=[]
        original=release.opened_regular;failure=OSError(errno.EIO,'injected final B3 read failure')
        def capture(path,*rest):
            if Path(path)==compiler and opened:raise failure
            result=original(path,*rest)
            if Path(path)==compiler:opened.append(result[0])
            return result
        with patch.object(release,'opened_regular',capture),self.assertRaises(OSError) as caught:
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertIs(caught.exception,failure);self.assertEqual(sealed,[]);self.assert_closed(opened)

    def test_named_compiler_special_file_replacement_remains_refused(self):
        for kind in ('symlink','hardlink','fifo'):
            with self.subTest(kind=kind):
                args,build,source,compiler,raw=self.fixture();sealed=[]
                original=release.validate_mcp
                def validate(*parameters):
                    original(*parameters)
                    alias=compiler.with_name('alias');alias.write_bytes(raw);compiler.unlink()
                    if kind=='symlink':compiler.symlink_to(alias)
                    elif kind=='hardlink':os.link(alias,compiler)
                    else:os.mkfifo(compiler)
                with patch.object(release,'validate_mcp',validate),self.assertRaises(ValueError):
                    self.run_package(args,build,source,lambda *args:sealed.append(True))
                self.assertEqual(sealed,[])

    def test_admitted_pin_cannot_drift_with_replaced_bytes(self):
        args,build,source,compiler,_=self.fixture();sealed=[]
        original=release.validate_mcp
        def validate(*parameters):
            original(*parameters);compiler.write_bytes(b'BAD B3!!')
            parameters[-1]['compiler_sha256']=release.pin(b'BAD B3!!')['sha256']
        with patch.object(release,'validate_mcp',validate),self.assertRaisesRegex(ValueError,'original cold compiler'):
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertEqual(sealed,[])

    def test_compiler_capture_close_failure_refuses_before_archive(self):
        args,build,source,compiler,_=self.fixture();sealed=[];opened=[];failed=[]
        original_open=release.opened_regular;original_close=os.close
        failure=OSError(errno.EIO,'injected retained B3 close failure')
        def capture(path,*rest):
            result=original_open(path,*rest)
            if Path(path)==compiler:opened.append(result[0])
            return result
        def close(fd):
            original_close(fd)
            if opened and fd==opened[0] and not failed:
                failed.append(True);raise failure
        with (patch.object(release,'opened_regular',capture),patch.object(release.os,'close',close),
              self.assertRaises(OSError) as caught):
            self.run_package(args,build,source,lambda *args:sealed.append(True))
        self.assertIs(caught.exception,failure);self.assertEqual(failed,[True]);self.assertEqual(sealed,[])
        self.assert_closed(opened);self.assertFalse((args[5]/'archive.json').exists())


if __name__=='__main__':
    unittest.main()

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls using temporary Git repositories and inert binary fixtures.

These tests never execute native images and do not produce release qualification.
"""
import copy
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


if __name__=='__main__':
    unittest.main()

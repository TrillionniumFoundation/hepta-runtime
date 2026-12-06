#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original PrivateRoot versus the complete installed Profile/Root text graph."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PROFILE_GATE='a64a8d4a53f11b1f4874f0215b7e88849bf009ca50902d9d05bf2c39c431ad28'
FIXTURE='591854426fe16a8cd3f633b2e0a33b47a676be65ee4b0d315fb302f5ed5ee43f'
ORIGINAL='fa280708bde23bbb9d46d40c544534d183560de672a9bea1005e26393f0e3b29'
U64=lambda raw,at:struct.unpack_from('<Q',raw,at)[0]
PACK=lambda *values:struct.pack('<'+'Q'*len(values),*values)
ENCODE=lambda v:json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
SHA=lambda raw:hashlib.sha256(raw).hexdigest()

def stamp(s):
    return [s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,
        s.st_mtime_ns//10**9,s.st_mtime_ns%10**9,s.st_ctime_ns//10**9,s.st_ctime_ns%10**9]

def fd_inventory(pid):
    result={}
    for path in sorted(Path('/proc')/str(pid)/'fd' for _ in [0]):
        for item in sorted(path.iterdir(),key=lambda p:int(p.name)):
            info=item.stat()
            result[item.name]=dict(target=os.readlink(item),stamp=stamp(info))
    return result

def original_transport(peer,raw,guard,support,output):
    text=raw.decode();tree=ast.parse(text)
    matches=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Original']
    assert len(matches)==1
    original=ast.get_source_segment(text,matches[0])
    before='assert type(result["ok"]) is bool and type(result["current_calls"]) is int'
    after='assert type(result["ok"]) is bool'
    assert original.count(before)==1
    adapted=original.replace(before,after);assert adapted.replace(after,before)==original
    path=output/'original_root_jsonl_transport.py';path.write_text(adapted);guard.capture(path)
    module=support.module('root_jsonl_transport',path,adapted.encode(),
        {name:peer.__dict__[name] for name in ('subprocess','os','select','time','json','ENCODE')})
    return module.Original,dict(original=support.pin(original.encode()),adapted=support.pin(adapted.encode()),
        only_protocol_change=dict(before=before,after=after),whole_inverse_exact=True,
        exchange_seconds=60,cleanup_seconds=30)

def decode(code,raw,operation):
    assert code==0 and len(raw)>=224 and raw[:8]==b'HPORR001',(code,len(raw),raw[:96].hex())
    status,kind,ready,paths,errors,err,reserved=[U64(raw,n) for n in range(8,64,8)]
    assert status in (0,1) and ready in (0,1) and err<=4095 and reserved==0
    assert kind=={'create':1,'verify':2,'drop':3,'remove':4,'view':1}[operation]
    assert paths<=len(raw)-224 and errors==len(raw)-224-paths
    assert (status==0)==(errors==0)
    path=raw[224:224+paths].decode();error=raw[224+paths:].decode()
    return dict(ok=status==0,ready=ready,path=path,error=error,errno=err,
        identity=[U64(raw,64+i*8) for i in range(10)],parent=[U64(raw,144+i*8) for i in range(10)])

class Pair:
    def __init__(self,gate,v,config):
        self.gate,self.v,self.case=gate,v,v['case'];self.events=[];self.paths={};self.created={}
        self.original=self.native=None
        self.original=gate.Original(self.case/'original',gate.original,config,v['environment'],gate.guard,gate.support)
        gate.fixture.PROCESS_ENVIRONMENT=dict(v['environment'])
        try:self.native=gate.fixture.Fixture(self.case/'native',gate.native,config)
        except BaseException:
            self.original.close(True);raise
        gate.support.write(self.case/'native/COMMAND.json',dict(argv=self.native.process.args,
            cwd=str(self.case/'native'),environment=v['environment'],pid=self.native.process.pid,
            exchange_seconds=60,cleanup_seconds=30))
        gate.guard.capture(self.case/'native/COMMAND.json')
        self.fd_baseline=None

    def native_call(self,slot,wire):
        code,raw,header=self.native.call(slot,wire)
        for suffix in ('request','response'):
            self.gate.guard.capture(self.native.folder/(str(self.native.ordinal)+'.'+suffix+'.bin'))
        assert U64(header,40)==U64(header,48),'actual same-engine serial query lease leaked'
        return code,raw,header

    def snapshot_fds(self):
        return {name:fd_inventory(process.process.pid) for name,process in [('original',self.original),('native',self.native)]}

    def evidence(self,operation,original,native,detail=None):
        record=dict(operation=operation,original=original,native=native,detail=detail)
        self.events.append(record);path=self.case/('comparison-'+str(len(self.events))+'.json')
        self.gate.support.write(path,record);self.gate.guard.capture(path)
        self.gate.comparisons+=1
        return record

    def load(self):
        path=str(self.v['profile']);original=self.original.call(dict(operation='load',path=path))
        wire=b'HPOPTQ01'+PACK(0,0,0,0,0,len(path.encode()),0)+path.encode()
        code,raw,head=self.native_call(1000,wire)
        native=self.gate.peer.decode_profile(code,raw,head,'load');assert native.pop('current_calls')==0
        self.evidence('load',original,native)
        assert original==native and original['ok'],(original,native)
        self.profile_view=original['value'];self.fd_baseline=self.snapshot_fds()

    def root_view(self,value,name):
        pid=(self.original if name=='original' else self.native).process.pid
        path=Path(value['path']);actual=path.lstat()
        assert stat.S_ISDIR(actual.st_mode) and actual.st_uid==os.geteuid() and stat.S_IMODE(actual.st_mode)==0o700
        assert path.parent==self.v['parent'] and re.fullmatch('hp-o-'+str(pid)+'-[0-9a-f]{32}',path.name)
        assert len(os.fsencode(path/'m-1'))<=90
        assert value['identity']==stamp(actual),(name,value,stamp(actual))
        assert value['parent']==self.profile_view['parent_stamp']
        fds=fd_inventory(pid)
        matches=[k for k,row in fds.items() if row['stamp'][:4]==value['identity'][:4]]
        assert len(matches)==1,(name,matches)
        if name=='original':assert int(matches[0])==value['fd'] and value['pid']==pid
        assert len(fds)==len(self.fd_baseline[name])+1,(name,self.fd_baseline[name],fds)
        self.paths[name]=path;self.created[name]=dict(path=value['path'],identity=value['identity'],parent=value['parent'])
        return dict(valid_original_name=True,mode=0o700,held_directory_fds=1,parent=value['parent'])

    def compare(self,operation,expected=None):
        original=self.original.call(dict(operation=operation))
        code,raw,head=self.native_call(1002,b'HPORTQ01'+PACK({'create':0,'verify':1,'drop':2,'remove':3,'free':4,'view':5}[operation],0,0))
        if operation=='free':
            assert code==0 and not raw
            native=dict(ok=True,value=None);actual=None
        else:
            actual=decode(code,raw,operation)
            if actual['ok']:
                native=dict(ok=True,value=None)
                if operation in ('create','view'):
                    native['value']={k:actual[k] for k in ('path','identity','parent')}
            else:native=dict(ok=False,error=actual['error'],errno=actual['errno'] or None)
        left=json.loads(json.dumps(original));right=json.loads(json.dumps(native))
        if original['ok'] and operation=='create':
            assert actual['ready']==1
            left['value']=self.root_view(original['value'],'original')
            right['value']=self.root_view(native['value'],'native')
        elif original['ok'] and operation=='view':
            for name,value in [('original',original['value']),('native',native['value'])]:
                assert {k:value[k] for k in ('path','identity','parent')}==self.created[name]
            left['value']=right['value']=dict(retained_create_view=True)
        elif not original['ok']:
            # The original Root callers propagate the complete anyhow chain.
            # The established Profile child ABI carries that chain, without an
            # arbitrary anyhow downcast object. Keep errno observations in the
            # evidence but compare this contract uniformly for EVERY Err.
            left.pop('errno');right.pop('errno')
            for value,name in [(left,'original'),(right,'native')]:
                if name in self.paths:value['error']=value['error'].replace(self.created[name]['path'],'<actual-owned-root>')
        if operation=='drop':assert actual['ready']==0
        if operation in ('verify','remove'):assert actual['ready']==1
        self.evidence(operation,original,native,dict(compared_original=left,compared_native=right,
            native_frame=actual,query_enter=U64(head,40),query_leave=U64(head,48),native_effects=U64(head,56)))
        assert left==right,(str(self.case),operation,left,right)
        if expected is not None:assert original['ok'] is expected,(operation,original)
        if operation in ('drop','free') or operation=='create' and not original['ok']:
            fds=self.snapshot_fds()
            assert {k:len(v) for k,v in fds.items()}=={k:len(v) for k,v in self.fd_baseline.items()},('FD leak',fds,self.fd_baseline)
        return original

    def exists(self,expected):
        for name,path in self.paths.items():assert os.path.lexists(path) is expected,(name,path,expected)

    def close(self,failed=False):
        errors=[]
        for name,process in [('original',self.original),('native',self.native)]:
            if process is None:continue
            try:process.close(failed)
            except BaseException as error:errors.append((name,repr(error)))
        if self.native is not None:
            self.gate.support.write(self.case/'native/TERMINATION.json',dict(returncode=self.native.process.returncode,failed_cleanup=failed))
            self.gate.guard.tree(self.case/'native')
        assert not errors,errors

    def __enter__(self):return self
    def __exit__(self,kind,*_):self.close(kind is not None)

def gate_class(peer):
    class RootGate(peer.Gate):
        def __init__(self,a,support,guard,fixture,native,original,Original):
            super().__init__(a,support,guard,fixture,native,original)
            self.peer,self.Original=peer,Original
            self.short_final=[];self.absent=[]
            a.parent.mkdir(mode=0o700)
        def inputs(self,name):
            v=super().inputs(name)
            v['parent'].rmdir()
            short=self.a.parent/str(len(self.cases)-1).zfill(4);short.mkdir(mode=0o700)
            parent=short/'p';parent.mkdir(mode=0o700)
            v.update(parent=parent,short=short);v['spec']['socket_parent']=str(parent)
            return v
        def launch(self,v):
            self.file(v['profile'],ENCODE(v['spec']));config=v['root']/'runtime.json';self.file(config,ENCODE(v['runtime']))
            before=dict(inputs=peer.inventory(v['root']),directories=peer.inventory(v['short']))
            self.support.write(v['case']/'INPUTS_BEFORE.json',before);self.guard.capture(v['case']/'INPUTS_BEFORE.json')
            return Pair(self,v,config)
        def finish(self,v):
            super().finish(v)
            current=peer.inventory(v['short']);self.short_final.append((v['short'],current))
            self.support.write(v['case']/'DIRECTORIES_AFTER.json',current);self.guard.capture(v['case']/'DIRECTORIES_AFTER.json')
        def positive(self,name,variant='drop'):
            v=self.inputs(name)
            if variant=='trailing':v['spec']['socket_parent']+='/'
            if variant=='repeated':v['spec']['socket_parent']=str(v['short'])+'//p'
            with self.launch(v) as pair:
                pair.load()
                cycles=2 if variant=='repeat' else 1
                for _ in range(cycles):
                    pair.compare('create',True);pair.compare('verify',True);pair.compare('view',True)
                    if variant=='remove':
                        pair.compare('remove',True);pair.exists(False);pair.compare('verify',False)
                    if variant!='free-live':pair.compare('drop',True)
                    pair.compare('free',True);pair.exists(False)
            self.finish(v)
        def prechanged(self,name,field,kind):
            v=self.inputs(name)
            if kind=='long':
                v['parent'].rmdir();v['parent']=v['short']/('x'*80);v['parent'].mkdir(mode=0o700)
                v['spec']['socket_parent']=str(v['parent'])
            with self.launch(v) as pair:
                pair.load();p=v[field] if field else None
                if kind=='bytes':p.write_bytes(p.read_bytes()+b'\n')
                elif kind=='mode':p.chmod(0o640)
                elif kind=='missing':p.unlink()
                elif kind=='parent-mode':p.chmod(0o750)
                elif kind=='parent-replace':p.rename(p.with_name('old-parent'));p.mkdir(mode=0o700)
                elif kind=='parent-missing':p.rmdir()
                before=peer.inventory(v['short'])
                pair.compare('create',False)
                assert peer.inventory(v['short'])==before,'failed create left a pre-pin effect unexpectedly'
            self.finish(v)
        def changed(self,name,kind):
            v=self.inputs(name)
            with self.launch(v) as pair:
                pair.load();pair.compare('create',True)
                if kind.startswith('parent-'):
                    if kind=='parent-mode':v['parent'].chmod(0o750)
                    else:
                        v['parent'].rename(v['parent'].with_name('old-parent'))
                        if kind=='parent-replace':v['parent'].mkdir(mode=0o700)
                elif kind=='profile-change':v['config'].write_bytes(v['config'].read_bytes()+b'\n')
                else:
                    for path in pair.paths.values():
                        if kind=='mode':path.chmod(0o750)
                        elif kind=='missing':path.rmdir()
                        elif kind=='nonempty':self.file(path/'retained-evidence',b'PRIVATE_ROOT_MUST_NOT_RECURSIVELY_REMOVE\n')
                        else:
                            old=path.with_name(path.name+'.original');path.rename(old)
                            if kind=='replace':path.mkdir(mode=0o700)
                            elif kind=='symlink':path.symlink_to(old)
                            else:raise AssertionError(kind)
                self.support.write(v['case']/'MUTATED_DIRECTORIES.json',peer.inventory(v['short']))
                self.guard.capture(v['case']/'MUTATED_DIRECTORIES.json')
                good=kind in ('nonempty','profile-change')
                pair.compare('verify',good);pair.compare('view',True)
                if kind=='nonempty':pair.compare('remove',False)
                pair.compare('drop',True);pair.compare('free',True)
                if kind in ('replace','symlink','mode','nonempty'):pair.exists(True)
                if kind in ('missing','profile-change','parent-renamed','parent-replace'):pair.exists(False)
                if kind=='profile-change':pair.compare('create',False)
                if kind=='parent-mode':
                    # Drop intentionally preserves the root when parent identity
                    # is unproven. Restoring permissions is test cleanup only.
                    pair.exists(True);v['parent'].chmod(0o700)
            self.finish(v)
        def run(self):
            for kind in ('drop','remove','free-live','repeat','trailing','repeated'):
                self.positive('normal-'+kind,kind)
            for field in ('profile','config','known'):
                for kind in ('bytes','mode','missing'):self.prechanged('before-'+field+'-'+kind,field,kind)
            for kind in ('parent-mode','parent-replace','parent-missing'):
                self.prechanged('before-'+kind,'parent',kind)
            self.prechanged('control-socket-budget-before-mkdir',None,'long')
            for kind in ('mode','missing','replace','symlink','nonempty','profile-change','parent-mode','parent-renamed','parent-replace'):
                self.changed('after-'+kind,kind)
            assert len(self.cases)==28
            self.recheck()
        def recheck(self):
            for path,old in [*self.final,*self.short_final]:assert peer.inventory(path)==old,path
            for name,(target,before) in self.system_links.items():
                path=Path(name);after=path.lstat();assert os.readlink(path)==target
                assert all(getattr(before,k)==getattr(after,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_mtime_ns','st_ctime_ns'))
    return RootGate

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','fixture','original','profile-gate','support','parent','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name in ('output','parent') else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);(a.output/'cases').mkdir();os.umask(0o022)
    raw=a.support.read_bytes();assert SHA(raw)==SUPPORT
    support=ModuleType('root_behavior_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();started=time.monotonic();gate=None
    result=dict(schema='hepta.runtime.pool-private-root-behavior.v1',status='FAIL',public_pool_qualified=False,
        core_queue_lifecycle_qualified=False,all_public_query_consumers_serialized=False,
        fault_injected_root_syscalls_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__));guard.capture(a.support);guard.capture(Path(sys.executable).resolve(strict=True))
        raw=guard.capture(a.profile_gate);assert SHA(raw)==PROFILE_GATE
        peer=support.module('root_original_profile_transport',a.profile_gate,raw)
        construction=peer.admit(a.fixture/'RESULT.json',FIXTURE,guard)
        original=peer.admit(a.original/'RESULT.json',ORIGINAL,guard)
        assert construction['original_physical_members']==175 and construction['additional_private_root_members']==2
        assert original['source_projection']['complete_private_root_original_unchanged'] is True
        fixture,fixture_proof=peer.selected_fixture(a.runtime,guard,support,a.output,construction['inputs'])
        Original,transport_proof=original_transport(peer,raw,guard,support,a.output)
        native=Path(construction['executable']);binary=Path(original['binary']['path'])
        guard.capture(native,construction['executable_identity'])
        guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        gate=gate_class(peer)(a,support,guard,fixture,native,binary,Original)
        gate.run()
        support.write(a.output/'CASES.json',gate.cases);guard.capture(a.output/'CASES.json')
        guard.recheck();gate.recheck()
        result.update(status='PASS',cases=gate.cases,comparisons=gate.comparisons,
            complete_original_private_root_bodies=True,actual_complete_profile_capability=True,
            actual_same_installed_configuration_and_metadata_anchor=True,actual_ring_and_native_entropy_syscalls=True,
            original_exchange_seconds=60,original_cleanup_seconds=30,
            root_name_comparison='actual independent entropy/PID names; exact fixed grammar and actual inode/FD proof',
            diagnostics='complete original chains for every Err; only the separately proven random Root path is normalized',
            original_errno_observations_retained=True,private_typed_anyhow_reconstruction_qualified=False,
            errno_comparison_scope='not an original Root caller observation; raw original and direct-effect native fields retained separately',
            original_report=dict(path=str(a.original/'RESULT.json'),sha256=ORIGINAL),
            fixture_report=dict(path=str(a.fixture/'RESULT.json'),sha256=FIXTURE),
            fixture_transport=fixture_proof,original_transport=transport_proof,
            source_and_evidence=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result['traceback']=traceback.format_exc()
        if gate is not None:result.update(cases=gate.cases,comparisons=gate.comparisons)
        raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started
        support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],cases=len(result.get('cases',[])),
            comparisons=result.get('comparisons',0),elapsed=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()

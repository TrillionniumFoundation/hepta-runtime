#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Additional real-kernel PrivateRoot error branches in the admitted programs.

The 28-case baseline remains immutable. This separate qualification attaches
only to its own original/native child after Profile::load. It introduces one
documented syscall errno, records both kernel and delivered return values, and
then detaches before the original transport closes either process.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
BASELINE='5a78553daba443fed2f424edeab13de1779b70bbcfbb9cf980d69465194e7e79'
OBSERVER='c7ddcb2933baf584e25729be1cad5a86e1108a14bbc05225955ca2135452c47a'
SHA=lambda b:hashlib.sha256(b).hexdigest()

def loaded_libraries():
    paths=set()
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields=line.split(None,5)
        if len(fields)==6 and fields[5].startswith('/'):
            assert not fields[5].endswith(' (deleted)'),fields[5]
            paths.add(Path(fields[5]).resolve(strict=True))
    return paths

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','fixture','original','profile-gate','support','baseline','observer','parent','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name in ('parent','output') else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);(a.output/'cases').mkdir();os.umask(0o022)
    raw=a.support.read_bytes();assert SHA(raw)==SUPPORT
    support=ModuleType('root_kernel_control_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();started=time.monotonic();gate=None
    result=dict(schema='hepta.runtime.pool-private-root-syscall-controls.v1',status='FAIL',
        production_executable_bytes_unchanged=True,original_methods_unchanged=True,
        public_pool_qualified=False,whole_runtime_qualified=False,
        private_typed_anyhow_reconstruction_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__));guard.capture(a.support);guard.capture(Path(sys.executable).resolve(strict=True))
        raw=guard.capture(a.baseline);assert SHA(raw)==BASELINE
        root=support.module('root_retained_baseline',a.baseline,raw)
        raw=guard.capture(a.observer);assert SHA(raw)==OBSERVER
        observer=support.module('root_own_child_kernel_observer',a.observer,raw)
        raw=guard.capture(a.profile_gate);assert SHA(raw)==root.PROFILE_GATE
        peer=support.module('root_original_profile_control_transport',a.profile_gate,raw)
        construction=peer.admit(a.fixture/'RESULT.json',root.FIXTURE,guard)
        original=peer.admit(a.original/'RESULT.json',root.ORIGINAL,guard)
        assert construction['original_physical_members']==175 and construction['additional_private_root_members']==2
        assert original['source_projection']['complete_private_root_original_unchanged'] is True
        fixture,fixture_proof=peer.selected_fixture(a.runtime,guard,support,a.output,construction['inputs'])
        Original,transport_proof=root.original_transport(peer,raw,guard,support,a.output)
        native=Path(construction['executable']);binary=Path(original['binary']['path'])
        guard.capture(native,construction['executable_identity'])
        guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        libraries_before=loaded_libraries()
        for path in libraries_before:guard.capture(path)
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename and Path(filename).is_file():guard.capture(Path(filename).resolve(strict=True))

        class Pair(root.Pair):
            def evidence(self,operation,original,native,detail=None):
                # A pre-pin failure intentionally retains a random directory.
                # Prove that actual inode/name before normalizing just its path
                # in the two complete original error chains.
                if operation=='create' and not original['ok'] and self.v['name']=='open-created-eintr':
                    proofs={}
                    for name,child in [('original',self.original),('native',self.native)]:
                        pid=child.process.pid
                        candidates=[x for x in self.v['parent'].iterdir() if re.fullmatch('hp-o-'+str(pid)+'-[0-9a-f]{32}',x.name)]
                        assert len(candidates)==1
                        path=candidates[0];info=path.lstat()
                        assert stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700
                        proofs[name]=dict(path=str(path),stamp=root.stamp(info),pid=pid)
                        detail['compared_'+name]['error']=detail['compared_'+name]['error'].replace(str(path),'<actual-owned-root>')
                    detail['pre_pin_actual_inode_path_proof']=proofs
                return super().evidence(operation,original,native,detail)

        class Gate(root.gate_class(peer)):
            def __init__(self,*args):
                super().__init__(*args);self.traces=[];self.boundaries=[]
            def launch(self,v):
                self.file(v['profile'],root.ENCODE(v['spec']));config=v['root']/'runtime.json';self.file(config,root.ENCODE(v['runtime']))
                before=dict(inputs=peer.inventory(v['root']),directories=peer.inventory(v['short']))
                self.support.write(v['case']/'INPUTS_BEFORE.json',before);self.guard.capture(v['case']/'INPUTS_BEFORE.json')
                return Pair(self,v,config)
            def observed(self,pair,kind,operation,expected):
                live=[];records=[]
                try:
                    for name,child in [('original',pair.original),('native',pair.native)]:
                        trace=observer.Fault(child.process.pid,kind,pair.v['parent'],pair.paths.get(name))
                        if name in pair.paths:
                            fds=root.fd_inventory(child.process.pid)
                            matches=[int(k) for k,v in fds.items() if v['target']==str(pair.paths[name])]
                            assert len(matches)==1
                            trace.root_fd=matches[0]
                        trace.start();live.append((name,trace))
                    pair.compare(operation,expected)
                finally:
                    errors=[]
                    for name,trace in reversed(live):
                        try:record=trace.finish()
                        except BaseException:
                            record=dict(kind=kind,pid=trace.pid,injections=trace.injections,syscalls=trace.rows,
                                observer_error=traceback.format_exc());errors.append(record['observer_error'])
                        path=pair.case/(operation+'-'+name+'-syscalls.json')
                        self.support.write(path,record);self.guard.capture(path)
                        records.append(dict(name=name,record=record))
                    self.traces.append(dict(case=pair.case.name,operation=operation,programs=records))
                    assert not errors,errors
                assert len(records)==2 and all(x['record']['injections']==1 for x in records),(kind,records)
            def create_fault(self,kind,success,retained=False):
                v=self.inputs(kind)
                with self.launch(v) as pair:
                    pair.load();before=set(v['parent'].iterdir())
                    self.observed(pair,kind,'create',success)
                    after=set(v['parent'].iterdir());new=after-before
                    if success:
                        assert len(new)==2
                        pair.compare('verify',True);pair.compare('drop',True);pair.compare('free',True);pair.exists(False)
                    else:
                        assert len(new)==(2 if retained else 0),(kind,new)
                        if retained:
                            for child in (pair.original,pair.native):
                                paths=[x for x in new if re.fullmatch('hp-o-'+str(child.process.pid)+'-[0-9a-f]{32}',x.name)]
                                assert len(paths)==1 and paths[0].is_dir() and not list(paths[0].iterdir())
                    self.support.write(v['case']/'RETAINED_AFTER_CONTROL.json',peer.inventory(v['short']))
                    self.guard.capture(v['case']/'RETAINED_AFTER_CONTROL.json')
                self.finish(v)
            def terminal_fault(self,kind):
                v=self.inputs(kind)
                with self.launch(v) as pair:
                    pair.load();pair.compare('create',True)
                    operation='remove' if kind=='remove-eintr' else 'drop'
                    self.observed(pair,kind,operation,kind!='remove-eintr')
                    if kind=='remove-eintr':
                        pair.exists(True);pair.compare('verify',True);pair.compare('drop',True);pair.exists(False)
                    elif kind=='drop-eintr':pair.exists(True)
                    else:pair.exists(False)
                    pair.compare('free',True)
                self.finish(v)
            def boundary(self,length):
                v=self.inputs('control-path-'+str(length))
                with self.launch(v) as pair:
                    digits={len(str(x.process.pid)) for x in (pair.original,pair.native)}
                    assert len(digits)==1,'boundary fixture requires same decimal PID width'
                    need=length-43-digits.pop();base=v['short']
                    n=need-len(os.fsencode(base))-1;assert n>0
                    v['parent'].rmdir();v['parent']=base/('p'*n);v['parent'].mkdir(mode=0o700)
                    v['spec']['socket_parent']=str(v['parent']);self.file(v['profile'],root.ENCODE(v['spec']))
                    pair.load();before=peer.inventory(v['short']);pair.compare('create',length==90)
                    if length==90:
                        for name,path in pair.paths.items():
                            socket_path=path/'m-1';assert len(os.fsencode(socket_path))==90
                            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:listener.bind(str(socket_path))
                            socket_path.unlink()
                        pair.compare('verify',True);pair.compare('drop',True);pair.compare('free',True);pair.exists(False)
                    else:assert peer.inventory(v['short'])==before
                    self.boundaries.append(dict(bytes=length,admitted=length==90,actual_unix_bind=length==90))
                self.finish(v)
            def run(self):
                for kind,success,retained in (
                    ('open-root-eintr',True,False),('open-parent-eintr',False,False),
                    ('entropy-eio',False,False),('mkdir-eintr',False,False),('mkdir-eexist',False,False),
                    ('open-created-eintr',False,True),('metadata-create-eio',False,True),
                    ('metadata-verify-eio',False,False),('root-path-stat-eio',False,False),
                    ('parent-stat-eio',False,False),('close-parent-eintr',True,False)):
                    self.create_fault(kind,success,retained)
                for kind in ('remove-eintr','drop-eintr','close-root-eintr'):self.terminal_fault(kind)
                for length in (90,91):self.boundary(length)
                assert len(self.cases)==16 and len(self.traces)==14
                self.recheck()

        gate=Gate(a,support,guard,fixture,native,binary,Original);gate.run()
        support.write(a.output/'CASES.json',gate.cases);guard.capture(a.output/'CASES.json')
        support.write(a.output/'FAULTS.json',gate.traces);guard.capture(a.output/'FAULTS.json')
        # The original Rust build already binds the complete fixed std source;
        # also preserve this exact remove_dir effect endpoint in this receipt.
        std_candidates=[Path(x) for x in original['inputs'] if x.endswith('/library/std/src/sys/fs/unix.rs')]
        assert len(std_candidates)==1
        std_raw=guard.capture(std_candidates[0]);needle=b'pub fn rmdir(p: &CStr) -> io::Result<()> {\n    cvt(unsafe { libc::rmdir(p.as_ptr()) }).map(|_| ())\n}'
        assert std_raw.count(needle)==1
        assert loaded_libraries()==libraries_before
        for library in libraries_before:guard.capture(library)
        guard.recheck();gate.recheck()
        result.update(status='PASS',cases=gate.cases,comparisons=gate.comparisons,controls=gate.traces,
            boundaries=gate.boundaries,syscall_faults=28,original_exchange_seconds=60,original_cleanup_seconds=30,
            baseline_report=dict(path=str(a.fixture/'RESULT.json'),sha256=root.FIXTURE),
            original_report=dict(path=str(a.original/'RESULT.json'),sha256=root.ORIGINAL),
            fixture_transport=fixture_proof,original_transport=transport_proof,
            fixed_std_remove_dir=dict(path=str(std_candidates[0]),full_source=support.pin(std_raw),selected=support.pin(needle)),
            complete_error_chain_compared=True,original_errno_observations_retained=True,
            source_and_evidence=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result['traceback']=traceback.format_exc()
        if gate is not None:result.update(cases=gate.cases,comparisons=gate.comparisons,controls=gate.traces)
        raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],cases=len(result.get('cases',[])),
            comparisons=result.get('comparisons',0),elapsed=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()

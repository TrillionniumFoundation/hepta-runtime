#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original/installed Root lifecycles while the owned directory is FD 0."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
BASELINE='5a78553daba443fed2f424edeab13de1779b70bbcfbb9cf980d69465194e7e79'
OBSERVER='c7ddcb2933baf584e25729be1cad5a86e1108a14bbc05225955ca2135452c47a'
RUST_TRANSPORT='480ca618f549cae490484e67f83a76920c1cd0518117ed456c6f0786fc3035a4'
SHA=lambda raw:hashlib.sha256(raw).hexdigest()

def libraries():
    result=set()
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields=line.split(None,5)
        if len(fields)==6 and fields[5].startswith('/'):
            assert not fields[5].endswith(' (deleted)')
            result.add(Path(fields[5]).resolve(strict=True))
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','fixture','original','profile-gate','support','baseline','observer','parent','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--fixture-sha256',required=True);p.add_argument('--original-sha256',required=True)
    a=p.parse_args()
    for name,value in vars(a).items():
        if isinstance(value,Path):setattr(a,name,value.absolute() if name in ('parent','output') else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);(a.output/'cases').mkdir();os.umask(0o022)
    raw=a.support.read_bytes();assert SHA(raw)==SUPPORT
    support=ModuleType('root_fd0_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();started=time.monotonic();gate=None
    result=dict(schema='hepta.runtime.pool-private-root-fd0.v1',status='FAIL',
        test_transport_moved_to_high_fd=True,public_pool_qualified=False,whole_runtime_qualified=False,
        private_typed_anyhow_reconstruction_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__));guard.capture(a.support);guard.capture(Path(sys.executable).resolve(strict=True))
        raw=guard.capture(a.baseline);assert SHA(raw)==BASELINE
        root=support.module('root_fd0_original_baseline',a.baseline,raw)
        raw=guard.capture(a.observer);assert SHA(raw)==OBSERVER
        observer=support.module('root_fd0_own_child_faults',a.observer,raw)
        raw=guard.capture(a.profile_gate);assert SHA(raw)==root.PROFILE_GATE
        peer=support.module('root_fd0_profile_transport',a.profile_gate,raw)
        construction=peer.admit(a.fixture/'RESULT.json',a.fixture_sha256,guard)
        original=peer.admit(a.original/'RESULT.json',a.original_sha256,guard)
        assert construction['original_physical_members']==175 and construction['additional_private_root_members']==2
        assert construction['fd0_test_transport_only'] is True
        assert original['source_projection']['complete_private_root_original_unchanged'] is True
        assert original['source_projection']['root_transport']['sha256']==RUST_TRANSPORT
        assert construction['root_table_indices']==[175,176,154,152,157,156]
        fixture,fixture_proof=peer.selected_fixture(a.runtime,guard,support,a.output,construction['inputs'])
        Original,transport_proof=root.original_transport(peer,raw,guard,support,a.output)
        native=Path(construction['executable']);binary=Path(original['binary']['path'])
        guard.capture(native,construction['executable_identity'])
        guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        mapped=libraries()
        for path in mapped:guard.capture(path)
        for module in tuple(sys.modules.values()):
            path=getattr(module,'__file__',None)
            if path and Path(path).is_file():guard.capture(Path(path).resolve(strict=True))

        class Pair(root.Pair):
            def release_input_zero(self):
                before=self.snapshot_fds()
                original=self.original.call(dict(operation='transport-close-input'))
                code,raw,head=self.native_call(1002,b'HPORTQ01'+root.PACK(6,0,0))
                assert original==dict(ok=True,value=None) and code==0 and raw==b''
                after=self.snapshot_fds()
                for name,rows in after.items():
                    assert '0' not in rows
                    pipe=before[name]['0']['target'];assert pipe.startswith('pipe:[')
                    retained=[k for k,v in rows.items() if v['target']==pipe]
                    assert len(retained)==1 and int(retained[0])>=64
                    expected=len(before[name])-(1 if name=='original' else 0)
                    assert len(rows)==expected
                self.fd_baseline=after
                self.evidence('test-transport-fd0',original,dict(ok=True,value=None),dict(before=before,after=after))
            def root_view(self,value,name):
                normalized=super().root_view(value,name)
                fds=root.fd_inventory((self.original if name=='original' else self.native).process.pid)
                assert '0' in fds and fds['0']['stamp'][:4]==value['identity'][:4],(name,value,fds)
                normalized['actual_owned_root_fd']=0
                self.gate.actual_fd0_roots+=1
                return normalized
            def evidence(self,operation,original,native,detail=None):
                if operation=='create' and not original['ok'] and self.v['name']=='fd0-open-created-eintr':
                    proof={}
                    for name,child in [('original',self.original),('native',self.native)]:
                        paths=[x for x in self.v['parent'].iterdir() if re.fullmatch('hp-o-'+str(child.process.pid)+'-[0-9a-f]{32}',x.name)]
                        assert len(paths)==1
                        path=paths[0];s=path.lstat()
                        assert stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700
                        proof[name]=dict(path=str(path),stamp=root.stamp(s))
                        detail['compared_'+name]['error']=detail['compared_'+name]['error'].replace(str(path),'<actual-owned-root>')
                    detail['actual_pre_pin_retained_paths']=proof
                return super().evidence(operation,original,native,detail)

        class Gate(root.gate_class(peer)):
            def __init__(self,*args):super().__init__(*args);self.actual_fd0_roots=0;self.faults=[]
            def launch(self,v):
                self.file(v['profile'],root.ENCODE(v['spec']));config=v['root']/'runtime.json';self.file(config,root.ENCODE(v['runtime']))
                before=dict(inputs=peer.inventory(v['root']),directories=peer.inventory(v['short']))
                support.write(v['case']/'INPUTS_BEFORE.json',before);guard.capture(v['case']/'INPUTS_BEFORE.json')
                return Pair(self,v,config)
            def positive(self,variant):
                v=self.inputs('fd0-'+variant)
                with self.launch(v) as pair:
                    pair.load();pair.release_input_zero()
                    for _ in range(2 if variant=='repeat' else 1):
                        pair.compare('create',True);pair.compare('verify',True);pair.compare('view',True)
                        if variant=='remove':
                            pair.compare('remove',True);pair.exists(False);pair.compare('verify',False)
                        if variant=='changed':
                            for path in pair.paths.values():path.chmod(0o750)
                            pair.compare('verify',False)
                        if variant!='free-live':pair.compare('drop',True)
                        pair.compare('free',True);pair.exists(variant=='changed')
                        assert all('0' not in fds for fds in pair.snapshot_fds().values())
                self.finish(v)
            def failure(self,kind):
                v=self.inputs('fd0-'+kind)
                with self.launch(v) as pair:
                    pair.load();pair.release_input_zero();live=[];records=[]
                    try:
                        for name,child in [('original',pair.original),('native',pair.native)]:
                            trace=observer.Fault(child.process.pid,kind,v['parent']);trace.start();live.append((name,trace))
                        pair.compare('create',False)
                    finally:
                        for name,trace in reversed(live):
                            record=trace.finish();records.append(dict(name=name,trace=record))
                            path=v['case']/(name+'-syscalls.json');support.write(path,record);guard.capture(path)
                    assert len(records)==2 and all(x['trace']['injections']==1 for x in records)
                    if kind=='metadata-create-eio':
                        for x in records:
                            selected=[r for r in x['trace']['syscalls'] if r['fault_errno'] is not None]
                            assert len(selected)==1 and selected[0]['args'][0]==0
                    assert all('0' not in fds for fds in pair.snapshot_fds().values())
                    assert len(list(v['parent'].iterdir()))==2
                    self.faults.append(dict(case=v['name'],records=records))
                self.finish(v)
            def run(self):
                for kind in ('repeat','free-live','remove','changed'):self.positive(kind)
                for kind in ('open-created-eintr','metadata-create-eio'):self.failure(kind)
                assert len(self.cases)==6 and self.actual_fd0_roots==10
                self.recheck()

        gate=Gate(a,support,guard,fixture,native,binary,Original);gate.run()
        support.write(a.output/'CASES.json',gate.cases);guard.capture(a.output/'CASES.json')
        support.write(a.output/'FAULTS.json',gate.faults);guard.capture(a.output/'FAULTS.json')
        assert libraries()==mapped
        guard.recheck();gate.recheck()
        result.update(status='PASS',cases=gate.cases,comparisons=gate.comparisons,
            actual_fd0_root_constructions=gate.actual_fd0_roots,actual_fd0_metadata_failure=True,
            actual_pre_pin_failure_fd_cleanup=True,faults=gate.faults,
            original_methods_whole_bytes_preserved=True,actual_installed_profile_capability=True,
            production_root_and_entropy_images_unchanged=True,original_exchange_seconds=60,original_cleanup_seconds=30,
            complete_error_chain_compared=True,original_errno_observations_retained=True,
            fixture_transport=fixture_proof,original_transport=transport_proof,
            fixture_report=dict(path=str(a.fixture/'RESULT.json'),sha256=a.fixture_sha256),
            original_report=dict(path=str(a.original/'RESULT.json'),sha256=a.original_sha256),
            source_and_evidence=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result['traceback']=traceback.format_exc()
        if gate is not None:result.update(cases=gate.cases,comparisons=gate.comparisons,faults=gate.faults)
        raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],cases=len(result.get('cases',[])),
            comparisons=result.get('comparisons',0),elapsed=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()

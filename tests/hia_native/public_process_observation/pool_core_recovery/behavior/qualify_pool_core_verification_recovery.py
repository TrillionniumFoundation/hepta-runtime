#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real Core methods: original Rust and the complete installed 180-image graph.

This is a private capability composition. The scheduler observations and the
same-engine fixture lease are explicit premises, not a public pool claim.
This recovery domain re-executes the complete 76-case body on new constructions;
it does not restore the old gate or the missing historical JSON evidence.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PROFILE_GATE='a64a8d4a53f11b1f4874f0215b7e88849bf009ca50902d9d05bf2c39c431ad28'
ROOT_GATE='5a78553daba443fed2f424edeab13de1779b70bbcfbb9cf980d69465194e7e79'
ORIGINAL='c7e63572b19fe2bcc7216830c56475670b78c0799c5798df5e628a931b83b2f1'
HISTORICAL_LOSS='cf3e77e4a148bbfe1054070c72b4620ffb304167a2963d8b1a77df4e1cbd9123'
WAIT=0xffffffdf
INVALID=0xffffffff
MAX=(1<<64)-1
U64=lambda b,at=0:struct.unpack_from('<Q',b,at)[0]
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)
SHA=lambda b:hashlib.sha256(b).hexdigest()
ENCODE=lambda x:json.dumps(x,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()

def selected_agent(path,guard,support,output):
    raw=guard.capture(path)
    # The complete selected file is bound by the actual agent construction
    # predecessor before this extraction; never import its unrelated gates.
    tree=ast.parse(raw.decode())
    names=('frozen_tree','AgentServer','identity_body')
    blocks=[]
    for name in names:
        found=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name==name]
        assert len(found)==1,name
        blocks.append(ast.get_source_segment(raw.decode(),found[0]))
    text='\n\n'.join(blocks)+'\n'
    copy=output/'original_agent_peer.py';copy.write_text(text);guard.capture(copy)
    import threading
    namespace=dict(os=os,Path=Path,stat=stat,hashlib=hashlib,struct=struct,socket=socket,
        threading=threading,traceback=traceback)
    return support.module('core_actual_original_agent_peer',copy,text.encode(),namespace),dict(
        full_file=support.pin(raw),selected=support.pin(text.encode()),whole_selected_bodies_unchanged=True)

def result(code,raw,kind):
    assert 64<=code<0xffffff00 and code==len(raw) and raw[:8]==b'HPCVR001',(code,raw[:256].hex())
    op,status,freeze,length,sequence,zero,zero2=struct.unpack_from('<7Q',raw,8)
    assert op==kind and status in (0,1,2) and freeze in (0,1) and not zero and not zero2
    assert length==len(raw)-64 and (status==0)==(length==0) and sequence>0
    value=dict(ok=status==0,typed_deadline=status==2)
    if status:value['error']=raw[64:].decode()
    return value,dict(operation=op,status=status,explicit_freeze=bool(freeze),sequence=sequence)

def canonical(value,owned_path):
    assert type(value['ok']) is bool and type(value['typed_deadline']) is bool
    out={k:value[k] for k in ('ok','typed_deadline')}
    if not value['ok']:
        assert isinstance(value['error'],str)
        out['error']=value['error'].replace(owned_path,'<actual-owned-root>')
    return out

def pair_class(root):
    class Pair(root.Pair):
        def __init__(self,*a):
            super().__init__(*a);self.core=False;self.live={};self.ordinal=0
        def native_call(self,slot,wire):
            code,raw,header=self.native.call(slot,wire)
            for suffix in ('request','response'):
                self.gate.guard.capture(self.native.folder/(str(self.native.ordinal)+'.'+suffix+'.bin'))
            if slot!=1003:assert U64(header,40)==U64(header,48),'synchronous query lease leaked'
            return code,raw,header
        def ctl(self,action,slot=0,kind=0,low=0,high=0,extra=0):
            return self.native_call(1003,b'HPCVTQ01'+PACK(action,slot,kind,low,high,extra,0))
        def command(self,value):
            row=self.original.call(value);assert row['ok'],row
            return row['value']
        def create(self):
            original=self.command(dict(operation='create-root'))
            code,raw,_=self.native_call(1002,b'HPORTQ01'+PACK(0,0,0))
            native=root.decode(code,raw,'create');assert native['ok'] and native['ready']==1,native
            left=self.root_view(original,'original');right=self.root_view(native,'native')
            self.evidence('actual-root',original,native,dict(compared_original=left,compared_native=right))
            assert left==right
            original=self.command(dict(operation='create-core'))
            code,raw,_=self.ctl(0);assert code==0 and not raw and original is None,(code,raw)
            self.core=True;self.evidence('actual-core',None,None)
        def start(self,kind,deadline=None):
            slot=self.ordinal%32;self.ordinal+=1;assert slot not in self.live
            deadline=0 if kind==0 else time.monotonic_ns()+8_000_000_000 if deadline is None else deadline
            value=self.command(dict(operation='start',request=slot,kind=kind,deadline_low=deadline&MAX,deadline_high=deadline>>64))
            code,raw,_=self.ctl(1,slot,kind,deadline&MAX,deadline>>64)
            assert value is None and code==0 and not raw,(code,raw)
            self.live[slot]=kind;return slot
        def snapshot(self,expected=None):
            original=self.command(dict(operation='snapshot'))
            code,raw,header=self.ctl(6);assert code==0 and len(raw)==40,(code,raw)
            active,stopped,budget,starts,wake=struct.unpack('<5Q',raw)
            assert stopped in (0,1) and wake<=0x7fffffff
            native=dict(active=active,stopped=bool(stopped))
            left={k:original[k] for k in ('active','stopped')}
            self.evidence('snapshot',original,native,dict(budget_calls=budget,start_calls=starts,
                query_enter=U64(header,40),query_leave=U64(header,48)))
            assert left==native,(left,native)
            if expected is not None:assert (active,bool(stopped))==expected,(native,expected)
            if active==0:assert U64(header,40)==U64(header,48),'terminal query lease leaked'
            return native
        def finish(self,slot,expected=True,typed=False,stop=None):
            end=time.monotonic()+60;done={};kind=self.live[slot];polls=dict(original=0,native=0)
            while len(done)<2:
                assert time.monotonic()<end,'original 60-second Core exchange expired'
                if 'original' not in done:
                    answer=self.command(dict(operation='poll',request=slot));polls['original']+=1
                    assert type(answer['ready']) is bool
                    if answer['ready']:done['original']=answer['result']
                if 'native' not in done:
                    code,raw,header=self.ctl(2,slot);polls['native']+=1
                    if code==WAIT:assert not raw
                    else:
                        answer,frame=result(code,raw,kind);done['native']=answer
                        self.evidence('native-final-frame',None,dict(raw=raw.hex(),frame=frame),dict(polls=polls))
                        again,borrowed,_=self.ctl(3,slot);assert (again,borrowed)==(code,raw)
                        again,borrowed,_=self.ctl(2,slot);assert (again,borrowed)==(code,raw)
                if len(done)<2:time.sleep(0.002)
            left=canonical(done['original'],self.created['original']['path'])
            right=canonical(done['native'],self.created['native']['path'])
            self.evidence('Core-operation-'+str(kind),done['original'],done['native'],
                dict(compared_original=left,compared_native=right,polls=polls))
            assert left==right,(self.v['name'],kind,left,right)
            assert left['ok'] is expected and left['typed_deadline'] is typed,(kind,left,expected,typed)
            self.free(slot)
            if stop is not None:self.snapshot((0,stop))
            return done
        def run(self,kind,expected=True,typed=False,stop=None,deadline=None):
            return self.finish(self.start(kind,deadline),expected,typed,stop)
        def free(self,slot):
            value=self.command(dict(operation='free-request',request=slot));code,raw,_=self.ctl(5,slot)
            assert value is None and code==0 and not raw,(code,raw);del self.live[slot]
        def cancel(self):
            value=self.command(dict(operation='cancel'));code,raw,_=self.ctl(7,kind=1)
            assert value is None and code==0 and not raw
        def close(self,failed=False):
            if not failed and self.core:
                assert not self.live,self.live
                self.snapshot()
                value=self.command(dict(operation='free-core'));code,raw,_=self.ctl(8)
                assert value is None and code==0 and not raw,(code,raw)
                self.core=False
            super().close(failed)
            if not failed:
                values={name:os.path.lexists(path) for name,path in self.paths.items()}
                self.evidence('root-drop-after-core',values['original'],values['native'])
                assert len(set(values.values()))==1,values
    return Pair

def gate_class(peer,root,agent):
    Pair=pair_class(root)
    class Gate(peer.Gate):
        def __init__(self,a,support,guard,fixture,native,original,Original):
            super().__init__(a,support,guard,fixture,native,original)
            self.peer,self.Original=peer,Original;self.short_final=[];self.agent_rows=[]
            a.parent.mkdir(mode=0o700)
        def inputs(self,name):
            v=super().inputs(name);v['parent'].rmdir()
            short=self.a.parent/str(len(self.cases)-1).zfill(4);short.mkdir(mode=0o700)
            parent=short/'p';parent.mkdir(mode=0o700);agent_path=short/'a'
            v.update(short=short,parent=parent,agent=agent_path)
            v['spec'].update(socket_parent=str(parent),agent_socket=str(agent_path))
            v['environment']['SSH_AUTH_SOCK']=str(agent_path)
            return v
        def case(self,name,body):
            v=self.inputs(name);server=agent.AgentServer(v['agent'],agent.identity_body([(b'key',b'comment')]))
            try:
                self.file(v['profile'],ENCODE(v['spec']));config=v['root']/'runtime.json';self.file(config,ENCODE(v['runtime']))
                self.support.write(v['case']/'INPUTS_BEFORE.json',dict(files=peer.inventory(v['root']),physical=agent.frozen_tree(v['short'])))
                self.guard.capture(v['case']/'INPUTS_BEFORE.json')
                with Pair(self,v,config) as pair:
                    pair.load();pair.create();body(pair,v,server)
            finally:
                server.close()
                self.support.write(v['case']/'AGENT.json',dict(rows=server.rows,errors=server.errors,
                    final_frame=server.frame.hex(),body=server.body.hex(),pid=os.getpid()))
                self.guard.capture(v['case']/'AGENT.json')
            self.final.append((v['root'],peer.inventory(v['root'])))
            self.short_final.append((v['short'],agent.frozen_tree(v['short'])))
            self.support.write(v['case']/'INPUTS_AFTER.json',dict(files=self.final[-1][1],physical=self.short_final[-1][1]))
            self.guard.capture(v['case']/'INPUTS_AFTER.json')
            self.cases[-1]['passed']=True
            print(json.dumps(dict(case=name,status='PASS',comparisons=self.comparisons)),flush=True)
        def recheck(self):
            for path,value in self.final:assert peer.inventory(path)==value,path
            for path,value in self.short_final:assert agent.frozen_tree(path)==value,path
            for name,(target,before) in self.system_links.items():
                path=Path(name);after=path.lstat();assert os.readlink(path)==target
                assert all(getattr(before,k)==getattr(after,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_mtime_ns','st_ctime_ns'))
        def run(self):
            def healthy(p,v,s):
                p.run(0,stop=False)
                for kind in (1,2,3,2,1):p.run(kind,stop=False)
                p.run(0,False,stop=False)
            self.case('all-complete-original-Core-methods',healthy)
            for kind in (1,2,3):
                self.case('u128-high-'+str(kind),lambda p,v,s,k=kind:(p.run(0,stop=False),p.run(k,stop=False,deadline=(1<<64)+1)))
                self.case('expired-'+str(kind),lambda p,v,s,k=kind:(p.run(0,stop=False),p.run(k,False,stop=True,deadline=0)))
                self.case('cancelled-'+str(kind),lambda p,v,s,k=kind:(p.run(0,stop=False),p.cancel(),p.run(k,False,stop=True)))
                self.case('unpolled-drop-'+str(kind),lambda p,v,s,k=kind:(p.run(0,stop=False),p.free(p.start(k)),p.snapshot((0,False)),p.run(k,stop=False)))
            for kind in (2,3):
                self.case('unbound-'+str(kind),lambda p,v,s,k=kind:p.run(k,False,stop=True))
            for field in ('profile','config','known'):
                for mutation in ('bytes','replace','mode','hardlink','missing'):
                    for kind in (1,2,3):
                        def changed(p,v,s,f=field,m=mutation,k=kind):
                            p.run(0,stop=False);path=v[f]
                            if m=='bytes':path.write_bytes(path.read_bytes()+b'\n')
                            elif m=='replace':
                                old=path.read_bytes();path.rename(path.with_suffix('.old'));self.file(path,old)
                            elif m=='mode':path.chmod(0o640)
                            elif m=='hardlink':os.link(path,path.with_suffix('.other'))
                            elif m=='missing':path.unlink()
                            p.run(k,False,stop=True)
                        self.case('file-'+field+'-'+mutation+'-'+str(kind),changed)
            for mutation in ('mode','missing','replacement'):
                for kind in (2,3):
                    def changed_root(p,v,s,m=mutation,k=kind):
                        p.run(0,stop=False)
                        for path in p.paths.values():
                            if m=='mode':path.chmod(0o750)
                            elif m=='missing':path.rmdir()
                            else:path.rename(path.with_name(path.name+'-kept'));path.mkdir(mode=0o700)
                        p.run(k,False,stop=True)
                    self.case('actual-root-'+mutation+'-'+str(kind),changed_root)
            for body_name,body in [('keys-changed',agent.identity_body([(b'other',b'comment')])),
                ('empty-identities',agent.identity_body([])),('bad-response',b'\x05\0\0\0\0'),
                ('truncated-identity',b'\x0c\0\0\0\x01\0\0\0')]:
                for kind in (2,3):
                    def changed_agent(p,v,s,b=body,k=kind):
                        p.run(0,stop=False);s.frame=struct.pack('>I',len(b))+b
                        p.run(k,False,stop=True)
                    self.case('actual-agent-'+body_name+'-'+str(kind),changed_agent)
            for kind in (2,3):
                def deadline(p,v,s,k=kind):
                    # A separate input exercises the ORIGINAL fixed two-second
                    # agent cap after both implementations finish their full
                    # file stages. The earlier 500ms phase counterexample is
                    # retained below; no production deadline is extended.
                    p.run(0,stop=False);s.linger=3.0
                    p.run(k,False,typed=True,stop=k==3)
                self.case('typed-AgentLookupDeadline-'+str(kind),deadline)
            assert len(self.cases)==76,len(self.cases)
            self.recheck()
    return Gate

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','fixture','original','profile-gate','root-gate','agent-gate','agent-report','support','historical-loss-record','parent','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--fixture-sha256',required=True)
    parser.add_argument('--recovery-proof-sha256',required=True)
    a=parser.parse_args()
    for name,value in vars(a).items():
        if isinstance(value,Path):setattr(a,name,value.absolute() if name in ('parent','output') else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);(a.output/'cases').mkdir();os.umask(0o022)
    raw=a.support.read_bytes();assert SHA(raw)==SUPPORT
    support=ModuleType('core_complete_source_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();started=time.monotonic();gate=None
    report=dict(schema='hepta.runtime.pool-core-complete-verification-behavior.recovery.v1',status='FAIL',
        public_pool_qualified=False,whole_runtime_qualified=False,cloud_ci_qualified=False,
        all_public_query_consumers_serialized=False,full_Tokio_scheduler_qualified=False,
        process_master_queue_and_full_initialize_qualified=False,foreign_unwind_on_raw_workers_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
        loss_raw=guard.capture(a.historical_loss_record)
        assert SHA(loss_raw)==HISTORICAL_LOSS
        loss=json.loads(loss_raw)
        assert loss['schema']=='hepta.runtime.pool-core-recovery-historical-loss.v1'
        assert loss['historical_counterexample_bytes_recovered'] is False
        assert loss['old_gate_recovered'] is False and loss['old_qualification_relabelled'] is False
        assert loss['old_counterexample_accepted_as_equal'] is False
        retained={}
        for name,pin in loss['files'].items():
            assert Path(name).name==name
            retained[name]=guard.capture(a.historical_loss_record.parent/name,pin)
        readback=json.loads(retained['old-job-read.json'])
        assert readback['job_id']==loss['old_failed_job']
        for stream in ('stdout','stderr'):
            item=readback[stream];data=retained['old-job-'+stream+'.txt']
            assert item['offset']==0 and item['eof'] is True
            assert item['next_offset']==item['size']==len(data)
            assert bytes.fromhex(item['bytes_hex'])==data==item['text'].encode()
        rows=[json.loads(x) for x in retained['old-job-stdout.txt'].decode().splitlines()]
        assert len(rows)==75 and all(x['status']=='PASS' for x in rows[:-1])
        assert rows[-1]['status']=='FAIL' and rows[-1]['cases']==75 and rows[-1]['comparisons']==834
        stderr=retained['old-job-stderr.txt'].decode()
        assert 'deadline=time.monotonic_ns()+500_000_000' in stderr
        assert "'typed_deadline': True" in stderr and "'typed_deadline': False" in stderr
        assert 'observation SSH agent deadline: deadline has elapsed' in stderr
        assert 'observation validation cancelled or expired before authority acceptance' in stderr
        custody=json.loads(retained['CUSTODY_LOSS.json'])
        assert custody['previous_root']==loss['old_root']
        assert custody['old_paths_not_recreated'] is True
        probe=json.loads(custody['recovery_probe']['content'][0]['text'])
        missing=json.loads(probe['stdout']['text'])
        assert any(x['path']==loss['old_root'] and x['exists'] is False and x['errno']==2 for x in missing['paths'])
        original_source=guard.capture(Path(__file__).with_name('QUALIFIER_ORIGINAL.py'))
        assert SHA(original_source)=='b70c95e9fbc565926cf780def9f1dc027769a9f70a81d03e7fc69a15bb2921cf'
        proof_raw=guard.capture(Path(__file__).with_name('PROJECTION.json'))
        assert SHA(proof_raw)==a.recovery_proof_sha256
        proof=json.loads(proof_raw)
        actual_source=guard.capture(Path(__file__))
        assert support.pin(actual_source)==proof['executed']
        restored=actual_source.decode()
        for edit in reversed(proof['edits']):
            assert restored.count(edit['after'])==1
            restored=restored.replace(edit['after'],edit['before'])
        assert restored.encode()==original_source
        report.update(historical_loss=dict(path=str(a.historical_loss_record),identity=support.pin(loss_raw),
                complete_durable_streams_retained=True,missing_original_report_sha256=loss['old_failed_report_sha256'],
                missing_detail_pins=loss['missing_detail_pins'],old_counterexample_accepted_as_equal=False),
            historical_counterexample_bytes_recovered=False,old_gate_recovered=False,
            old_qualification_relabelled=False,old_paths_recreated=False,
            wall_clock_stage_equivalence_qualified=False,
            recovery_source_projection=dict(path=str(Path(__file__).with_name('PROJECTION.json')),
                identity=support.pin(proof_raw),whole_inverse_exact=True),
            typed_lookup_scenarios='new ordinary 8s total requests with actual peer blocking 3s; unchanged original agent min(deadline,now+2s) cap')
        raw=guard.capture(a.profile_gate);assert SHA(raw)==PROFILE_GATE
        peer=support.module('core_original_profile_transport',a.profile_gate,raw)
        root_raw=guard.capture(a.root_gate);assert SHA(root_raw)==ROOT_GATE
        root=support.module('core_original_root_transport',a.root_gate,root_raw)
        construction=peer.admit(a.fixture/'RESULT.json',a.fixture_sha256,guard)
        original=peer.admit(a.original/'RESULT.json',ORIGINAL,guard)
        assert construction['original_physical_members']==177 and construction['additional_core_members']==3
        assert construction['all_original_images_whole_bytes_preserved'] is True
        assert construction['original_linker_and_packer_executed'] is True
        assert construction['packer_whole_inverse_exact'] is True
        for key in ('complete_private_root_original_unchanged','complete_core_verification_methods_unchanged',
            'core_struct_inverse_exact','builder_whole_inverse_exact','original_tokio_select_and_completion_unchanged'):
            assert original['source_projection'][key] is True,key
        assert original['stdlib_complete_source_bound'] is True
        agent_report_raw=guard.capture(a.agent_report)
        assert SHA(agent_report_raw)=='8d1267946764e9b0c8fd1648b8143ec04283e838d5c006e8ca19c76d562247eb'
        agent_report=json.loads(agent_report_raw);assert agent_report['status']=='PASS'
        agent_raw=guard.capture(a.agent_gate)
        matches=[Path(name) for name,row in agent_report['inputs'].items()
            if name.endswith('/qualify_pool_agent_snapshot.py') and row['sha256']==SHA(agent_raw)]
        assert matches,'complete actual agent peer source absent from fixed predecessor'
        agent_rebindings=[]
        for path in matches:
            row=agent_report['inputs'][str(path)]
            assert support.pin(agent_raw)=={k:row[k] for k in ('bytes','sha256')}
            agent_rebindings.append(dict(old_path=str(path),new_path=str(a.agent_gate),
                complete_old_pin={k:row[k] for k in ('bytes','sha256')},
                current_physical_input=guard.files[a.agent_gate],old_path_reopened=False,
                complete_file_bytes_match_prior_pin=True,old_metadata_revalidated=False))
        assert agent_rebindings
        report['agent_source_rebindings']=agent_rebindings
        agent,agent_proof=selected_agent(a.agent_gate,guard,support,a.output)
        fixture,fixture_proof=peer.selected_fixture(a.runtime,guard,support,a.output,construction['inputs'])
        Original,transport_proof=root.original_transport(peer,raw,guard,support,a.output)
        native=Path(construction['executable']);binary=Path(original['binary']['path'])
        guard.capture(native,construction['executable_identity'])
        guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        gate=gate_class(peer,root,agent)(a,support,guard,fixture,native,binary,Original)
        gate.run()
        support.write(a.output/'CASES.json',gate.cases);guard.capture(a.output/'CASES.json')
        gate.recheck();guard.recheck()
        assert all(row['passed'] is True for row in gate.cases)
        report.update(status='PASS',cases=gate.cases,comparisons=gate.comparisons,
            actual_complete_Profile_Root_agent=True,actual_retained_raw_clone_workers=True,
            original_complete_Core_methods=['verify_files','verify_profile_for','verify_profile','verify_request_profile'],
            initialize_scope='exact original files/root/agent/OnceLock prefix only',
            diagnostics='full original chain and AgentLookupDeadline type; only proven random owned Root path normalized',
            arbitrary_anyhow_object_reconstruction_qualified=False,
            private_query_scope='same actual engine lease for Core worker/owner; other fixture selectors excluded during Core lifetime',
            scheduler_scope='explicit private poll_budget/start_branch capability; this gate supplies eligible/agent-first observations',
            original_exchange_seconds=60,original_cleanup_seconds=30,
            original_executor_transport='original Tokio reactor runs for a 1ms test transport turn before each explicit Core poll; no child is polled by that timer and absolute deadlines remain unchanged',
            core_destroy_contract='quiescent owner only; no concurrent create/start/request-free/destruction; busy count is not an Arc last-reference protocol',
            original_report=dict(path=str(a.original/'RESULT.json'),sha256=ORIGINAL),
            fixture_report=dict(path=str(a.fixture/'RESULT.json'),sha256=a.fixture_sha256),
            fixture_transport=fixture_proof,original_transport=transport_proof,agent_peer=agent_proof,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        report['traceback']=traceback.format_exc()
        if gate is not None:report.update(cases=gate.cases,comparisons=gate.comparisons)
        raise
    finally:
        report['elapsed_seconds']=time.monotonic()-started
        support.write(a.output/'RESULT.json',report)
        print(json.dumps(dict(status=report['status'],cases=len(report.get('cases',[])),
            comparisons=report.get('comparisons',0),elapsed=report['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True;main()

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original OwnedChild syscall errors, actual reaping timers, cancellation and FD0."""
import argparse
import ast
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
QUALIFIER='351ea2dcd09b11dd12405bbdfe6bc14d1c6d6d3a19562e14b34ae89f1e7269e5'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
PTRACE='c7ddcb2933baf584e25729be1cad5a86e1108a14bbc05225955ca2135452c47a'
PREDECESSOR={'bytes':3854303,'sha256':'b4fe814114efc95c89ffff17752e88c6f439b8a5f26c4d1f1618f78c82a85708'}
TRANSPORT='13d73b869bb580bf1654f040cc8e3c39d2678b49eb33963c9c6ef00432ddd757'

def module(path,name,guard=None,pin=None):
    raw=path.read_bytes() if guard is None else guard.capture(path)
    if pin:assert hashlib.sha256(raw).hexdigest()==pin,(str(path),pin)
    m=ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),m.__dict__);return m

def complete_selected(path,names,guard,support,namespace):
    raw=guard.capture(path);text=raw.decode();tree=ast.parse(text);selected=[]
    for name in names:
        found=[n for n in tree.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name==name]
        assert len(found)==1 and not found[0].decorator_list
        selected.append(ast.get_source_segment(text,found[0]))
    source='\n\n'.join(selected)+'\n'
    return support.module('owned_child_complete_selected_'+path.stem,path,source,namespace),dict(full=support.pin(raw),selected=support.pin(source.encode()))

def bind_qualified(path,guard,support,field):
    raw=guard.capture(path);report=json.loads(raw)
    assert report['status']=='PASS' and report['all_inputs_terminal_reread']
    for name,row in report[field].items():
        p=Path(name);guard.capture(p,{k:row[k] for k in ('bytes','sha256')})
        assert guard.files[p.absolute()]==row,(name,'predecessor metadata changed')
    return report,support.pin(raw)

def base(a):
    support=module(a.support,'owned_child_controls_support',pin=SUPPORT);guard=support.Guard()
    for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
    guard.tree(a.source)
    q=module(a.qualifier,'owned_child_fixed_gate',guard,QUALIFIER)
    helpers,selection=q.select_helpers(a.identity_gate,guard,support)
    build,build_pin=helpers.bind_report(a.build/'RESULT.json',guard,support)
    before=guard.capture(a.predecessor/'RESULT.json');assert support.pin(before)==PREDECESSOR
    prior=json.loads(before);assert prior['status']=='PASS' and prior['all_inputs_terminal_reread']
    for path in (a.qualifier,a.predecessor/'target.elf',a.predecessor/'test-capability.so'):
        row=prior['qualification_inputs'][str(path)];guard.capture(path,{k:row[k] for k in ('bytes','sha256')})
        assert guard.files[path]==row
    return support,guard,q,helpers,selection,build,build_pin,prior

def live_fds():
    # Enumeration itself may transiently occupy FD 0. Retain only descriptors
    # which still exist after the enumeration descriptor has been closed.
    result=set()
    for name in os.listdir('/proc/self/fd'):
        try:os.fstat(int(name))
        except OSError as error:
            assert error.errno==9
        else:result.add(name)
    return result

def projected_session(q,guard,support,path):
    raw=guard.capture(path);text=raw.decode();nodes=[n for n in ast.parse(text).body if isinstance(n,ast.ClassDef) and n.name=='Session']
    assert len(nodes)==1 and not nodes[0].decorator_list
    old=ast.get_source_segment(text,nodes[0]);new=old
    edits=[
        ("self.before=set(os.listdir('/proc/self/fd'))","self.before=_live_fds()"),
        ("assert set(os.listdir('/proc/self/fd'))==self.before","assert _live_fds()==self.before"),
        ('            chosen=table or native.table',
         '            if spec.get("reaped_before_owner",False):\n                status=U();assert native.test_reap(self.cap.context,ctypes.byref(status))==0\n                self.child.returncode=os.waitstatus_to_exitcode(status.value);self.cap.pid=0\n            chosen=table or native.table'),
        ('            assert native.new(ctypes.byref(chosen),ctypes.byref(native.anchor),ctypes.byref(self.cap),ctypes.byref(self.owner))==0 and self.owner.value',
         '            if spec.get("fd0",False):\n                os.close(0);self.before.discard("0")\n            assert native.new(ctypes.byref(chosen),ctypes.byref(native.anchor),ctypes.byref(self.cap),ctypes.byref(self.owner))==0 and self.owner.value'),
        ('assert pid.value==self.child.pid and fd.value==1 and not reaped.value',
         'assert pid.value==self.cap.pid and fd.value==int(spec.get("expect_pidfd",True)) and not reaped.value')]
    for a,b in edits:assert new.count(a)==1;new=new.replace(a,b)
    restored=new
    for a,b in reversed(edits):assert restored.count(b)==1;restored=restored.replace(b,a)
    assert restored==old
    m=support.module('owned_child_private_fd0_session',path,new+'\n',q.__dict__.copy()|{'_live_fds':live_fds})
    return m.Session,dict(full_source=support.pin(raw),old=support.pin(old.encode()),new=support.pin(new.encode()),
        edits=[dict(old=x,new=y) for x,y in edits],whole_complete_class_inverse_exact=True)

def native_lifecycle(q,native,session,kind):
    if kind=='fifo':
        future,_=session.start({'method':'wait'});session.retire(future)
        held,_=session.start({'method':'wait'});assert native.poll(held)==q.WAIT
        cancelled,_=session.start({'method':'terminal'});assert native.poll(cancelled)==q.WAIT
        last,_=session.start({'method':'verify_live'});assert native.poll(last)==q.WAIT
        session.retire(cancelled);assert native.poll(last)==q.WAIT;session.retire(held)
        assert native.poll(last)==96
        p=q.P();n=q.U();assert native.result(last,ctypes.byref(p),ctypes.byref(n))==96
        answer=q.decoded(ctypes.string_at(p,n.value),4);session.retire(last)
        terminal=session.run({'method':'terminal'},'lifecycle-terminal')['result']
        return dict(kind='fifo',unpolled_cancelled=True,queued_cancelled=True,held_cancelled=True,next=answer,terminal=terminal)
    assert kind=='timer'
    future,_=session.start({'method':'stop','seconds':30});assert native.poll(future)==q.WAIT
    session.retire(future)
    return dict(kind='timer',timed_future_cancelled=True,terminal=session.run({'method':'terminal'},'lifecycle-terminal')['result'])

def native_child(a):
    support,guard,q,helpers,selection,build,build_pin,prior=base(a)
    a.child_output.mkdir(mode=0o700);commands=support.Commands(a.child_output,guard)
    pf=module(a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py','owned_child_controls_preflight',guard,PREFLIGHT)
    closure=pf.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
    scope,loader=pf.loader(a.runtime,guard);images=scope['load_images'](a.runtime,a.build/'native')
    original_images={n:ctypes.string_at(i._address,i._size) for n,i in images.items()}
    for name,raw in original_images.items():assert support.pin(raw)==build['construction']['components'][name]['image_identity']
    table=q.Images(ctypes.cast(images['methods']._entry,q.P).value,q.IdentityImages(*(ctypes.cast(images[n]._entry,q.P).value for n in ('identity','metadata','error_text'))))
    native=q.Native(Path(build['libraries']['production']['path']),a.predecessor/'test-capability.so',table)
    Session,session_proof=projected_session(q,guard,support,a.qualifier)
    saved=fcntl.fcntl(0,fcntl.F_DUPFD_CLOEXEC,64);stream=os.fdopen(saved,'rb',buffering=0)
    loaded=helpers.loaded_files(guard,images);initial=guard.identities();session=None
    print(json.dumps(dict(ready=True,inputs=initial,loaded_files=loaded,build=build_pin,session_projection=session_proof)),flush=True)
    try:
        for line in stream:
            spec=json.loads(line);assert session is None,'exactly one private test request per worker'
            session=Session(native,a.predecessor/'target.elf',spec,commands,'actual')
            life=None
            if spec.get('lifecycle'):life=native_lifecycle(q,native,session,spec['lifecycle'])
            rows=[]
            for i,action in enumerate(spec['actions']):
                row=session.run(action,'action-'+str(i));rows.append(dict(action=action,result=row['result'],evidence=row))
            view=session.view;cleanup=session.close()
            print(json.dumps(dict(id=spec['id'],pid=view['pid'],pidfd=view['independent_signal_pidfd_present'],actions=rows,
                lifecycle=life,fixture_cleanup=cleanup,fixture_is_actual_child=True,Child_readiness_is_test_capability=True)),flush=True)
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==original_images[name]
        assert helpers.loaded_files(guard,images)==loaded
        support.write(a.child_output/'COMMANDS.json',commands.rows);guard.capture(a.child_output/'COMMANDS.json');guard.recheck()
        final=dict(status='PASS',closed=True,inputs=guard.identities(),all_inputs_terminal_reread=True,
            image_bytes_unchanged=True,anchor_state=native.state(),session_projection=session_proof,
            loader=loader,compiler_import_closure=closure)
        support.write(a.child_output/'RESULT.json',final);print(json.dumps(final),flush=True)
    finally:
        if session:session.emergency()
        stream.close()
        for image in images.values():image.close()

def cases(fixture):
    rows=[];terminal={'method':'terminal'};stop={'method':'stop'};wait={'method':'wait'}
    def add(name,fault,actions,args=None,**kw):
        rows.append(dict(id=name,fault=fault,fixture=str(fixture),args=args or ['pause'],actions=actions,**kw))
    add('ordinary','none',[terminal,{'method':'verify_live'},stop,wait])
    for kind in ('eintr','enosys','eperm'):
        add('pidfd-'+kind,'pidfd-open-'+kind,[{'method':'signal','signal':0},{'method':'verify_live'},stop,terminal],expect_pidfd=False)
    for kind in ('esrch','eintr','eacces'):
        add('signal-'+kind,'signal-'+kind,[{'method':'signal','signal':0},terminal,stop])
    add('signal-recheck-error-priority','signal-eacces-recheck-eio',[{'method':'stop','nanos':200000000},terminal])
    add('terminal-no-EINTR-retry','try-wait-eintr',[terminal,terminal,stop])
    add('verify-wait-error-first','try-wait-eio',[{'method':'verify_live'},{'method':'verify_live'},stop])
    add('wait-ready-EINTR','wait-after-readiness-eintr',[{'method':'signal','signal':9},wait,wait,terminal])
    add('unapproved-start-kill-error','start-kill-eacces',[stop,terminal],args=['ignore'],approved=False)
    add('actual-approved-three-second-reap','reap-timeout-approved',[stop,terminal],args=['ignore'])
    add('actual-unapproved-three-second-reap','reap-timeout-unapproved',[stop,terminal],args=['ignore'],approved=False)
    add('external-close-EINTR','external-close-eintr',[stop,wait])
    add('actual-external-FD0','fd0',[{'method':'signal','signal':0},stop,wait],fd0=True)
    add('actual-external-FD0-close-EINTR','external-close-eintr',[stop,wait],fd0=True)
    add('FIFO-cancel-complete-original','none',[],lifecycle='fifo')
    add('timer-cancel-complete-original','none',[],args=['ignore'],lifecycle='timer')
    add('actual-reaped-Child-unavailable-id','zero-id',[terminal,wait,{'method':'verify_live'},{'method':'signal','signal':0},stop,terminal],identity='none',approved=False,expect_pidfd=False,reaped_before_owner=True)
    return rows

def mapped_files(pid,guard):
    raw=Path('/proc/'+str(pid)+'/maps').read_bytes();files=[]
    for line in raw.decode().splitlines():
        parts=line.split(maxsplit=5)
        if len(parts)<6 or not parts[5].startswith('/'):continue
        name=parts[5]
        if name.startswith('/memfd:hepta-runtime-native'):
            assert parts[1]=='r-xp';continue
        assert not name.endswith(' (deleted)'),line
        p=Path(name).resolve(strict=True);guard.capture(p);files.append(str(p))
    return sorted(set(files)),raw

def main(a):
    a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    support,guard,q,helpers,selection,build,build_pin,prior=base(a)
    commands=support.Commands(a.output,guard);active=[];started=time.monotonic()
    report=dict(schema='hia.pool-owned-child.syscall-and-cancellation-controls.v1',status='FAIL',
        native_child_spawn_qualified=False,native_child_reaper_qualified=False,Tokio_timer_wheel_qualified=False,
        Tokio_cooperative_scheduler_qualified=False,Core_registry_or_activity_release_qualified=False,
        public_pool_qualified=False,whole_runtime_qualified=False)
    try:
        original,original_pin=bind_qualified(a.original/'RESULT.json',guard,support,'inputs')
        proof=original['source_projection']
        assert proof['original_complete_pidfd_constructor']==dict(bytes=244,sha256='7551dda2773b611b275d87a8a16d56567506f2c3f4833032b02de045f6485cfa')
        assert proof['unavailable_id_case_uses_actual_reaped_Child'] and proof['complete_signal_wait_terminal_verify_live_stop_unchanged'] and proof['real_Tokio_Child_and_AsyncMutex']
        _,predecessor_pin=bind_qualified(a.predecessor/'RESULT.json',guard,support,'qualification_inputs')
        old_controller=module(a.root_observer,'owned_child_original_ptrace',guard,PTRACE)
        new_controller=module(a.source/'pool_owned_child_ptrace.py','owned_child_errno_selection',guard)
        assert support.pin(guard.capture(a.transport))['sha256']==TRANSPORT
        transport,transport_proof=complete_selected(a.transport,('Child',),guard,support,
            dict(subprocess=subprocess,json=json,time=time,selectors=selectors,os=os,traceback=traceback))
        binary=Path(original['binary']['path']);guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        rows=[];count=0;life_count=0;loaded=helpers.loaded_files(guard,{})
        common=['--runtime',str(a.runtime),'--source',str(a.source),'--support',str(a.support),
            '--qualifier',str(a.qualifier),'--identity-gate',str(a.identity_gate),'--build',str(a.build),
            '--original',str(a.original),'--predecessor',str(a.predecessor),'--root-observer',str(a.root_observer),
            '--transport',str(a.transport)]
        for i,spec in enumerate(cases(a.predecessor/'target.elf')):
            answers={};traces={};ends={}
            for name in ('original','native'):
                child_output=a.output/f'native-{i}'
                argv=[binary] if name=='original' else [sys.executable,'-I','-B',Path(__file__),*common,'--native-child','--child-output',child_output]
                child=transport.Child(argv,commands,f'{i}-{name}');active.append(child)
                try:
                    mapped,before_maps=mapped_files(child.process.pid,guard)
                    commands.evidence(f'{i}-{name}.maps-before',before_maps)
                    if name=='native':
                        for path,pin in child.ready['inputs'].items():
                            guard.capture(Path(path),{k:pin[k] for k in ('bytes','sha256')});assert guard.files[Path(path)]==pin
                    observer=new_controller.create(old_controller,child.process.pid,spec['fault'])
                    begin=time.monotonic();answer,trace=child.call(spec,observer);elapsed=time.monotonic()-begin
                    assert answer['id']==spec['id'] and 'transport_error' not in answer,answer
                    expected_hits=0 if spec['fault'] in ('none','fd0','zero-id') else 2 if spec['fault']=='signal-eacces-recheck-eio' else 1
                    assert trace['injections']==expected_hits,(spec['id'],name,trace)
                    if spec.get('reaped_before_owner'):
                        assert answer['pid']==0 and trace['actual_child_pid']>0
                        assert not any(r['label']=='external-pidfd-open' for r in trace['syscalls'])
                    else:assert trace['actual_child_pid']==answer['pid']
                    assert trace['external_fd_still_owned'] is None
                    assert trace['actual_external_closes']==int(spec.get('expect_pidfd',True))
                    assert answer['pidfd'] is spec.get('expect_pidfd',True)
                    if spec.get('fd0'):assert trace['external_fd_observed']==0
                    assert any(r['label']=='try-wait' and r['kernel_return']==trace['actual_child_pid'] for r in trace['syscalls']),('actual child was not reaped',spec['id'],name,trace)
                    if spec['fault'].startswith('reap-timeout-'):assert elapsed>=2.9,(spec['id'],name,elapsed)
                    after_mapped,after_maps=mapped_files(child.process.pid,guard);assert after_mapped==mapped
                    commands.evidence(f'{i}-{name}.maps-after',after_maps)
                    closed=child.close();tail=closed.pop('tail')
                    if name=='native':
                        final=json.loads(tail);assert final['status']=='PASS' and final['all_inputs_terminal_reread'] and final['closed']
                        for path,pin in final['inputs'].items():
                            guard.capture(Path(path),{k:pin[k] for k in ('bytes','sha256')});assert guard.files[Path(path)]==pin
                        for path,pin in child.ready['inputs'].items():assert final['inputs'][path]==pin
                        guard.tree(child_output);closed['native_terminal_result']=support.pin(guard.capture(child_output/'RESULT.json'))
                    else:assert tail==b''
                    traces[name]=dict(trace=trace,elapsed_seconds=elapsed,evidence=commands.evidence(f'{i}-{name}.ptrace.json',json.dumps(trace,separators=(',',':')).encode()+b'\n'))
                    answers[name]=answer;ends[name]=closed
                finally:
                    if not child.closed:child.abort()
            left=answers['original'];right=answers['native']
            assert len(left['actions'])==len(right['actions'])==len(spec['actions'])
            for x,y in zip(left['actions'],right['actions'],strict=True):
                assert helpers.typed_equal(x['action'],y['action']) and helpers.typed_equal(x['result'],y['result']),(spec['id'],x,y)
                count+=1
            assert helpers.typed_equal(left['lifecycle'],right['lifecycle']),(spec['id'],left['lifecycle'],right['lifecycle'])
            if left['lifecycle'] is not None:life_count+=1
            rows.append(dict(request=spec,original=left,native=right,observations=traces,transport=ends,full_results_equal=True))
        assert helpers.loaded_files(guard,{})==loaded
        support.write(a.output/'COMMANDS.json',commands.rows);guard.capture(a.output/'COMMANDS.json');guard.recheck()
        report.update(status='PASS',cases=rows,cases_count=len(rows),comparisons=count,complete_future_cancellation_comparisons=life_count,
            source_original_report=original_pin,predecessor=predecessor_pin,normal_build=build_pin,
            transport_selection=transport_proof,helper_selection=selection,private_observer_complete_original=True,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            real_kernel_children=True,actual_original_three_second_deadline_preserved=True,
            no_text_or_ordinary_memory_mutation=True,complete_original_five_method_bodies=True,
            original_pidfd_block_complete=True,unavailable_id_uses_actual_reaped_child=True,
            original_Core_spawn_complete_qualified=False)
    except BaseException:
        report['traceback']=traceback.format_exc();raise
    finally:
        for child in active:
            if not child.closed:child.abort()
        report['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',report)
        print(json.dumps({k:report.get(k) for k in ('status','cases_count','comparisons','complete_future_cancellation_comparisons','elapsed_seconds')}),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','source','support','qualifier','identity-gate','build','original','predecessor','root-observer','transport'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--output',type=Path);p.add_argument('--native-child',action='store_true');p.add_argument('--child-output',type=Path)
    a=p.parse_args()
    for name,v in vars(a).items():
        if isinstance(v,Path):setattr(a,name,v.absolute() if name in ('output','child_output') else v.resolve(strict=True))
    if a.native_child:
        assert a.child_output is not None;native_child(a)
    else:
        assert a.output is not None;main(a)

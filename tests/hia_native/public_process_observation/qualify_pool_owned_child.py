#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original OwnedChild methods versus real HIA and actual child syscalls.

The private test Child capability is explicit: this is not qualification of
Tokio Child spawn, SignalReaper, cooperative scheduling or its timer wheel.
"""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import struct
import subprocess
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
IDENTITY_GATE='9b981319ce64edc571d731e9f8436fd62c759cd3d571b5d3cb3e3614030998c5'
ORIGINAL_REPORT={'bytes':3817415,'sha256':'e357b285f2716862697d4df50ccb2fd7b036ad7b1bb03b3d18a14a14be0d15ad'}
U=ctypes.c_uint64
P=ctypes.c_void_p
IMAGE=ctypes.CFUNCTYPE(U,P,U,P,U,P,U)
INVALID=0xffffffff
WAIT=0xffffffdf
BUSY=0xfffffff9
OPS={'signal':1,'wait':2,'terminal':3,'verify_live':4,'stop':5}

class IdentityImages(ctypes.Structure):
    _fields_=[(n,P) for n in ('identity','metadata','error_text')]
class Images(ctypes.Structure):
    _fields_=[('methods',P),('identity',IdentityImages)]
class Child(ctypes.Structure):
    _fields_=[('context',P),('pid',U)]+[(n,P) for n in
        ('lock_poll','cancel_lock','try_wait','poll_wait','start_kill','has_budget','timer_new','timer_poll','timer_drop')]

def select_helpers(path,guard,support):
    raw=guard.capture(path)
    assert support.pin(raw)['sha256']==IDENTITY_GATE
    text=raw.decode();tree=ast.parse(text);parts={}
    for name in ('typed_equal','bind_report','loaded_files'):
        nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
        assert len(nodes)==1 and not nodes[0].decorator_list
        parts[name]=ast.get_source_segment(text,nodes[0])
    selected='\n\n'.join(parts.values())+'\n'
    module=support.module('owned_child_original_evidence_helpers',path,selected,
        dict(Path=Path,json=json,os=os,sys=sys,ctypes=ctypes))
    proof=dict(file=support.pin(raw),selected={n:support.pin(s.encode()) for n,s in parts.items()})
    return module,proof

def request(action):
    op=OPS[action['method']]
    return struct.pack('<8Q',int.from_bytes(b'HPOCQ001','little'),op,
        int(action.get('signal',0))&((1<<64)-1),action.get('seconds',0),action.get('nanos',0),0,0,0)

def decoded(raw,operation):
    assert len(raw)>=96 and raw[:8]==b'HPOCR001'
    q=struct.unpack_from('<12Q',raw)
    assert q[1]==operation and q[2] in (0,1) and q[5]<=4095 and q[6]==len(raw)-96 and not any(q[8:])
    if q[2]==0:
        expected=1 if operation==2 else 2 if operation==3 else 0
        assert q[3]==expected and not q[5] and not q[6] and len(raw)==96
        if expected==0:assert q[4]==0;value=None
        elif expected==1:
            signed=ctypes.c_int64(q[4]).value
            assert -(1<<31)<=signed<(1<<31);value={'raw':signed}
        else:assert q[4] in (0,1);value=bool(q[4])
        return dict(ok=True,value=value,error=None,raw_errno=None)
    assert q[3]==q[4]==0 and q[6]>0
    return dict(ok=False,value=None,error=raw[96:].decode(),raw_errno=q[5] or None)

class Native:
    def __init__(self,library,backend,table,fallback=False):
        self.lib=ctypes.CDLL(str(library));self.backend=ctypes.CDLL(str(backend));self.table=table
        self.anchor=(U*4)()
        for name,args in (('identity_test_anchor_init',[P]),('identity_test_anchor_load',[P,P]),('identity_test_anchor_store',[P,U])):
            f=getattr(self.lib,name);f.argtypes=args;f.restype=ctypes.c_int
        assert self.lib.identity_test_anchor_init(ctypes.byref(self.anchor))==0
        if fallback:assert self.lib.identity_test_anchor_store(ctypes.byref(self.anchor),2)==0
        specs={'new':([ctypes.POINTER(Images),P,ctypes.POINTER(Child),ctypes.POINTER(P)],'new'),
            'approve':([P,U],'approve'),'start':([P,P,U,ctypes.POINTER(P)],'start'),
            'poll':([P],'poll'),'result':([P,ctypes.POINTER(P),ctypes.POINTER(U)],'result'),
            'drop':([P],'drop'),'free_request':([P],'free_request'),'free':([P],'free'),
            'view':([P,ctypes.POINTER(U),ctypes.POINTER(U),ctypes.POINTER(U)],'view')}
        for attr,(args,suffix) in specs.items():
            f=getattr(self.lib,'runtime_pool_owned_child_'+suffix+'_native');f.argtypes=args;f.restype=U;setattr(self,attr,f)
        for attr,args in {'context_new':[U,ctypes.POINTER(Child)],'bind':[P,ctypes.POINTER(IdentityImages),P,U,U],
            'reap':[P,ctypes.POINTER(U)],'log':[P,ctypes.POINTER(P),ctypes.POINTER(U)],'context_free':[P]}.items():
            f=getattr(self.backend,'owned_child_test_'+attr);f.argtypes=args;f.restype=U;setattr(self,'test_'+attr,f)
    def state(self):
        v=U();assert self.lib.identity_test_anchor_load(ctypes.byref(self.anchor),ctypes.byref(v))==0;return v.value

class Session:
    def __init__(self,native,fixture,spec,commands,label,table=None):
        self.native=native;self.commands=commands;self.label=label;self.owner=P();self.cap=Child();self.requests=[];self.closed=False
        self.before=set(os.listdir('/proc/self/fd'))
        self.child=subprocess.Popen([str(fixture),*spec['args']],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.ready=b'';self.actual_actions=[]
        try:
            end=time.monotonic()+5
            while len(self.ready)<8:
                left=end-time.monotonic();assert left>0,'fixture readiness deadline'
                assert select.select([self.child.stdout],[],[],left)[0]
                part=os.read(self.child.stdout.fileno(),8-len(self.ready));assert part,'fixture premature EOF';self.ready+=part
            assert self.ready==b'HPOCRDY1';self.child.stdout.close()
            self.readiness=commands.evidence(label+'.readiness',self.ready)
            assert native.test_context_new(self.child.pid,ctypes.byref(self.cap))==0
            chosen=table or native.table
            assert native.new(ctypes.byref(chosen),ctypes.byref(native.anchor),ctypes.byref(self.cap),ctypes.byref(self.owner))==0 and self.owner.value
            identity=spec.get('identity','actual')
            if identity!='none':
                assert identity in ('actual','wrong_birth')
                assert native.test_bind(self.owner,ctypes.byref(chosen.identity),ctypes.byref(native.anchor),self.child.pid,identity=='wrong_birth')==0
            assert native.approve(self.owner,bool(spec.get('approved',True)))==0
            pid=U();fd=U();reaped=U()
            assert native.view(self.owner,ctypes.byref(pid),ctypes.byref(fd),ctypes.byref(reaped))==0
            assert pid.value==self.child.pid and fd.value==1 and not reaped.value
            self.view={'pid':pid.value,'independent_signal_pidfd_present':bool(fd.value),'reaped':bool(reaped.value)}
        except BaseException:
            self.emergency();raise
    def start(self,action):
        wire=request(action);storage=ctypes.create_string_buffer(wire);future=P()
        assert self.native.start(self.owner,storage,len(wire),ctypes.byref(future))==0 and future.value
        self.requests.append(future);return future,wire
    def retire(self,future):
        assert self.native.free_request(future)==0
        self.requests=[f for f in self.requests if f.value!=future.value]
    def run(self,action,label):
        future,wire=self.start(action);began=time.monotonic();pending=0
        while True:
            code=int(self.native.poll(future))
            if code!=WAIT:break
            pending+=1;assert time.monotonic()-began<10,'method exchange exceeded existing fixture bound';time.sleep(.001)
        assert 96<=code<0xffffff00,(action,hex(code),self.logs())
        ptr=P();extent=U();assert self.native.result(future,ctypes.byref(ptr),ctypes.byref(extent))==code and extent.value==code and ptr.value
        raw=ctypes.string_at(ptr,extent.value);answer=decoded(raw,OPS[action['method']])
        assert self.native.poll(future)==code
        assert self.native.result(future,ctypes.byref(ptr),ctypes.byref(extent))==code and ctypes.string_at(ptr,extent.value)==raw
        row=dict(action=action,result=answer,pending_polls=pending,elapsed_seconds=time.monotonic()-began,
            input=self.commands.evidence(label+'.request',wire),response=self.commands.evidence(label+'.response',raw),
            terminal_replay_byte_exact=True)
        self.actual_actions.append(row);self.retire(future);return row
    def logs(self):
        ptr=P();extent=U();assert self.native.test_log(self.cap.context,ctypes.byref(ptr),ctypes.byref(extent))==0
        assert extent.value%32==0
        return ctypes.string_at(ptr,extent.value)
    def close(self):
        if self.closed:return None
        for future in list(self.requests):self.retire(future)
        status=U();assert self.native.test_reap(self.cap.context,ctypes.byref(status))==0
        # Separate fixture cleanup is not a compared successful method/release.
        cleanup=self.run({'method':'terminal'},self.label+'.cleanup-observe')
        assert cleanup['result']==dict(ok=True,value=True,error=None,raw_errno=None)
        raw=self.logs();trace=self.commands.evidence(self.label+'.capability-events',raw)
        rows=[list(v) for v in struct.iter_unpack('<4Q',raw)]
        assert self.native.free(self.owner)==0;self.owner=P()
        assert self.native.test_context_free(self.cap.context)==0;self.cap=Child()
        self.child.returncode=os.waitstatus_to_exitcode(ctypes.c_int64(status.value).value)
        assert set(os.listdir('/proc/self/fd'))==self.before
        self.closed=True
        return dict(raw_exit_status=ctypes.c_int64(status.value).value,returncode=self.child.returncode,
            trace=trace,events=rows,FD_set_unchanged=True,fixture_only_not_Core_release=True)
    def emergency(self):
        try:
            if self.owner.value and self.cap.context:self.close();return
        except BaseException:pass
        if self.child.returncode is None:
            try:os.kill(self.child.pid,9)
            except ProcessLookupError:pass
            try:self.child.wait(timeout=3)
            except BaseException:pass
        if self.child.stdout and not self.child.stdout.closed:self.child.stdout.close()

def corpus(fixture):
    terminal={'method':'terminal'};verify={'method':'verify_live'};wait={'method':'wait'}
    stop0={'method':'stop','seconds':0,'nanos':0}
    rows=[]
    def add(name,args,actions,**kw):rows.append(dict(id=name,fixture=str(fixture),args=args,actions=actions,**kw))
    add('approved-zero-grace',['pause'],[terminal,verify,{'method':'signal','signal':0},stop0,terminal,wait,verify,{'method':'signal','signal':0},stop0])
    add('approved-term-grace',['pause'],[{'method':'stop','seconds':0,'nanos':200000000},wait,terminal])
    add('approved-ignore-term',['ignore'],[{'method':'stop','seconds':0,'nanos':30000000},wait,terminal])
    add('unapproved-kill',['ignore'],[terminal,{'method':'stop','seconds':1,'nanos':0},wait],approved=False)
    add('unapproved-unbound',['ignore'],[stop0,wait],approved=False,identity='none')
    add('unapproved-wrong-identity',['pause'],[stop0,wait],approved=False,identity='wrong_birth')
    for identity in ('none','wrong_birth'):
        add(identity+'-zero-grace',['pause'],[verify,{'method':'signal','signal':0},stop0,terminal],identity=identity)
        add(identity+'-term-grace',['pause'],[{'method':'stop','seconds':0,'nanos':50000000},terminal],identity=identity)
    for signal in (-2147483648,-1,65,100000,2147483647):
        add('signal-error-'+str(signal),['pause'],[{'method':'signal','signal':signal},terminal,verify,stop0])
    add('signal-kill-then-wait',['pause'],[{'method':'signal','signal':9},wait,wait,terminal])
    add('natural-exit-status',['exit'],[wait,wait,terminal,verify,stop0])
    add('duration-overflow-far-future',['pause'],[{'method':'stop','seconds':(1<<64)-1,'nanos':999999999},wait])
    add('one-nanosecond-grace-ignore-term',['ignore'],[{'method':'stop','seconds':0,'nanos':1},wait])
    return rows

def raw_controls(scope,image):
    Guarded=scope['Guarded'];call=scope['native_call'];valid=request({'method':'terminal'});rows=[]
    def run(name,wire,cap,workcap,wfill=0):
        with Guarded(cap) as out,Guarded(workcap) as work:
            if cap:ctypes.memset(out.address,0xa5,cap)
            if workcap:ctypes.memset(work.address,wfill,workcap)
            code=call(image,wire,out,work);raw=out.read(cap)
        rows.append(dict(id=name,returned=code,output_sha256=hashlib.sha256(raw).hexdigest()))
        return code,raw
    for n in (0,1,7,63,65):
        code,out=run('length-'+str(n),(valid+b'x')[:n],128,8192);assert code==INVALID and out==b'\xa5'*128
    for at,value in ((0,0),(8,0),(8,6),(16,1),(24,1),(32,1),(40,1),(48,1),(56,1)):
        wire=bytearray(valid);struct.pack_into('<Q',wire,at,value)
        code,out=run('field-'+str(at)+'-'+str(value),bytes(wire),128,8192);assert code==INVALID and out==b'\xa5'*128
    for signal in (1<<31,(1<<64)-(1<<31)-1):
        wire=bytearray(request({'method':'signal','signal':0}));struct.pack_into('<Q',wire,16,signal)
        code,out=run('non-i32-signal-'+str(signal),bytes(wire),128,8192);assert code==INVALID and out==b'\xa5'*128
    wire=bytearray(request({'method':'stop'}));struct.pack_into('<Q',wire,32,1000000000)
    code,out=run('invalid-duration-nanos',bytes(wire),128,8192);assert code==INVALID and out==b'\xa5'*128
    for cap in (0,1,31):
        code,out=run('short-output-'+str(cap),valid,cap,8192);assert code==0xfffffffe and out==b'\xa5'*cap
    for cap in (0,1,8191):
        code,out=run('workspace-growth-'+str(cap),valid,32,cap)
        assert code==0xffffffd0 and out==b'HGRWS002'+struct.pack('<3Q',1,8192,0)
    code,out=run('dirty-initial-workspace',valid,128,8192,0x5a);assert code==INVALID and out==b'\xa5'*128
    return rows

def lifecycle_controls(native,fixture,commands):
    rows=[];spec=dict(args=['pause'],identity='actual',approved=True)
    s=Session(native,fixture,spec,commands,'lifecycle')
    try:
        assert native.free(s.owner)==BUSY
        unpolled,_=s.start({'method':'wait'});s.retire(unpolled)
        holder,_=s.start({'method':'wait'});assert native.poll(holder)==WAIT
        queued,_=s.start({'method':'terminal'});assert native.poll(queued)==WAIT
        last,_=s.start({'method':'verify_live'});assert native.poll(last)==WAIT
        assert native.drop(queued)==0 and native.drop(queued)==0
        s.retire(queued)
        assert native.poll(last)==WAIT
        assert native.drop(holder)==0;s.retire(holder)
        assert native.poll(last)==96
        ptr=P();n=U();assert native.result(last,ctypes.byref(ptr),ctypes.byref(n))==96
        assert decoded(ctypes.string_at(ptr,n.value),4)==dict(ok=True,value=None,error=None,raw_errno=None)
        s.retire(last)
        assert native.free(s.owner)==BUSY
        live=s.run({'method':'terminal'},'lifecycle.live');assert live['result']['value'] is False
        rows.append(dict(id='unpolled-pending-queued-drop',unpolled_cancelled=True,queued_cancelled=True,
            held_future_cancelled=True,next_FIFO_waiter_completed=True,child_still_live=True,owner_free_BUSY=True,
            separate_cleanup=s.close()))
    finally:s.emergency()
    s=Session(native,fixture,dict(args=['ignore'],approved=True),commands,'timer-drop')
    try:
        future,_=s.start({'method':'stop','seconds':30});assert native.poll(future)==WAIT
        assert native.drop(future)==0;s.retire(future)
        live=s.run({'method':'terminal'},'timer-drop.live');assert live['result']['value'] is False
        rows.append(dict(id='timer-pending-drop',timer_retired_before_unlock=True,child_still_live=True,separate_cleanup=s.close()))
    finally:s.emergency()
    return rows

def frame_controls(native,fixture,commands,actual_entry):
    actual=IMAGE(actual_entry);rows=[]
    changes=[('return-high-u32',None,None),('terminal-unit-kind',24,0),('terminal-status-kind',24,1),
        ('wrong-operation',8,4),('bad-kind',16,2),('bool-two',32,2),('success-errno',40,1),
        ('bad-length',48,1),('reserved',64,1)]
    for i,(name,at,value) in enumerate(changes):
        enabled=[True];hits=[]
        def wrapped(a,n,o,cap,w,wcap):
            result=int(actual(a,n,o,cap,w,wcap))
            if enabled[0]:
                if at is None:hits.append(result);return result|(1<<32)
                if 96<=result<0xffffff00:
                    old=U.from_address(o+at).value;U.from_address(o+at).value=value;hits.append([result,old,value])
            return result
        callback=IMAGE(wrapped);table=Images(ctypes.cast(callback,P).value,native.table.identity)
        s=Session(native,fixture,dict(args=['pause']),commands,'frame-'+str(i),table)
        try:
            future,_=s.start({'method':'terminal'});returned=int(native.poll(future));assert returned==INVALID and hits,(name,returned,hits)
            ptr=P(1);size=U(1);assert native.result(future,ctypes.byref(ptr),ctypes.byref(size))==INVALID and not ptr.value and not size.value
            s.retire(future);enabled[0]=False
            rows.append(dict(id=name,returned=returned,hits=hits,result_cleared=True,separate_cleanup=s.close()))
        finally:enabled[0]=False;s.emergency()
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','source','support','identity-gate','build','original','output'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('owned_child_guard');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);images={};sessions=[];began=time.monotonic()
    report=dict(schema='hia.pool-owned-child-methods.qualification.v1',status='FAIL',
        test_child_capability=True,native_child_spawn_qualified=False,native_child_reaper_qualified=False,
        Tokio_timer_wheel_qualified=False,Tokio_cooperative_scheduler_qualified=False,
        Core_registry_or_activity_release_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for p in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(p)
        guard.tree(a.source)
        helpers,helpers_proof=select_helpers(a.identity_gate,guard,support)
        assert support.pin(guard.capture(a.original/'RESULT.json'))==ORIGINAL_REPORT
        original,original_pin=helpers.bind_report(a.original/'RESULT.json',guard,support)
        build,build_pin=helpers.bind_report(a.build/'RESULT.json',guard,support)
        assert build['schema']=='hia.pool-owned-child.native-build.v1' and not build['native_child_spawn_qualified'] and not build['native_child_reaper_qualified']
        binary=Path(original['binary']['path']);guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        preflight_path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(preflight_path);assert support.pin(raw)['sha256']==PREFLIGHT
        preflight=support.module('owned_child_preflight',preflight_path,raw)
        closure=preflight.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
        scope,loader_proof=preflight.loader(a.runtime,guard);images=scope['load_images'](a.runtime,a.build/'native')
        assert set(images)=={'methods','identity','metadata','error_text'}
        image_bytes={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
        for name,raw in image_bytes.items():assert support.pin(raw)==build['construction']['components'][name]['image_identity']
        table=Images(ctypes.cast(images['methods']._entry,P).value,IdentityImages(*(ctypes.cast(images[n]._entry,P).value for n in ('identity','metadata','error_text'))))
        tools={n:Path(shutil.which(n)).resolve(strict=True) for n in ('cc','as','ld','nm','readelf')}
        for n,p in tools.items():guard.capture(p);commands.run('version-'+n,[p,'--version'],timeout=30)
        for n in ('cc1','collect2'):
            p=commands.run('actual-'+n,[tools['cc'],'-print-prog-name='+n],timeout=30);guard.capture(Path(p.decode().strip()).resolve(strict=True))
        for n in ('LD_PRELOAD','LD_LIBRARY_PATH','CPATH','C_INCLUDE_PATH','GCC_EXEC_PREFIX','COMPILER_PATH'):assert not os.environ.get(n),n
        headers=Path(build['source']);c=a.source/'pool_owned_child_test_capability.c'
        deps=commands.run('backend-headers',[tools['cc'],'-I'+str(headers),'-M','-MT','hia_input',c],timeout=30).decode().replace('\\\n',' ')
        assert deps.startswith('hia_input:')
        for p in shlex.split(deps.split(':',1)[1]):guard.capture(Path(p).resolve(strict=True))
        library=Path(build['libraries']['production']['path']);backend=a.output/'test-capability.so'
        flags=['-I'+str(headers),'-std=c11','-O2','-ffreestanding','-fno-builtin','-fPIC','-fno-stack-protector',
            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fcf-protection=none','-Wall','-Wextra','-Werror','-Wno-unused-function']
        commands.run('build-test-capability',[tools['cc'],*flags,'-shared','-nostdlib','-Wl,-z,noexecstack','-Wl,-Bsymbolic',c,library,'-o',backend],timeout=60)
        guard.capture(backend);dynamic=commands.run('test-capability-dynamic',[tools['readelf'],'-dW',backend],timeout=30)
        assert dynamic.count(b'(NEEDED)')==1 and str(library).encode() in dynamic
        target_o=a.output/'target.o';fixture=a.output/'target.elf'
        commands.run('fixture-as',[tools['as'],'--64','-o',target_o,a.source/'pool_owned_child_test_fixture.S'],timeout=30);guard.capture(target_o)
        commands.run('fixture-ld',[tools['ld'],'-nostdlib','-static','--no-dynamic-linker','-z','noexecstack','-e','_start','-o',fixture,target_o],timeout=30);guard.capture(fixture)
        assert not commands.run('fixture-undefined',[tools['nm'],'-u',fixture],timeout=30)
        header=commands.run('fixture-header',[tools['readelf'],'-lW',fixture],timeout=30);assert b'INTERP' not in header and b'RWE' not in header
        native=Native(library,backend,table)
        loaded=helpers.loaded_files(guard,images)
        specs=corpus(fixture)
        body=b''.join(json.dumps(row,separators=(',',':')).encode()+b'\n' for row in specs)
        stdout=commands.run('complete-original-owned-child-methods',[binary],body=body,timeout=30)
        expected=[json.loads(line) for line in stdout.splitlines()];assert len(expected)==len(specs)
        rows=[];comparisons=0
        for index,(spec,want) in enumerate(zip(specs,expected,strict=True)):
            assert want['id']==spec['id'] and 'transport_error' not in want and want['pidfd'] is True,want
            s=Session(native,fixture,spec,commands,'case-'+str(index));sessions.append(s);answers=[]
            try:
                assert len(want['actions'])==len(spec['actions'])
                for j,(action,w) in enumerate(zip(spec['actions'],want['actions'],strict=True)):
                    assert helpers.typed_equal(action,w['action'])
                    answer=s.run(action,f'case-{index}-action-{j}')
                    assert helpers.typed_equal(answer['result'],w['result']),(spec['id'],action,w['result'],answer['result'],s.logs().hex())
                    comparisons+=1;answers.append(answer)
                rows.append(dict(id=spec['id'],request=spec,original=want,native=answers,actual_child=s.view,
                    readiness=s.readiness,separate_fixture_cleanup=s.close()))
            finally:s.emergency()
        raw_rows=raw_controls(scope,images['methods'])
        lifecycle=lifecycle_controls(native,fixture,commands)
        frames=frame_controls(native,fixture,commands,table.methods)
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==image_bytes[name]
        assert helpers.loaded_files(guard,images)==loaded
        for name,path in tools.items():assert Path(shutil.which(name)).resolve(strict=True)==path
        support.write(a.output/'COMMANDS.json',commands.rows);assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
        guard.recheck()
        report.update(status='PASS',cases=rows,cases_count=len(rows),comparisons=comparisons,
            raw_controls=raw_rows,raw_control_count=len(raw_rows),lifecycle_controls=lifecycle,
            frame_controls=frames,complete_original_five_methods=True,actual_test_children_reaped=True,
            normal_build_report=build_pin,original_report=original_pin,helpers=helpers_proof,loader=loader_proof,
            compiler_import_closure=closure,loaded_files=loaded,metadata_anchor_final=native.state(),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        report['traceback']=traceback.format_exc();raise
    finally:
        for session in sessions:session.emergency()
        for image in images.values():image.close()
        report['elapsed_seconds']=time.monotonic()-began;support.write(a.output/'RESULT.json',report)
        print(json.dumps({k:report.get(k) for k in ('status','cases_count','comparisons','raw_control_count','elapsed_seconds')}),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()

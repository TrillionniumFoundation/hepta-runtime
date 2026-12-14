#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the real query transport, complete daemon and stdio scope in native HIA.

Python supplies an external, bounded Linux syscall/relocation observer only.
Every query framing, channel decision, deadline, reply check and scope policy
executes in the compiled HIA components. The original daemon is a complete
prior native product whose entire byte image is independently reconstructed.
This is not public root registration or original cold / installed admission.
"""
from __future__ import annotations
import argparse
import ast
import base64
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

HERE='authoring/public_request_audit_v1/'
COMPILER='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
SOURCE='0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
OBSERVER='830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
LOADER='authoring/public_process_wait_v1/diagnose_native.py'
LOADER_PIN={'bytes':28217,'sha256':'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'}
PRIOR='cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
ROLES=('session','files','records','archive','layout','retention','root','scan','write',
       'recovery','leases','open','response','metadata','intent','history','archive_query',
       'batch','index','index_tree','json')
HEPTA='fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
TREE='6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
MASK=(1<<64)-1

def need(value,reason):
    if not value:raise ValueError(reason)

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encoded(value):return (json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
def words(*values):return struct.pack('<'+'Q'*len(values),*values)
def word(raw,offset):return struct.unpack_from('<Q',raw,offset)[0]
def changed(raw,offset,value):
    raw=bytearray(raw);struct.pack_into('<Q',raw,offset,value);return bytes(raw)
def module(path,raw):
    value=types.ModuleType('audit_query_transport_'+path.stem);value.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),value.__dict__);return value

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','compiler','observer','generation-directory','daemon-build','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
         'isolated -I -B without assertion removal required')
    for name in ('runtime','hepta','compiler','observer','generation_directory','daemon_build'):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'calls').mkdir();(args.output/'wire').mkdir()
    started=time.monotonic_ns();captures={};images={};drivers=[];daemon=None;paused=False
    report=dict(schema='hepta.runtime.public-request-audit-query-transport-native.v1',status='RUNNING',
        cases=[],controls=[],native_calls=[],mechanical_actions=[],reference_comparisons=[],
        original_query_seconds=3,complete_cold_qualified=False,installed_qualified=False,
        root_transport_integrated=False,root_audit_lifecycle_integrated=False,
        active_ticket_capacity_parity=False,public_route_registered=False,
        original_rust_differential_executed=False,production_activated=False)
    def save(): (args.output/'REPORT.json').write_bytes(encoded(report))
    def read(path):
        path=Path(path).absolute();before=path.lstat()
        need(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1,
             'canonical single-link source required: '+str(path))
        raw=path.read_bytes();after=path.lstat()
        need(all(getattr(before,k)==getattr(after,k) for k in
                 ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),
             'source changed: '+str(path))
        need(path not in captures or captures[path]==raw,'captured source changed')
        captures[path]=raw;return raw
    def git(*cmd):return subprocess.check_output(['git','-C',str(args.hepta),*cmd],timeout=20)
    try:
        read(Path(__file__))
        need(git('rev-parse','HEAD').decode().strip()==HEPTA
             and git('rev-parse','HEAD^{tree}').decode().strip()==TREE
             and git('status','--porcelain','--untracked-files=no')==b'',
             'fixed original invocation tree differs')
        compiler,observer=read(args.compiler),read(args.observer)
        need(pin(compiler)=={'bytes':646696,'sha256':COMPILER}
             and pin(observer)=={'bytes':1107,'sha256':OBSERVER},'current compiler/observer differs')
        generations=[]
        for label in ('B1','B2','B3'):
            d=args.generation_directory
            receipt=json.loads(read(d/(label+'.receipt.json')))
            source=read(d/(label+'.input.bin'));produced=read(d/(label+'.image.bin'))
            output=read(d/(label+'.output.bin'))
            need(pin(source)=={'bytes':475486,'sha256':SOURCE} and produced==compiler
                 and receipt['status']=='returned' and receipt['abi_status']==0
                 and receipt['source_unchanged'] is True and receipt['forbidden_compiler_modules_loaded']==[]
                 and receipt['input_sha256']==SOURCE and receipt['produced_sha256']==COMPILER
                 and receipt['core_u32']==receipt['produced_bytes']==len(compiler)
                 and len(output)==1<<20 and output[:len(compiler)]==compiler
                 and pin(output)['sha256']==receipt['output_sha256']
                 and receipt['limits']['output_capacity']==receipt['limits']['workspace_bytes']==1<<20,
                 'actual original generation guards differ: '+label)
            if label!='B1':need(receipt['artifact_sha256']==COMPILER,'generation predecessor differs')
            generations.append(dict(label=label,receipt=receipt,source=pin(source),image=pin(produced),output=pin(output)))
        report['compiler']=dict(image=pin(compiler),source=pin(source),generations=generations,
                                three_generations_byte_identical=True,qualification_transferred=False)
        original=read(args.runtime/LOADER)
        need(pin(original)==LOADER_PIN,'complete original native loader differs')
        old=("COMPILER_SHA = '"+PRIOR+"'").encode();new=("COMPILER_SHA = '"+COMPILER+"'").encode()
        need(original.count(old)==1,'single compiler selection required')
        derived=original.replace(old,new,1)
        guards=lambda raw:[ast.dump(n,include_attributes=False) for n in ast.walk(ast.parse(raw))
                           if isinstance(n,(ast.Assert,ast.Raise))]
        need(derived.replace(new,old,1)==original and guards(derived)==guards(original),
             'whole loader inverse or guards differ')
        loader_path=args.output/'current_development_loader.py';loader_path.write_bytes(derived)
        loader=module(loader_path,read(loader_path));inputs=loader.Inputs()
        report['loader']=dict(original=LOADER_PIN,derived=pin(derived),whole_inverse_exact=True,
                              all_original_guards_retained=True,production_loader_modified=False)
        for author_name,folder in [('author.py','generated'),('author_scope.py','scope-generated'),
                                   ('author_transport.py','transport-generated')]:
            path=args.runtime/HERE/author_name;author=module(path,read(path))
            for name,raw in author.derive(args.runtime,args.hepta).items():
                need(read(args.runtime/HERE/folder/name)==raw,'complete source replay differs: '+name)
        build=json.loads(read(args.daemon_build/'BUILD.json'))
        build_rows=json.loads(read(args.daemon_build/'IMAGES.json'))
        template=json.loads(read(args.daemon_build/'template.stdout'))
        need(build['status']=='DEVELOPMENT_NATIVE_BUILD_PASS' and build['fresh_compiles']==22
             and build['roles']==list(ROLES) and build['complete_cold_qualified'] is False,
             'complete prior native daemon build required')
        prefix=bytearray(base64.b64decode(template['prefix'],validate=True))
        pieces={role:read(Path(build_rows[role]['image'])) for role in ROLES}
        size=len(prefix)+sum(map(len,pieces.values()));struct.pack_into('<QQ',prefix,96,size,size)
        at=len(prefix)
        for role in ROLES:
            hole=template['holes'][role];struct.pack_into('<I',prefix,hole,at-hole-4)
            need(build['component_extents'][role]==dict(offset=at,**pin(pieces[role])),
                 'full native daemon role extent differs')
            at+=len(pieces[role])
        executable=Path(build['actual_executable']['path']);exe=read(executable)
        need(exe==prefix+b''.join(pieces.values())
             and build['actual_executable']==dict(path=str(executable),**pin(exe)),
             'entire original daemon image differs')
        report['daemon']=dict(executable=pin(exe),build=pin(read(args.daemon_build/'BUILD.json')),
                              complete_image_independently_reconstructed=True,fresh_compilation_by_this_gate=False)
        for name in ('tests/hia_request_audit_native_support.py','tests/hia_metadata_batch_native_support.py',
                     'tools/generate_hia_mcp_request_audit_batch_common.py'):
            need(read(args.hepta/name)==git('show',HEPTA+':'+name),'original observer differs')
        sys.path.insert(0,str(args.hepta))
        from tools.qualify_hia_selfhost import compile_stage
        from tests.hia_metadata_batch_native_support import MetadataAudit
        from tests.hia_request_audit_native_support import good
        specifications=[('transport','transport-generated/public_request_audit_query_transport_v1.hepta'),
            ('reference','transport-generated/relocated_original_audit_transport_reference.hepta'),
            ('params','generated/public_request_audit_params_v1.hepta'),
            ('packet','generated/public_request_audit_query_packet_v1.hepta'),
            ('response','generated/public_request_audit_query_response_v1.hepta'),
            ('scope','scope-generated/public_request_audit_stdio_scope_v1.hepta')]
        rows={}
        for role,name in specifications:
            path=args.runtime/HERE/name;raw=read(path);folder=args.output/role;folder.mkdir()
            image,receipt=compile_stage(folder,'native',args.compiler,raw,flat_observer=observer)
            rows[role]=dict(source=str(path),source_sha256=pin(raw)['sha256'],image=str(image),
                image_sha256=receipt['produced_sha256'],compile_receipt=str(folder/'native.receipt.json'))
            images[role]=loader.Image(rows[role],inputs)
            print(json.dumps(dict(compiled=role,image=pin(read(image)))),flush=True)
        (args.output/'IMAGES.json').write_bytes(encoded(rows));report['images']=rows
        def native(role,raw,out,work,label):
            code=images[role].call(raw,out,work)
            actual=out.read();n=len(report['native_calls']);key=f'{n:05d}-{role}'
            (args.output/'calls'/(key+'.input.bin')).write_bytes(raw)
            (args.output/'calls'/(key+'.output.bin')).write_bytes(actual if role in ('transport','reference') else
                actual[:code] if code<=out.size else b'')
            report['native_calls'].append(dict(role=role,label=label,return_word=code,input=pin(raw),
                output=pin(actual),capacity=out.size,workspace=work.size))
            return code,actual
        def pure(role,raw,label,capacity,workspace):
            out,work=loader.Buffer(capacity),loader.Buffer(workspace)
            try:
                ctypes.memset(out.address,0xa5,out.size)
                if work.size:ctypes.memset(work.address,0,work.size)
                code,value=native(role,raw,out,work,label)
                return code,value
            finally:out.close();work.close()
        libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
        class Driver:
            def __init__(self,raw,label):
                self.label=label;self.out=loader.Buffer(256);self.work=loader.Buffer(262144)
                ctypes.memset(self.work.address,0,self.work.size);ctypes.memset(self.out.address,0xa5,256)
                self.created=[];self.cancelled=False;self.steps=0;self.raw=raw;self.done=False
                self.code,self.plan=native('transport',raw,self.out,self.work,label+'-start')
                need(self.code in (1,2),'new transport refused valid start: '+label)
                drivers.append(self)
            def state(self,at):return ctypes.c_uint64.from_address(self.work.address+at).value
            def mechanical(self):
                need(not self.done and self.steps<10000,'bounded observer action count exceeded')
                self.steps+=1;row=dict(label=self.label,action=self.code,phase=self.state(0),plan=self.plan[:64].hex())
                if self.code==2:
                    source,count,target=struct.unpack_from('<3Q',self.plan)
                    need(0<count<=4099 and source+count*8<=self.work.size and target+count*8<=self.work.size,
                         'original bounded relocation differs')
                    for i in range(count):
                        offset=self.state(source+i*8)
                        need(offset==MASK or offset<self.work.size,'relocation escaped actual workspace')
                        ctypes.c_uint64.from_address(self.work.address+target+i*8).value=0 if offset==MASK else self.work.address+offset
                    result=0
                else:
                    need(self.code==1,'only HIA syscall/relocation plans may execute')
                    number=word(self.plan,0);mask=word(self.plan,56)
                    need(number in (3,7,44,45,46,53,72,228),'query plan requested unrelated syscall')
                    argv=[]
                    for i in range(6):
                        value=word(self.plan,8+8*i);kind=(mask>>(2*i))&3
                        if kind:
                            need(kind==3 and value<self.work.size,'query pointer is not bounded workspace')
                            value+=self.work.address
                        argv.append(ctypes.c_ulonglong(value))
                    need(mask>>12==0,'pointer mask exceeds original ABI')
                    ctypes.set_errno(0);signed=libc.syscall(ctypes.c_long(number),*argv)
                    result=(-ctypes.get_errno() if signed==-1 else signed)&MASK
                    row.update(syscall=number,result=result)
                    if number==53 and result==0:
                        fd1,fd2=struct.unpack('<2i',ctypes.string_at(self.work.address+57152,8))
                        self.created.extend((fd1,fd2))
                    if number==228 and result==0:
                        row['clock']=list(struct.unpack('<2Q',ctypes.string_at(argv[1].value,16)))
                report['mechanical_actions'].append(row)
                return result
            def resume(self,result,cancel=False):
                incoming=(b'PRAIOC01' if cancel else b'PRAIOS01')+words(result)
                previous=self.work.read();prior_output=self.out.read()
                compare=not cancel and not self.cancelled
                reference=None
                if compare:
                    refout,refwork=loader.Buffer(256),loader.Buffer(262144)
                    try:
                        ctypes.memmove(refwork.address,previous,len(previous))
                        ctypes.c_uint64.from_address(refwork.address+8).value=result
                        ctypes.memmove(refout.address,prior_output,256)
                        refcode,refplan=native('reference',incoming,refout,refwork,self.label+'-original-step')
                        reference=(refcode,refplan,refwork.read())
                    finally:refout.close();refwork.close()
                self.cancelled|=cancel
                self.code,self.plan=native('transport',incoming,self.out,self.work,self.label+'-resume')
                need(self.code in (0,1,2),'native transport step rejected: '+self.label)
                if compare:
                    refcode,refplan,refwork=reference
                    if refcode in (1,2):
                        need(self.code==refcode and self.plan==refplan and self.work.read()==refwork,
                             'complete original action/state differential differs: '+self.label)
                    else:
                        need(refcode==6 and self.code==0,'original terminal disposition differs')
                        actual=bytearray(self.work.read());expected=bytearray(refwork)
                        actual[262088:262096]=expected[262088:262096]
                        if word(self.plan,32)==37:
                            actual[131072:131136]=expected[131072:131136]
                        need(actual==expected,'original terminal state differs beyond declared completion header')
                    report['reference_comparisons'].append(dict(label=self.label,original_action=refcode,
                        current_action=self.code,complete_plan_equal=refcode in (1,2),complete_state_equal=True))
                self.done=self.code==0
                return self.done
            def step(self,cancel=False):return self.resume(self.mechanical(),cancel)
            def finish(self):
                while not self.done:self.step()
                need(self.plan[:8]==b'PRAIOR01' and self.plan[64:]==bytes(192),
                     'complete transport disposition header differs')
                size=word(self.plan,24);body=ctypes.string_at(self.work.address+word(self.plan,56),size)
                for fd in self.created:
                    try:fcntl.fcntl(fd,fcntl.F_GETFD)
                    except OSError as exc:need(exc.errno==errno.EBADF,'unexpected descriptor finality error')
                    else:raise ValueError('transport leaked a private descriptor')
                return dict(status=word(self.plan,8),kind=word(self.plan,16),bytes=size,reason=word(self.plan,32),
                            slot=word(self.plan,40),generation=word(self.plan,48)),body
            def close(self):self.out.close();self.work.close()
        daemon=MetadataAudit(args.output/'state',executable,args.output/'daemon-wire')
        good(daemon.prepare());daemon.lease(0);daemon.lease(1)
        first=good(daemon.begin(owner='a'*64,tool='file_info',slot=0,gen=100))
        good(daemon.finish(first,completion=1))
        second=good(daemon.begin(owner='b'*64,tool='view',slot=1,gen=101))
        good(daemon.finish(second,completion=2))
        def packet(kind,generation,label,owner='a'*64,worker=None,entered=None,slot=0):
            params=b'{}';code,projection=pure('params',b'RQAPQ001'+words(len(params),kind)+params,
                                           label+'-params',8192,1<<20)
            need(256<=code<=8192 and word(projection,8)==0,'actual HIA parameter projection failed')
            root=os.fsencode(daemon.root);entered=time.monotonic_ns() if entered is None else entered
            times=(0,0,0,0) if kind==3 else (*divmod(entered,10**9),*divmod(entered+3*10**9,10**9))
            context=b'PRACTX01'+words(1,daemon.rootfd,daemon.fd,slot,os.getpid() if worker is None else worker,
                generation,daemon.controller,len(root),*times,1,0,0)+root
            authority=b'HROWR001'+words(0)+owner.encode()
            wire=b'PRAQRY01'+words(kind,code,len(context),len(authority),0,0,0)+projection[:code]+context+authority
            rc,value=pure('packet',wire,label+'-packet',8192,0)
            need(513<=rc<=4608,'actual HIA packet construction failed')
            expected=daemon.history_frame(gen=generation,owner=owner,worker=worker,slot=slot) if kind==3 else \
                     daemon.frame_v2(kind=kind,gen=generation,owner=owner,worker=worker,slot=slot,entered_ns=entered)
            need(value[:rc]==expected,'entire original observer packet differs')
            return b'PRAIOQ01'+words(1,kind,daemon.client.fileno(),daemon.proc.pid,rc,0,0)+value[:rc]
        def result(driver,label,expected_status=0,finished=None):
            row,raw=driver.finish() if finished is None else finished
            need(row['status']==expected_status,'transport result status differs: '+label)
            (args.output/'wire'/(label+'.bin')).write_bytes(raw)
            if row['status'] in (0,2):
                request=b'PRARES01'+words(row['kind'],row['slot'],row['generation'],len(raw),0,0,0)+raw
                code,value=pure('response',request,label+'-response',65792,0)
                need(code==256+len(raw)-64 and value[:8]==b'RQAQR001'
                     and word(value,8)==(1 if row['status']==2 else 0) and value[256:code]==raw[64:],
                     'new native response projection differs')
                row['body']=raw[64:].decode()
                if row['status']==0:
                    code,scoped=pure('scope',raw[64:],label+'-scope',524288,2097152)
                    need(code<524288,'actual native stdio annotation refused')
                    value=json.loads(scoped[:code]);row['scoped']=value
                    need(value['ownership_scope']==value['session_scope']=='native_mcp_session_only'
                         and value['authenticated_chatgpt_caller_isolation'] is False
                         and value['cross_session_resume'] is False and value['credential_metadata_resume'] is False,
                         'complete scope projection differs')
                    if isinstance(value.get('retention'),dict):
                        need('per_session' not in value['retention'],'private retention scope leaked')
            else:need(raw==b'','failed/cancelled query exposed a body')
            report['cases'].append(dict(label=label,**row));save();return row
        for kind in (3,4,5):
            result(Driver(packet(kind,200+kind,'ordinary-'+str(kind)),'ordinary-'+str(kind)),
                   'ordinary-'+str(kind))
        result(Driver(packet(5,210,'other-owner',owner='b'*64),'other-owner'),'other-owner')
        # All 65 query capabilities are in flight before the first response is
        # consumed. They share one real controller lease and use distinct IDs.
        count=65;parallel=[];entered=time.monotonic_ns()
        for index in range(count):
            label='parallel-'+str(index)
            d=Driver(packet(5,1000+index,label,entered=entered),label)
            while d.state(0)!=204:d.step()
            parallel.append(d)
        os.kill(daemon.proc.pid,signal.SIGSTOP)
        waited,status=os.waitpid(daemon.proc.pid,os.WUNTRACED)
        need(waited==daemon.proc.pid and os.WIFSTOPPED(status),'independent daemon pause failed');paused=True
        for d in parallel:
            need(d.state(0)==204,'private send plan not ready')
            d.step()
        os.kill(daemon.proc.pid,signal.SIGCONT);paused=False
        sent_ns=time.monotonic_ns()
        finished=[d.finish() for d in parallel]
        received_ns=time.monotonic_ns()
        for d,item in zip(parallel,finished,strict=True):result(d,d.label,finished=item)
        report['parallel_query_capacity']=dict(count=count,actual_lease_slot=0,
            actual_lease_owner_pid=os.getpid(),controller_pid=daemon.controller,
            unique_generations=len({1000+i for i in range(count)}),
            all_sent_before_first_observation=True,all_success=True,
            elapsed_to_send_ns=sent_ns-entered,total_elapsed_ns=received_ns-entered,
            active_ticket_slot_consumed_by_queries=False,active_admission_capacity_parity=False)
        expired=packet(4,2000,'expired',entered=time.monotonic_ns()-4*10**9)
        row=result(Driver(expired,'expired'),'expired',2)
        need(row['reason']==37 and row['body']=='archive metadata query total deadline exceeded; repeat only the metadata query',
             'original elapsed total deadline differs')
        result(Driver(packet(4,2001,'invalid-worker',worker=daemon.proc.pid),'invalid-worker'),'invalid-worker',1)
        result(Driver(packet(4,2002,'missing-lease',slot=31),'missing-lease'),'missing-lease',1)
        for label,cancel_phase in [('cancel-after-pair',200),('cancel-after-first-close',205),('cancel-before-receive',210)]:
            d=Driver(packet(4,3000+cancel_phase,label),label)
            while d.state(0)!=cancel_phase or (cancel_phase==210 and d.state(2264)!=2):d.step()
            d.step(cancel=True);result(d,label,3)
        result(Driver(packet(5,4000,'healthy-after-refusals'),'healthy-after-refusals'),'healthy-after-refusals')
        valid=packet(4,5000,'boundary-source')
        variants=[('bad-magic',b'X'+valid[1:]),('bad-version',changed(valid,8,2)),
            ('bad-kind',changed(valid,16,2)),('short-frame',valid[:-1]),('bad-reserved',changed(valid,48,1)),
            ('slot-32',changed(valid,112,32)),('zero-generation',changed(valid,128,0)),
            ('packet-size-mismatch',changed(valid,88,word(valid,88)+1)),
            ('packet-kind-mismatch',changed(valid,80,3)),('future-deadline',changed(valid,320,word(valid,336)+4)),
            ('bad-owner',valid[:192]+b'X'+valid[193:]),('usage-limit',changed(changed(valid,16,5),152,1))]
        for label,raw in variants:
            out,work=loader.Buffer(256),loader.Buffer(262144)
            try:
                ctypes.memset(out.address,0xa5,256);ctypes.memset(work.address,0,work.size)
                code,value=native('transport',raw,out,work,label)
                need(code==0xffffffff and value==b'\xa5'*256,'malformed input emitted a syscall or changed output')
                report['controls'].append(dict(label=label,return_word=code,output_unchanged=True))
            finally:out.close();work.close()
        for label,capacity,workspace in [('short-output',255,262144),('large-output',257,262144),
                                         ('short-work',256,262143),('large-work',256,262145)]:
            code,value=pure('transport',valid,label,capacity,workspace)
            need(code==0xfffffffe and value==b'\xa5'*capacity,'wrong capacities emitted an action or wrote output')
            report['controls'].append(dict(label=label,return_word=code,output_unchanged=True))
        usage=good(daemon.query(kind=5,gen=6000));history=good(daemon.history(gen=6001))
        report['final_original_observation']=dict(usage=usage,history=history)
        need(len(list((daemon.root/'request-audit').glob('*.json')))==2,
             'metadata queries admitted themselves or lost root records')
        daemon.release(1);daemon.release(0);daemon.close()
        need(daemon.proc.returncode==0 and (args.output/'daemon-wire/stderr.log').read_bytes()==b'',
             'actual native daemon finality differs')
        report.update(status='PASS',live_daemon_executed=True,root_scope_pipeline_component_executed=True,
            actual_native_calls=len(report['native_calls']),actual_mechanical_actions=len(report['mechanical_actions']),
            complete_original_step_comparisons=len(report['reference_comparisons']),
            parallel_private_query_count=count,cancellation_closes_all_created_descriptors=True,
            metadata_queries_did_not_admit_themselves=True,original_deadline_preserved=True,
            legacy_history_same_process_serialization_required=True)
    except BaseException as exc:
        report.update(status='FAIL',exception=repr(exc),traceback=traceback.format_exc())
        raise
    finally:
        if daemon is not None:
            if paused:
                try:os.kill(daemon.proc.pid,signal.SIGCONT)
                except ProcessLookupError:pass
            if daemon.proc.poll() is None:daemon.close()
        for d in drivers:d.close()
        for image in images.values():image.close()
        report['source_captures']={str(path):pin(raw) for path,raw in captures.items()}
        report['elapsed_ns']=time.monotonic_ns()-started
        for path,raw in captures.items():
            if path.exists() and path.read_bytes()!=raw:
                report['status']='FAIL';report.setdefault('terminal_source_changes',[]).append(str(path))
        save()
    print(json.dumps(dict(status=report['status'],calls=report['actual_native_calls'],
        comparisons=report['complete_original_step_comparisons'],parallel=report['parallel_private_query_count'],
        report=str(args.output/'REPORT.json')),sort_keys=True))

if __name__=='__main__':main()

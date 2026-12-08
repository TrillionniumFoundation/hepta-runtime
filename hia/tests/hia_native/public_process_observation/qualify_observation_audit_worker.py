#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify actual retained HIA audit workers and unchanged original owners/tests."""
import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time
from types import ModuleType

WAIT=0xffffffdf
SHORT=0xfffffffe
INVALID=0xffffffff
PREFIX="authoring/public_process_v1/"
LOADER_SHA="367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96"
CASES=("observation_audit_releases_the_executor_but_waits_for_the_real_sync_barrier",
       "observation_audits_exceed_old_eight_worker_limit_and_survive_cancellation",
       "observation_audit_append_sync_and_panic_preserve_results_and_redact_errors")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def words(*items):return struct.pack("<"+"Q"*len(items),*items)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def put(address,at,value):ctypes.memmove(address+at,words(value),8)
def until(predicate,seconds,label):
    end=time.monotonic()+seconds
    while not predicate():
        if time.monotonic()>=end:raise AssertionError("Original bound exceeded: "+label)
        time.sleep(0.001)

class Guarded:
    def __init__(self,size):
        self.size=size;page=mmap.PAGESIZE;usable=(size+page-1)//page*page
        self.mapping=mmap.mmap(-1,usable+2*page,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)
        base=ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc=ctypes.CDLL(None);libc.mprotect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
        assert libc.mprotect(base,page,0)==libc.mprotect(base+page+usable,page,0)==0
        self.address=base+page+usable-size
    def read(self):return ctypes.string_at(self.address,self.size)
    def close(self):self.mapping.close()
def call(image,wire,out,work):
    source=ctypes.create_string_buffer(wire,max(1,len(wire)))
    result=image._entry(ctypes.addressof(source),len(wire),out.address,out.size,work.address,work.size)
    assert source.raw[:len(wire)]==wire
    return result

def admission(runtime,hepta,cold,native,output):
    construction_raw=(native/"CONSTRUCTION.json").read_bytes();construction=json.loads(construction_raw)
    assert construction["schema"]=="hepta.runtime.observation-audit-worker-build.v2"
    assert construction["status"]=="PASS" and not construction["public_route_qualified"]
    assert construction["availability_translation_units"]==1
    projection=construction["retained_worker_pump"]
    before=b"""    cmp rax, 3
    je ja_acquire_busy
    cmp rax, 4
    ja ja_acquire_busy
    cmp [r15 + JA_TID], rbp
    je ja_acquire_busy
"""
    after=before.replace(b"    cmp rax, 4\n",b"    cmp rax, 5\n")
    original_assembly=(native/construction["original_assembly"]).read_bytes()
    derived_assembly=(native/construction["assembly"]).read_bytes()
    canonical=(runtime/"asm/jobs_audit_canonical.S").read_bytes()
    bridge=(runtime/(PREFIX+"observation_audit_metadata_bridge.S")).read_bytes()
    suffix=b"\n"+canonical+b"\n"+bridge
    assert original_assembly.endswith(b"\n"+canonical) and derived_assembly.endswith(suffix)
    assert pin(original_assembly)==construction["original_assembly_identity"]
    assert pin(derived_assembly)==construction["assembly_identity"]
    assert original_assembly.count(before)==1 and projection["whole_inverse_exact"]
    assert projection["before"]==before.decode() and projection["after"]==after.decode()
    assert projection["original"]==construction["pump"]==pin(original_assembly[:-len(canonical)-1])
    retained_pump=original_assembly[:-len(canonical)-1].replace(before,after)
    assert retained_pump.replace(after,before)==original_assembly[:-len(canonical)-1]
    assert projection["derived"]==pin(retained_pump)
    captured={name:(runtime/name).read_bytes() for name in construction["sources"]}
    assert all(pin(raw)==construction["sources"][name] for name,raw in captured.items())
    projection_name=PREFIX+"observation_audit_metadata_projection.py"
    metadata_projection=ModuleType("qualified_observation_audit_metadata_projection")
    exec(compile(captured[projection_name],str(runtime/projection_name),"exec"),metadata_projection.__dict__)
    metadata_pump,metadata_proof=metadata_projection.derive(retained_pump)
    assert metadata_pump+suffix==derived_assembly and construction["metadata_projection"]==metadata_proof
    assert construction["metadata_bridge"]==pin(bridge) and construction["append_metadata_uses_hia"]
    old_raw=(native/"COMPILER_ADMISSION.json").read_bytes()
    assert pin(old_raw)==construction["compiler_admission"]
    old=json.loads(old_raw)
    sys.path.insert(0,str(runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    area=output/"full-compiler-readback";area.mkdir()
    compiler=CurrentServiceCompiler(runtime,hepta,cold,area)
    for field in ("source_identity","source_inputs","profile","cold_receipt","compiler",
                  "original_complete_admission_executed","original_physical_phase_readback","cold_limits"):
        assert old[field]==compiler.authority[field],field
    loader_raw=(runtime/"scripts/hia_native_loader.py").read_bytes()
    assert pin(loader_raw)["sha256"]==LOADER_SHA
    loader=ModuleType("retained_audit_qualification_loader")
    exec(compile(loader_raw,str(runtime/"scripts/hia_native_loader.py"),"exec"),loader.__dict__)
    # A private qualification instance, after full original physical admission.
    # The shipped loader and its legacy source contract remain unchanged.
    loader.COMPILER_COMMIT=compiler.profile["source_commit"]
    images={};retained={}
    for role,row in construction["components"].items():
        path=native/row["manifest"];raw=path.read_bytes()
        assert pin(raw)==row["manifest_identity"]
        metadata=json.loads(raw)
        source=(runtime/row["source_path"]).read_bytes()
        assert pin(source)==row["source"] and metadata["source_sha256"]==row["source"]["sha256"]
        assert metadata["compiler_commit"]==compiler.profile["source_commit"]
        assert metadata["compiler_sha256"]==compiler.profile["compiler"]["sha256"]
        assert pin((path.parent/metadata["image"]).read_bytes())==row["image_identity"]
        dependency=json.loads((path.parent/"build.json").read_bytes())["compiler_dependency"]
        assert dependency["admission"]==construction["compiler_admission"]
        assert dependency["commit"]==compiler.profile["source_commit"] and dependency["tree"]==compiler.profile["source_tree"]
        images[role]=loader.NativeModule(path,manifest_sha256=row["manifest_identity"]["sha256"])
        for member in (path,path.parent/metadata["source"],path.parent/metadata["image"],path.parent/"build.json"):
            retained[member]=member.read_bytes()
    for field in ("library","common_library"):
        path=native/construction[field];raw=path.read_bytes()
        assert pin(raw)==construction[field+"_identity"];retained[path]=raw
    retained[native/"CONSTRUCTION.json"]=construction_raw
    retained[native/"COMPILER_ADMISSION.json"]=old_raw
    retained[native/construction["original_assembly"]]=original_assembly
    retained[native/construction["assembly"]]=derived_assembly
    return compiler,construction,images,captured,retained

def frozen(root,line):
    root=os.fsencode(root)
    return b"HPOAQ001"+words(1,len(root),len(line),0,0,0,0)+root+line
def event(operation,identity=1,tid=100,a=0,b=0,payload=b""):
    return b"PJOAWQ01"+words(operation,identity,tid,a,b,len(payload),0)+payload

def raw_worker_controls(image):
    rows=[];line=b'{"event":"frozen"}\n';body=frozen("/native-only-fixture",line)
    def transaction(drop_at=None,release=0,verdict=0):
        out,work=Guarded(80),Guarded(256)
        steps=[]
        def step(label,wire,action):
            result=call(image,wire,out,work)
            assert result==80 and out.read()[:8]==b"PJOAWR01" and word(out.read(),8)==action,(label,result,out.read())
            steps.append(label)
        def drop(label):
            if label==drop_at:step("detach-"+label,event(6),0)
        step("frozen",event(0,payload=body),1)
        step("thread-created",event(1),0);drop("queued")
        step("worker-begin",event(2,tid=200),8);drop("prepare")
        prepared=b"PJOAPR01"+words(1,len(body),0)
        step("directory-result",event(8,tid=200,a=32+len(body),payload=prepared),2);drop("invoke")
        step("first-continuation",event(3,tid=200,a=WAIT,b=1),3)
        snapshot=work.read()
        for label,wire in (("same-token",event(3,tid=200,a=WAIT,b=1)),
                           ("foreign-worker",event(3,tid=201,a=WAIT,b=2)),
                           ("upper-return-bits",event(3,tid=200,a=(1<<32)|32))):
            ctypes.memset(out.address,0xa5,80)
            assert call(image,wire,out,work)==INVALID and out.read()==b"\xa5"*80 and work.read()==snapshot,label
            rows.append({"case":label,"rejected_without_mutation":True})
        drop("wait")
        step("second-continuation",event(3,tid=200,a=WAIT,b=2),3)
        message=b"HRCFGM01"+words(verdict,0,13 if verdict else 0)
        step("actual-result",event(3,tid=200,a=45 if verdict else 32,payload=message),7);drop("release")
        step("lease-released",event(4,tid=200,a=release),4);drop("end")
        step("worker-complete",event(5,tid=200),6 if drop_at else 5)
        result=word(out.read(),32)
        assert result==int(verdict==0 and release==0)
        if not drop_at:
            step("completed-poll",event(7),5)
            step("completed-drop",event(6),6)
        rows.append({"case":"worker-lifetime-"+(drop_at or "attached"),"recorded":result,"steps":steps})
        out.close();work.close()
    for phase in (None,"queued","prepare","invoke","wait","release","end"):transaction(phase)
    transaction(verdict=1);transaction(release=(1<<64)-5)
    for capacity,workspace in ((0,256),(79,256),(80,0),(80,255)):
        out,work=Guarded(capacity),Guarded(workspace)
        ctypes.memset(out.address,0xa5,capacity);ctypes.memset(work.address,0x5a,workspace)
        assert call(image,event(0,payload=body),out,work)==SHORT
        assert out.read()==b"\xa5"*capacity and work.read()==b"\x5a"*workspace
        rows.append({"case":"capacity-before-mutation","output":capacity,"workspace":workspace})
        out.close();work.close()
    out,work=Guarded(80),Guarded(256)
    assert call(image,event(0,payload=body),out,work)==80
    assert call(image,event(1,a=11),out,work)==80
    assert call(image,event(7),out,work)==80 and word(out.read(),8)==5 and word(out.read(),32)==0
    assert call(image,event(6),out,work)==80 and word(out.read(),8)==6
    rows.append({"case":"actual-thread-spawn-error-settles-false"});out.close();work.close()
    return rows

def build_observed(runtime,native,output,construction):
    original=(native/construction["assembly"]).read_bytes()
    before=b"""ja_fdatasync:
    JA_ZEROS 32,4
    mov rdi, [r14 + 24]
    call ja_handle
    mov rdi, rax
    mov eax, 75
    syscall
    jmp ja_kernel_return
"""
    after=before.replace(b"    mov eax, 75\n",b"""    /* Test-only barrier immediately before the retained real syscall. */
    sub rsp, 16
    mov [rsp], rdi
    call hia_observation_audit_sync_observed
    mov rdi, [rsp]
    add rsp, 16
    test rax, rax
    jnz ja_kernel_return
    mov eax, 75
""")
    assert original.count(before)==1
    changed=original.replace(before,after)
    assert changed.replace(after,before)==original
    area=output/"observed-carrier";area.mkdir()
    assembly=area/"test-only-combined.S";assembly.write_bytes(changed)
    original_worker=(runtime/(PREFIX+"observation_audit_worker_carrier.c")).read_bytes()
    worker_before=b"            uint64_t pending=0,size=0;\n"
    worker_after=b"""            /* Test-only readback while this worker still owns its return. */
            extern void hia_observation_audit_return_observed(uint64_t,uint64_t,void *);
            hia_observation_audit_return_observed(p->identity,code,p->service->append);
            uint64_t pending=0,size=0;
"""
    assert original_worker.count(worker_before)==1
    changed_worker=original_worker.replace(worker_before,worker_after)
    assert changed_worker.replace(worker_after,worker_before)==original_worker
    worker=area/"test-only-worker.c";worker.write_bytes(changed_worker)
    common=area/"libhia-statx-availability.so"
    # One actual atomic cell per test process, shared by both HIA metadata owners.
    common_command=["cc","-shared","-fPIC","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-DHIA_OBSERVATION_AUDIT_OBSERVED","-Wl,-z,noexecstack,-Bsymbolic,--no-undefined,-soname,libhia-statx-availability.so",
        "-o",str(common),str(runtime/(PREFIX+"statx_availability_carrier.c"))]
    library=area/"observed-audit.so"
    observer=runtime/"tests/hia_native/public_process_observation/audit_test_observer.c"
    command=["cc","-shared","-fPIC","-pthread","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-DHIA_OBSERVATION_AUDIT_OBSERVED","-Wl,-z,noexecstack,-Bsymbolic,--no-undefined",
        "-I"+str(runtime/PREFIX),"-o",str(library),str(assembly),str(observer),str(worker),
        *(str(runtime/(PREFIX+name)) for name in (
          "observation_audit_mkdir_carrier.c","statx_metadata_carrier.c")),
        "-L"+str(area),"-Wl,-rpath,$ORIGIN","-lhia-statx-availability"]
    with (area/"build.log").open("xb") as log:
        subprocess.run(common_command,check=True,stdout=log,stderr=subprocess.STDOUT)
        subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT)
    proof={"test_only":True,"whole_assembly_inverse_exact":True,"before":pin(original),"after":pin(changed),
        "exact_change":{"before":before.decode(),"after":after.decode()},"observer":pin(observer.read_bytes()),
        "worker_readback":{"whole_inverse_exact":True,"before":pin(original_worker),"after":pin(changed_worker),
          "exact_change":{"before":worker_before.decode(),"after":worker_after.decode()}},
        "common_library":pin(common.read_bytes()),"library":pin(library.read_bytes()),
        "common_command":common_command,"command":command,"production_construction":pin((native/"CONSTRUCTION.json").read_bytes())}
    (area/"CONSTRUCTION.json").write_bytes(encode(proof))
    return library,common,proof

class ImageSet(ctypes.Structure):
    _fields_=[(name,ctypes.c_void_p) for name in ("worker","prepare","mkdir","metadata")]
class Trace(ctypes.Structure):
    _fields_=[(name,ctypes.c_uint64) for name in ("identity","worker_tid","phase","worker_active",
        "caller_attached","append_calls","resumes","last_token","recorded")]
class Runtime:
    def __init__(self,library,common,images,observed):
        self.common=ctypes.CDLL(str(common),mode=ctypes.RTLD_GLOBAL)
        self.lib=ctypes.CDLL(str(library));self.images=images;self.observed=observed
        pointer=ctypes.c_void_p;number=ctypes.c_uint64
        def bind(owner,name,args,result):
            function=getattr(owner,name);function.argtypes=args;function.restype=result;return function
        self.create=bind(self.lib,"jobs_audit_create",[pointer]*5+[number],ctypes.c_int64)
        self.destroy=bind(self.lib,"jobs_audit_destroy",[pointer],ctypes.c_int64)
        self.new=bind(self.lib,"runtime_observation_audit_service_new",[ctypes.POINTER(ImageSet),pointer,pointer],pointer)
        self.free=bind(self.lib,"runtime_observation_audit_service_free",[pointer],ctypes.c_int)
        self.retained=bind(self.lib,"runtime_observation_audit_service_retained",[pointer],number)
        self.start=bind(self.lib,"runtime_observation_audit_start",[pointer,pointer,number],pointer)
        self.poll=bind(self.lib,"runtime_observation_audit_poll",[pointer,ctypes.POINTER(number)],ctypes.c_uint32)
        self.drop=bind(self.lib,"runtime_observation_audit_drop",[pointer],ctypes.c_uint32)
        self.trace=bind(self.lib,"runtime_observation_audit_trace",[pointer,ctypes.POINTER(Trace)],ctypes.c_uint32)
        self.global_cell=bind(self.common,"hia_runtime_statx_global",[],pointer)
        if observed:
            for name,args,result in (("arm",[number,number],ctypes.c_int),("release",[number],ctypes.c_int),
                ("entered",[],number),("blocked",[],number),("expired",[],number),("tid",[number],number),
                ("sync_arm",[number],ctypes.c_int),("sync_release",[],None),("sync_entered",[],number),("sync_tid",[],number),
                ("return_count",[number],number),("return_code",[number,number],number),
                ("return_output",[number,pointer,number],number),("reentry_arm",[number],None),
                ("reentry_value",[number],number),("spurious_wake",[pointer],ctypes.c_int64)):
                setattr(self,name,bind(self.lib,"hia_test_"+name,args,result))
        aux=ctypes.CDLL(None).getauxval;aux.argtypes=[ctypes.c_ulong];aux.restype=ctypes.c_ulong
        self.owner=self.create(*(images[x]._address for x in ("append","canonical","sha","namespace","errno")),aux(23))
        assert self.owner>0
        self.capabilities=ImageSet(*(images[x]._address for x in ("worker","prepare","mkdir","metadata")))
        self.service=self.new(ctypes.byref(self.capabilities),self.owner,self.global_cell());assert self.service
        self.attached=set()
    def begin(self,root,line):
        raw=frozen(root,line);source=ctypes.create_string_buffer(raw)
        request=self.start(self.service,source,len(raw));assert request
        # The original PreparedAudit bytes are frozen before spawn, including
        # after the caller-owned request storage has been changed or dropped.
        ctypes.memset(source,0x7e,len(raw));self.attached.add(request);return request
    def detach(self,request):
        assert request in self.attached and self.drop(request)==0
        self.attached.remove(request)
    def result(self,request):
        value=ctypes.c_uint64(99);code=self.poll(request,ctypes.byref(value))
        assert code in (WAIT,0),(hex(code),request)
        if code==WAIT:assert value.value==99;return None
        assert value.value in (0,1);return bool(value.value)
    def finish(self,request,seconds=5):
        until(lambda:self.result(request) is not None,seconds,"actual audit completion")
        result=self.result(request);trace=Trace();assert self.trace(request,ctypes.byref(trace))==0
        assert trace.phase==6 and trace.worker_active==0 and trace.caller_attached==1
        assert self.result(request)==result;self.detach(request)
        return result,{name:getattr(trace,name) for name,_ in Trace._fields_}
    def close(self):
        if self.observed:self.release((1<<64)-1);self.sync_release()
        for request in tuple(self.attached):self.detach(request)
        until(lambda:self.retained(self.service)==0,5,"detached audit worker cleanup")
        assert self.free(self.service)==0 and self.destroy(self.owner)==0
        if self.observed:assert self.expired()==0
    def diagnostic(self,identity):
        out=ctypes.create_string_buffer(512);size=self.return_output(identity,out,len(out))
        raw=out.raw[:size]
        return {"identity":identity,"returns":[self.return_code(identity,i) for i in range(self.return_count(identity))],
            "output_hex":raw.hex(),"diagnostic":raw[32:].decode('utf-8','replace')}

def completion(image,mode,host,job,flag,extent,body=b""):
    host=host.encode();job=job.encode();wire=b"PJOCP001"+words(mode,len(host),len(job),flag,extent)+host+job+body
    out,work=Guarded(65536),Guarded(0)
    try:
        size=call(image,wire,out,work);assert 32<=size<=out.size
        raw=out.read()[:size];assert raw[:8]==b"HRCFGM01" and word(raw,8)==word(raw,16)==0 and word(raw,24)==size-32
        return raw[32:]
    finally:out.close();work.close()

def physical(args,images,library,common,observed):
    rows=[];initial=len(os.listdir('/proc/self/fd'))
    def line(subject="original-job",tool=1):return completion(images["completion"],1,"original-host",subject,tool,1796390045123)
    original={"job_id":"original-job","caller_request":"original-caller",
        "stdout":{"text":"retained-output","offset":5,"next_offset":20,"eof":True}}
    raw_original=json.dumps(original,sort_keys=True,separators=(",",":")).encode()
    def projection(recorded):
        raw=completion(images["completion"],2,"original-host","original-job",int(recorded),len(raw_original),raw_original)
        result=json.loads(raw);assert result["audit_recorded"] is recorded
        assert all(result[k]==v for k,v in original.items()) and b"PRIVATE_AUDIT_SECRET" not in raw
        if not recorded:assert result["audit_warning"]=="Existing job observation retained; audit unavailable. No new job was launched."
        return pin(raw)
    if not observed:
        runtime=Runtime(library,common,images,False)
        try:
            root=args.output/"production-actual";payload=line()
            request=runtime.begin(root,payload);ok,trace=runtime.finish(request);assert ok
            assert (root/"audit/events.jsonl").read_bytes()==payload
            rows.append({"case":"production-actual-cold-append","trace":trace,"projection":projection(ok)})
            blocked=args.output/"PRIVATE_AUDIT_SECRET";blocked.write_bytes(b"not a directory")
            request=runtime.begin(blocked,payload);ok,trace=runtime.finish(request);assert not ok
            rows.append({"case":"production-directory-error-redacted","trace":trace,"projection":projection(ok)})
        finally:runtime.close()
    else:
        runtime=Runtime(library,common,images,True)
        try:
            assert runtime.arm(3,1)==0;runtime.reentry_arm(1)
            root=args.output/"real-pending-lease"
            first=runtime.begin(root,line("first-owner"))
            until(lambda:runtime.entered()==1,3,"actual first retained WAIT")
            assert [runtime.reentry_value(i) for i in range(4)]==[1,0xfffffffc,1,1]
            second=runtime.begin(root,line("waiting-owner"))
            def second_entered():
                trace=Trace();assert runtime.trace(second,ctypes.byref(trace))==0
                return trace.append_calls==1
            until(second_entered,3,"second worker reaches original shared lease")
            wakes=[]
            def woke():
                count=runtime.spurious_wake(runtime.owner);assert count>=0
                if count:wakes.append(count)
                return bool(count)
            until(woke,3,"spurious wake reaches actual shared-lease waiter")
            until(woke,3,"shared-lease waiter waits again after spurious wake")
            assert runtime.result(first) is None and runtime.result(second) is None
            assert runtime.blocked()==1 and runtime.retained(runtime.service)==2
            assert runtime.release(1)==0
            first_ok,first_trace=runtime.finish(first,3)
            second_ok,second_trace=runtime.finish(second,3)
            (args.output/"LEASE_DIAGNOSTIC.json").write_bytes(encode({"first":first_ok,"second":second_ok,
                "traces":[first_trace,second_trace],"returns":[runtime.diagnostic(1),runtime.diagnostic(2)]}))
            assert first_ok and second_ok
            values=[json.loads(raw)["subject"] for raw in (root/"audit/events.jsonl").read_bytes().splitlines()]
            assert values==["first-owner","waiting-owner"]
            rows.append({"case":"real-pending-lease-waits-and-same-tid-refuses",
                "reentry":[runtime.reentry_value(i) for i in range(4)],"spurious_wakes":wakes,
                "traces":[first_trace,second_trace]})
            runtime.reentry_arm(0)
        finally:runtime.close()
        runtime=Runtime(library,common,images,True)
        try:
            assert runtime.arm(3,1)==0
            root=args.output/"detached-pending-lease"
            first=runtime.begin(root,line("detached-owner"))
            until(lambda:runtime.entered()==1,3,"retained WAIT before caller cancellation")
            first_tid=runtime.tid(1);runtime.detach(first)
            assert runtime.retained(runtime.service)==1 and runtime.blocked()==1
            second=runtime.begin(root,line("next-owner"))
            assert runtime.release(1)==0
            second_ok,second_trace=runtime.finish(second,3);assert second_ok
            until(lambda:runtime.retained(runtime.service)==0,5,"detached continuation releases original lease")
            assert runtime.diagnostic(1)["returns"]==[WAIT,WAIT,32]
            assert first_tid and runtime.tid(1)==first_tid and first_tid!=second_trace["worker_tid"]
            values=[json.loads(raw)["subject"] for raw in (root/"audit/events.jsonl").read_bytes().splitlines()]
            assert values==["detached-owner","next-owner"]
            rows.append({"case":"caller-detaches-during-real-wait-continuation","detached_tid":first_tid,
                "detached_returns":runtime.diagnostic(1),"next_trace":second_trace,"retained_lines":len(values)})
        finally:runtime.close()
        runtime=Runtime(library,common,images,True)
        try:
            assert runtime.arm(8,0)==0
            root=args.output/"sixteen-workers";requests=[runtime.begin(root,line("job-"+str(i))) for i in range(16)]
            until(lambda:runtime.entered()==65535,5,"sixteen original worker starts")
            assert runtime.blocked()==16 and runtime.retained(runtime.service)==16
            tids={runtime.tid(i) for i in range(1,17)};assert len(tids)==16 and 0 not in tids and threading.get_native_id() not in tids
            assert runtime.free(runtime.service)==16
            for request in requests[:4]:runtime.detach(request)
            assert runtime.retained(runtime.service)==16 and runtime.blocked()==16
            assert runtime.release(65535)==0
            traces=[];results=[]
            for request in requests[4:]:
                ok,trace=runtime.finish(request);results.append(ok);traces.append(trace)
            until(lambda:runtime.retained(runtime.service)==0,5,"four detached original workers finish")
            values=[json.loads(raw) for raw in (root/"audit/events.jsonl").read_bytes().splitlines()]
            diagnostic={"results":results,"traces":traces,"returns":[runtime.diagnostic(i) for i in range(1,17)],"events":values}
            (args.output/"SIXTEEN_DIAGNOSTIC.json").write_bytes(encode(diagnostic))
            assert all(results),diagnostic
            assert len(values)==16 and {x["subject"] for x in values}=={"job-"+str(i) for i in range(16)}
            rows.append({"case":"sixteen-workers-four-callers-dropped","worker_tids":sorted(tids),"retained_lines":len(values),"traces":traces})
        finally:runtime.close()
        runtime=Runtime(library,common,images,True)
        try:
            assert runtime.arm(0,0)==0 and runtime.sync_arm(1)==0
            root=args.output/"sync-barrier";payload=line();request=runtime.begin(root,payload)
            until(lambda:runtime.sync_entered()==1,3,"original real sync barrier")
            assert runtime.sync_tid()!=threading.get_native_id() and runtime.result(request) is None
            assert (root/"audit/events.jsonl").read_bytes()==payload
            started=time.monotonic();time.sleep(0.001);assert time.monotonic()-started<3 and runtime.result(request) is None
            # Directory preparation for a second request completes even while
            # the first worker owns the real shared append/sync lease.
            second_root=args.output/"pre-lock-directory";second=runtime.begin(second_root,line("after-barrier"))
            until(lambda:(second_root/"audit").is_dir(),3,"pre-lock create_dir_all")
            assert runtime.result(second) is None;runtime.detach(second)
            runtime.sync_release();ok,trace=runtime.finish(request,3);assert ok
            until(lambda:runtime.retained(runtime.service)==0,5,"second dropped worker appends")
            assert json.loads((second_root/"audit/events.jsonl").read_bytes())["subject"]=="after-barrier"
            rows.append({"case":"real-sync-barrier-and-pre-lock-directory","trace":trace,"projection":projection(ok)})
        finally:runtime.close()
        runtime=Runtime(library,common,images,True)
        try:
            assert runtime.arm(0,0)==0 and runtime.sync_arm(2)==0
            root=args.output/"sync-failure";payload=line(tool=2);request=runtime.begin(root,payload)
            ok,trace=runtime.finish(request);assert not ok and runtime.sync_entered()==1
            assert (root/"audit/events.jsonl").read_bytes()==payload
            rows.append({"case":"actual-fdatasync-error-redacts-preserves-observation","trace":trace,"projection":projection(ok)})
        finally:runtime.close()
    assert len(os.listdir('/proc/self/fd'))==initial
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","native","original-tests","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--observed",action="store_true")
    args=parser.parse_args();args.output=args.output.absolute();args.output.mkdir()
    original_raw=(args.original_tests/"RESULT.json").read_bytes();original=json.loads(original_raw)
    assert original["status"]=="PASS" and original["compiler_and_tests_executed"] and not original["source_only"]
    assert original["case_names"]==list(CASES) and [x["name"] for x in original["cases"]]==list(CASES)
    for index,name in enumerate(CASES):
        raw=(args.original_tests/f"case-{index}.stdout").read_bytes()
        assert b"running 1 test" in raw and b"test result: ok. 1 passed; 0 failed" in raw,name
    for name,identity in original["source_identities"].items():assert pin((args.runtime/name).read_bytes())==identity
    compiler,construction,images,captured,retained=admission(args.runtime,args.hepta,args.cold,args.native,args.output)
    try:
        raw=raw_worker_controls(images["worker"])
        observed_proof=None
        if args.observed:
            library,common,observed_proof=build_observed(args.runtime,args.native,args.output,construction)
        else:library,common=args.native/construction["library"],args.native/construction["common_library"]
        physical_rows=physical(args,images,library,common,args.observed)
        compiler._recheck()
        assert all((args.runtime/name).read_bytes()==value for name,value in captured.items())
        assert all(path.read_bytes()==value for path,value in retained.items())
        assert (args.original_tests/"RESULT.json").read_bytes()==original_raw
        result={"schema":"hepta.runtime.observation-audit-worker-qualification.v1","status":"PASS",
            "original_tests":pin(original_raw),"original_cases":list(CASES),"raw_controls":raw,
            "physical":physical_rows,"observed":args.observed,"test_only_carrier":observed_proof,
            "construction":pin((args.native/"CONSTRUCTION.json").read_bytes()),
            "complete_physical_compiler_readback":pin((args.output/"full-compiler-readback/COMPILER_ADMISSION.json").read_bytes()),
            "terminal_sources_and_inputs_unchanged":True,"actual_native_workers_executed":True,
            "metadata_semantic_differential_qualified":False,"public_route_qualified":False}
        (args.output/"RESULT.json").write_bytes(encode(result))
        print(json.dumps({"status":"PASS","raw_controls":len(raw),"physical":len(physical_rows),"observed":args.observed}),flush=True)
    finally:
        for image in images.values():image.close()
if __name__=="__main__":main()

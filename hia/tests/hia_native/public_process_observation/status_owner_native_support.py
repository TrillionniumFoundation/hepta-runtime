#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual carrier and original Rust process transports for the status-owner gate."""
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import queue
import shlex
import shutil
import struct
import subprocess
import threading
import time

P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
U64=ctypes.c_uint64
PTR=ctypes.c_void_p
U32=ctypes.c_uint32
INVALID,SHORT,RESOURCE,FAULT,WAIT=0xffffffff,0xfffffffe,0xfffffffc,0xfffffff9,0xffffffdf
FIRST_ERROR=0xffff0000

def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,offset):return struct.unpack_from("<Q",raw,offset)[0]
def message(status,payload=b""):return b"PJOOR001"+words(status,0,len(payload))+payload

def predecessor(path,guard,support):
    report=json.loads(guard.capture(path))
    assert report["status"]=="PASS" and report["all_inputs_terminal_reread"] is True
    for name,row in report["qualification_inputs"].items():
        guard.capture(Path(name),{key:row[key] for key in ("bytes","sha256")})
        actual=guard.files[Path(name)]
        assert actual["mode"]==row["mode"] and actual["identity"]==row["identity"],name
    return report

def admit(args,guard,support):
    built=predecessor(args.build/"RESULT.json",guard,support)
    assert built["complete_original_cold_admission"] is True
    assert built["full_status_behavior_qualified"] is False
    construction=json.loads(guard.capture(args.build/"CONSTRUCTION.json",built["construction"]))
    assert construction["components"]==built["components"]
    cm_path=args.runtime/"scripts/public_hia_service_compiler.py"
    cm=support.module("status_owner_qualification_compiler",cm_path,guard.capture(cm_path))
    compiler=cm.CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    guard.capture(args.output/"COMPILER_ADMISSION.json")
    old=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
    for key in ("source_identity","source_inputs","profile","cold_receipt","compiler",
                "original_complete_admission_executed","original_physical_phase_readback","cold_limits"):
        assert old[key]==compiler.authority[key],key
    for name,row in construction["components"].items():
        path=args.build/row["manifest"]
        metadata=json.loads(guard.capture(path,row["manifest_identity"]))
        guard.capture(Path(row["source_path"]),row["source"])
        guard.capture(path.parent/metadata["source"],row["source"])
        guard.capture(path.parent/metadata["image"],row["image_identity"])
        assert metadata["source_sha256"]==row["source"]["sha256"]
        assert metadata["image_sha256"]==row["image_identity"]["sha256"]
    reader,proof=support.loader(args.runtime,guard)
    images=reader.load_images(args.runtime,args.build)
    assert set(images)==set(construction["components"]) and len(images)==19
    actual={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
    assert all(support.pin(raw)==construction["components"][name]["image_identity"] for name,raw in actual.items())
    original=predecessor(args.original/"RESULT.json",guard,support)
    assert original["behavior_executed"] is False
    binary=Path(original["original"]["binary"]["path"])
    guard.capture(binary,{key:original["original"]["binary"][key] for key in ("bytes","sha256")})
    physical=predecessor(args.physical/"RESULT.json",guard,support)
    assert physical["selected_physical_cases"]==3 and len(physical["cases"])==3
    return compiler,images,actual,construction,proof,binary,original,physical

def libraries(args,guard,commands,support):
    tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ("as","ld","cc","nm","readelf")}
    for name,tool in tools.items():commands.run("version-"+name,[tool,"--version"],timeout=30)
    source=args.source/"observation_status_owner_native_bridge.S"
    raw=guard.capture(source)
    obj=args.output/"status-owner-production.o"
    commands.run("assemble-status-production",[tools["as"],"--64","-o",obj,source],timeout=30)
    guard.capture(obj)
    sections=commands.run("status-production-sections",[tools["readelf"],"-SW",obj],timeout=30).decode()
    undefined=commands.run("status-production-undefined",[tools["nm"],"-u",obj],timeout=30).decode()
    wanted={"runtime_helper_drop_native","runtime_helper_poll_native","runtime_helper_result_native","runtime_helper_start_native",
            "runtime_observation_native_operation_start_native","runtime_observation_native_operation_poll_native",
            "runtime_observation_native_operation_drop_native","runtime_observation_native_operation_reset_native",
            "runtime_observation_status_helpers_acquire","runtime_observation_status_helpers_selected"}
    assert {line.split()[-1] for line in undefined.splitlines()}==wanted
    # ET_REL keeps the real private-capability references. A fake implementation
    # is never substituted to call this a complete production linked graph.
    allocated=support.elf_domain(guard.capture(obj))
    inputs=[args.runtime/(P+name) for name in
        ("controller_startup_carrier.c","controller_startup_bridge.S","controller_role_file_bridge.S",
         "helper_process_native_bridge.S")]
    inputs += [args.status5_source/"observation_status_helpers_native_bridge.S",
               args.source/"status_owner_native_test_support.c"]
    for path in inputs:guard.capture(path)
    for name in ("observation_status_owner_native_bridge.h",):guard.capture(args.source/name)
    guard.capture(args.status5_source/"observation_status_helpers_native_bridge.h")
    includes=["-I",args.source,"-I",args.status5_source,"-I",args.runtime/P]
    for index,path in enumerate(p for p in inputs if p.suffix==".c"):
        deps=commands.run("headers-"+str(index),[tools["cc"],"-M","-MT","input",*includes,path],timeout=30)
        text=deps.decode().replace("\\\n"," ");assert text.startswith("input:")
        for name in shlex.split(text.split(":",1)[1]):guard.capture(Path(name).resolve(strict=True))
    for name in ("cc1","collect2"):
        value=commands.run("actual-"+name,[tools["cc"],"-print-prog-name="+name],timeout=30).decode().strip()
        guard.capture(Path(value).resolve(strict=True))
    result={}
    for label,defines in (("controlled",b".equ HIA_STATUS_CLOCK_TEST,1\n.equ HIA_STATUS_TRACE_TEST,1\n"),
                          ("clock",b".equ HIA_STATUS_TRACE_TEST,1\n")):
        derived=args.output/("status-"+label+".S");derived.write_bytes(defines+raw)
        assert guard.capture(derived)[len(defines):]==raw
        path=args.output/("status-"+label+"-test.so")
        commands.run("link-"+label,[tools["cc"],"-shared","-fPIC","-Wall","-Wextra","-Werror",
            "-Wl,-z,noexecstack",*includes,"-o",path,*inputs,derived],timeout=30)
        guard.capture(path);result[label]=path
    fixture=args.output/"unexecuted-role-fixture.S"
    fixture.write_text(".text\n.global _start\n_start:\n mov $41,%edi\n mov $60,%eax\n syscall\n.section .note.GNU-stack,\"\",@progbits\n")
    guard.capture(fixture);elf=args.output/"unexecuted-role-fixture.elf"
    commands.run("build-unexecuted-role-fixture",[tools["cc"],"-nostdlib","-static","-no-pie","-Wl,-e,_start",
        fixture,"-o",elf],timeout=30)
    fixture_raw=guard.capture(elf)
    return result,fixture_raw,dict(production_object=support.pin(guard.capture(obj)),allocated=allocated,
        actual_private_external_functions=sorted(wanted),complete_production_link_not_claimed=True,
        controlled_and_clock_libraries_test_only=True)

class Buffer:
    def __init__(self,n,raw=None):
        self.size=n;self.memory=ctypes.create_string_buffer(n+128)
        ctypes.memset(ctypes.addressof(self.memory),0xa5,n+128)
        self.address=ctypes.addressof(self.memory)+64
        if raw is not None:
            assert len(raw)==n
            if n:ctypes.memmove(self.address,raw,n)
    def read(self):
        b=self.memory.raw
        assert b[:64]==b[-64:]==b"\xa5"*64
        return b[64:64+self.size]

class Pure:
    def __init__(self,images,Guarded):self.images=images;self.Guarded=Guarded;self.calls=[]
    def parse(self,raw):
        wire=b"HJSVS002"+words(1,len(raw))+raw
        source=Buffer(len(wire),wire);out=self.Guarded(64);work=self.Guarded(4096)
        invoke=ctypes.CFUNCTYPE(U64,PTR,U64,PTR,U64,PTR,U64)(self.images["value"]._address)
        growth=[]
        try:
            for _ in range(64):
                ctypes.memset(out.address,0xa5,out.size)
                code=invoke(source.address,len(wire),out.address,out.size,work.address,work.size)
                assert source.read()==wire and code==32
                header=out.read(32);assert header[:8]==b"HJSVR002"
                status=word(header,8)
                if status in (2,3):
                    need=word(header,24);old=work if status==2 else out
                    assert old.size<need<=256<<20
                    new=self.Guarded(need)
                    ctypes.memmove(new.address,old.address,old.size);old.close()
                    if status==2:work=new
                    else:out=new
                    growth.append([status,need]);continue
                assert status in (0,1) and word(header,24)==0,header
                size=word(header,16);assert size<=out.size-32
                value=out.read(size,32)
                self.calls.append(dict(raw_sha256=hashlib.sha256(raw).hexdigest(),canonical_sha256=hashlib.sha256(value).hexdigest(),growth=growth))
                return (0,value) if status==0 else (1,self.diagnostic(raw))
            raise AssertionError("Value capacity continuation did not terminate")
        finally:out.close();work.close()
    def diagnostic(self,raw):
        wire=b"HSJERQ01"+words(1,len(raw))+raw
        source=Buffer(len(wire),wire);out=self.Guarded(1024);work=self.Guarded(256<<20)
        invoke=ctypes.CFUNCTYPE(U64,PTR,U64,PTR,U64,PTR,U64)(self.images["error"]._address)
        try:
            code=invoke(source.address,len(wire),out.address,out.size,work.address,work.size)
            assert 64<code<=out.size and source.read()==wire
            value=out.read(code);assert value[:8]==b"HSJERR01" and word(value,8)==1
            assert word(value,40)==code-64 and word(value,48)==word(value,56)==0
            self.calls.append(dict(diagnostic_raw_sha256=hashlib.sha256(raw).hexdigest(),code=code,
                                   output_sha256=hashlib.sha256(value).hexdigest()))
            return value[64:]
        finally:out.close();work.close()

class View(ctypes.Structure):_fields_=[("bytes",PTR),("extent",U64),("code",U64)]
class Trace(ctypes.Structure):_fields_=[(name,U64) for name in ("sequence","phase","child","code","extent","redeliveries")]
class Snapshot(ctypes.Structure):_fields_=[(name,U64) for name in ("accepting","active","uncertain","next_identity")]
class Sample(ctypes.Structure):_fields_=[("bytes",PTR),("extent",U64),("code",U64),("pending",U64)]
Observer=ctypes.CFUNCTYPE(None,PTR,PTR,PTR,U64,PTR,U64)

def bind(library,name,args,return_type=U32):
    function=getattr(library,name);function.argtypes=args;function.restype=return_type;return function

class Native:
    def __init__(self,library,images,cell):
        self.library=library;self.images=images;self.cell=cell;self.rows=[];self.callback_errors=[]
        self.events=[];self.evidence=[];self.started=None
        self.callback=Observer(self.observed)
        bind(library,"status_owner_test_trace",[PTR],None)(ctypes.cast(self.callback,PTR))
        cap_new=bind(library,"status_owner_cap_new",[PTR,PTR],PTR)
        self.cap=cap_new(images["status_helpers"]._address,ctypes.addressof(cell));assert self.cap
        helper_images=(PTR*4)(*(images["helper_"+k]._address for k in ("owner","registry","shutdown","diagnostic")))
        self.registry=bind(library,"status_owner_registry_new",[PTR],PTR)(ctypes.addressof(helper_images));assert self.registry
        self.im=(PTR*7)(*(images[k]._address for k in ("owner","schedule","terminal","lifecycle","value","error","errno")))
        self.new=bind(library,"status_owner_api_new",[PTR,PTR,PTR,PTR,PTR],PTR)
        self.start=bind(library,"status_owner_api_start",[PTR,PTR,U64])
        self.poll=bind(library,"status_owner_api_poll",[PTR,PTR])
        self.result=bind(library,"status_owner_api_result",[PTR,PTR,U64,PTR])
        self.drop=bind(library,"status_owner_api_drop",[PTR])
        self.reset=bind(library,"status_owner_api_reset",[PTR])
        self.free=bind(library,"status_owner_api_free",[PTR])
        self.trace=bind(library,"status_owner_api_trace",[PTR,PTR])
        self.op=bind(library,"status_owner_test_operation",[PTR,U64],PTR)
        self.clock=bind(library,"status_owner_test_clock",[PTR,U64],ctypes.c_int)
        self.clock_used=bind(library,"status_owner_test_clock_used",[],U64)
        self.stats=bind(library,"status_owner_test_operation_stats",[PTR,U64],U64)
        self.snapshot=bind(library,"status_owner_registry_snapshot",[PTR,PTR])
        self.owner=None
    def observed(self,owner,trace,input_pointer,bytes_,output_pointer,extent):
        try:
            row=Trace.from_buffer_copy(ctypes.string_at(trace,ctypes.sizeof(Trace)))
            wire=ctypes.string_at(input_pointer,bytes_);raw=ctypes.string_at(output_pointer,extent)
            self.evidence.append(dict(trace={n:getattr(row,n) for n,_ in Trace._fields_},input=wire,output=raw,
                                      observed_monotonic_ns=time.monotonic_ns()))
            if row.child==1:self.events.append(dict(acquire=word(wire,8)))
            elif row.child==3:
                assert raw[:8]==b"PJONCT01" and word(raw,8)==0
                now=word(raw,24)*1_000_000_000+word(raw,32)
                if row.phase==10:self.started=now;self.events.append(dict(clock="started"))
                else:
                    assert row.phase==17 and self.started is not None
                    self.events.append(dict(clock="elapsed",age=str(max(0,now-self.started))))
            elif row.child==4:
                at=64+word(wire,16)+word(wire,24)
                self.events.append(dict(observe=list(wire[at:]),deadline_seconds=10))
                if raw[:8]==b"PJOOR001" and word(raw,8)==0:
                    self.events.append(dict(snapshot=raw[32:].decode()))
            elif row.child==8:
                role=word(wire,8);cap=word(wire,24)
                assert wire[:8]==b"PJSFFQ01" and word(wire,48)==5 and word(wire,40)==word(wire,56)==0
                self.events.append(dict(filter=role,frame=list(wire[64:]),capacity=cap,stderr_present=False,timeout_seconds=5))
                assert raw[:8]==b"PHPRS001" and len(raw)==64+word(raw,32)+word(raw,40)+word(raw,48)
                if word(raw,8)==0:
                    self.events.append(dict(filter_result=role,status=word(raw,24),stdout=list(raw[64:])))
                else:self.events.append(dict(filter_result=role,error=raw[64:64+word(raw,48)].decode()))
            elif row.child==10:self.events.append(dict(sleep=100))
        except BaseException as error:self.callback_errors.append(repr(error))
    def configure(self,samples,clock_rows,pending=0):
        assert self.owner is None
        self.events=[];self.evidence=[];self.callback_errors=[];self.started=None
        self.sample_buffers=[ctypes.create_string_buffer(raw,len(raw)) for raw in samples]
        self.samples=(Sample*len(samples))(*(Sample(ctypes.addressof(b),len(b),32,pending) for b in self.sample_buffers))
        operation=self.op(ctypes.addressof(self.samples),len(samples));assert operation
        self.clock_memory=(ctypes.c_int64*(3*len(clock_rows)))(*(x for row in clock_rows for x in row))
        assert self.clock(ctypes.addressof(self.clock_memory),len(clock_rows))==0
        self.owner=self.new(ctypes.addressof(self.im),self.cap,self.registry,operation,ctypes.addressof(self.cell));assert self.owner
    def invoke(self,wire,deadline=20):
        source=Buffer(len(wire),wire);assert self.start(self.owner,source.address,len(wire))==0
        # start owns a complete copy; reusing the caller buffer cannot alter it.
        ctypes.memset(source.address,0x73,len(wire))
        until=time.monotonic()+deadline;waits=0;view=View()
        while True:
            code=self.poll(self.owner,ctypes.byref(view))
            assert not self.callback_errors,self.callback_errors
            if code!=WAIT:break
            assert not view.bytes and view.extent==view.code==0
            waits+=1;assert time.monotonic()<until,("status owner pending",self.events[-4:])
            time.sleep(0.0005)
        raw=ctypes.string_at(view.bytes,view.extent) if view.extent else b""
        assert view.code==code
        before_events=len(self.evidence);again=View()
        assert self.poll(self.owner,ctypes.byref(again))==code and again.code==code and again.extent==len(raw)
        assert (ctypes.string_at(again.bytes,again.extent) if again.extent else b"")==raw
        assert len(self.evidence)==before_events
        if code==32:
            assert raw[:8]==b"PJOOR001" and word(raw,16)==0 and word(raw,24)==len(raw)-32
            small=Buffer(len(raw)-1);used=U64(99)
            assert self.result(self.owner,small.address,small.size,ctypes.byref(used))==SHORT
            assert used.value==0 and small.read()==b"\xa5"*small.size
            exact=Buffer(len(raw));assert self.result(self.owner,exact.address,exact.size,ctypes.byref(used))==32
            assert used.value==len(raw) and exact.read()==raw and len(self.evidence)==before_events
        return code,raw,waits
    def finish_case(self):
        assert self.owner and self.reset(self.owner)==0 and self.free(self.owner)==0
        self.owner=None
        values=(U64*7)();assert self.stats(ctypes.addressof(values),7)==7
        assert values[2]==0
        return list(values)
    def close(self):
        if self.owner:
            assert self.drop(self.owner)==0
            assert self.reset(self.owner)==0 and self.free(self.owner)==0
            self.owner=None
        before=time.monotonic();snap=Snapshot()
        while True:
            assert self.snapshot(self.registry,ctypes.byref(snap))==0
            if not snap.active:break
            assert time.monotonic()-before<3,(snap.active,snap.uncertain)
            time.sleep(.001)
        assert not snap.uncertain
        assert bind(self.library,"status_owner_registry_free",[PTR])(self.registry)==0
        assert bind(self.library,"status_owner_cap_free",[PTR],U64)(self.cap)==0
        bind(self.library,"status_owner_test_trace",[PTR],None)(None)
        assert bind(self.library,"status_owner_test_endpoint_free",[],ctypes.c_int)()==0

class Original:
    def __init__(self,binary,manifest,pin,commands,guard,support,label):
        self.commands=commands;self.guard=guard;self.support=support;self.label=label;self.index=0
        self.argv=[str(binary),str(manifest),pin]
        self.process=subprocess.Popen(self.argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.lines=queue.Queue();self.errors=[]
        def reader():
            try:
                for line in self.process.stdout:self.lines.put(line)
                self.lines.put(None)
            except BaseException as error:self.lines.put(error)
        def errors():self.errors.append(self.process.stderr.read())
        self.reader=threading.Thread(target=reader,daemon=True);self.reader.start()
        self.error_reader=threading.Thread(target=errors,daemon=True);self.error_reader.start()
        self.rows=[]
    def invoke(self,row):
        body=json.dumps(row,ensure_ascii=True,separators=(",",":")).encode()+b"\n"
        self.process.stdin.write(body);self.process.stdin.flush()
        raw=self.lines.get(timeout=20);assert isinstance(raw,bytes),(self.process.poll(),raw,self.errors)
        label=self.label+"-"+str(self.index);self.index+=1
        evidence=dict(stdin=self.commands.evidence(label+".stdin",body),stdout=self.commands.evidence(label+".stdout",raw))
        self.rows.append(evidence)
        return json.loads(raw),evidence
    def close(self):
        self.process.stdin.close()
        code=self.process.wait(timeout=5)
        self.reader.join(timeout=1);self.error_reader.join(timeout=1)
        assert not self.reader.is_alive() and not self.error_reader.is_alive()
        self.process.stdout.close();self.process.stderr.close()
        error=b"".join(self.errors);item=self.commands.evidence(self.label+".stderr",error)
        assert code==0 and error==b"" and self.lines.get_nowait() is None,(code,error)
        return dict(argv=self.argv,returncode=code,rows=self.rows,stderr=item,
                    each_response_timeout_seconds=20,terminal_wait_seconds=5)

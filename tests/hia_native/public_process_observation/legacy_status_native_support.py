#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original admissions and actual direct legacy-status qualification transports."""
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import queue
import shlex
import shutil
import struct
import subprocess
import threading
import time
from types import SimpleNamespace

P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
PTR,U64,U32=ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint32
INVALID,SHORT,RESOURCE,FAULT,WAIT,CANCELLED=0xffffffff,0xfffffffe,0xfffffffc,0xfffffff9,0xffffffdf,0xfffffff7
FIRST_ERROR=0xffff0000
def words(*v):return struct.pack("<"+"Q"*len(v),*v)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def message(status,payload=b""):return b"PJOOR001"+words(status,0,len(payload))+payload
def bind(lib,name,args,result=U32):
    f=getattr(lib,name);f.argtypes=args;f.restype=result;return f

def predecessor(path,guard,support):
    value=json.loads(guard.capture(path))
    assert value["status"]=="PASS" and value["all_inputs_terminal_reread"] is True
    for name,row in value["qualification_inputs"].items():
        guard.capture(Path(name),{k:row[k] for k in ("bytes","sha256")})
        assert guard.files[Path(name)]==row,name
    return value

def admission(a,guard,support):
    path=a.runtime/"scripts/public_hia_service_compiler.py"
    cm=support.module("legacy_status_complete_compiler",path,guard.capture(path))
    compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
    guard.capture(a.output/"COMPILER_ADMISSION.json")
    loader,loader_proof=support.loader(a.runtime,guard)
    images={};actual={};constructions={};reports={}
    for group,root,n,flag in (("status",a.build,19,"full_status_behavior_qualified"),
            ("operation",a.operation_build,11,"legacy_status_operation_behavior_qualified"),
            ("helpers",a.helper_build,8,"helper_behavior_qualified")):
        report=predecessor(root/"RESULT.json",guard,support)
        assert report["complete_original_cold_admission"] is True and report[flag] is False,(group,flag)
        built=json.loads(guard.capture(root/"CONSTRUCTION.json",report["construction"]))
        assert built["components"]==report["components"]
        original=json.loads(guard.capture(root/"COMPILER_ADMISSION.json",built["compiler_admission"]))
        for key in ("source_identity","source_inputs","profile","cold_receipt","compiler",
                "original_complete_admission_executed","original_physical_phase_readback","cold_limits"):
            assert original[key]==compiler.authority[key],(group,key)
        for row in built["components"].values():
            path=root/row["manifest"];meta=json.loads(guard.capture(path,row["manifest_identity"]))
            guard.capture(Path(row["source_path"]),row["source"])
            guard.capture(path.parent/meta["source"],row["source"])
            guard.capture(path.parent/meta["image"],row["image_identity"])
            assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
        group_images=loader.load_images(a.runtime,root)
        assert set(group_images)==set(built["components"]) and len(group_images)==n
        images[group]=group_images
        actual[group]={k:ctypes.string_at(v._address,v._size) for k,v in group_images.items()}
        assert all(support.pin(raw)==built["components"][k]["image_identity"] for k,raw in actual[group].items())
        constructions[group]=built;reports[group]=report
    original=predecessor(a.original/"RESULT.json",guard,support)
    assert original["behavior_executed"] is False
    binary=Path(original["original"]["binary"]["path"])
    guard.capture(binary,{k:original["original"]["binary"][k] for k in ("bytes","sha256")})
    physical=predecessor(a.physical/"RESULT.json",guard,support)
    assert physical["selected_physical_cases"]==3 and len(physical["cases"])==3
    path=a.status_gate_source/"status_owner_native_support.py"
    raw=guard.capture(path);assert support.pin(raw)["sha256"]=="8a35919645211bbed8b489141ef3088c1c99ff74e1a6230fa3f7db4fdaef265e"
    old=support.module("legacy_status_original_test_transports",path,raw)
    read_path=a.read_gate_source/"legacy_read_native_support.py"
    read_raw=guard.capture(read_path)
    assert support.pin(read_raw)["sha256"]=="4d9ddc279f2cd86428e4d91aa9773b060f0737a69c1f9c54b1e33e9be4d824bc"
    read=support.module("legacy_status_original_read_transports",read_path,read_raw)
    path=a.runtime/(T+"qualify_controller_startup.py");raw=guard.capture(path)
    assert support.pin(raw)["sha256"]=="320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b"
    selected=support.selected_source(raw.decode(),("Guarded","native_call"))
    pure=support.module("legacy_status_original_guarded_calls",path,selected,dict(ctypes=ctypes,mmap=mmap))
    scope=dict(Guarded=pure.Guarded,native_call=pure.native_call)
    return compiler,images,actual,constructions,reports,loader_proof,binary,original,physical,old,read,scope

def libraries(a,guard,commands,support,constructions):
    tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ("as","cc","nm","readelf")}
    for name,path in tools.items():commands.run("version-"+name,[path,"--version"],timeout=30)
    env=dict(os.environ,LC_ALL="C",LANG="C")
    for name in ("GCC_EXEC_PREFIX","COMPILER_PATH","CPATH","C_INCLUDE_PATH","CPLUS_INCLUDE_PATH","LIBRARY_PATH"):
        assert not env.get(name),name
    mechanical=constructions["helpers"]["mechanical"]
    for name,row in mechanical["compiler_selected_programs"].items():
        value=commands.run("selected-"+name,[tools["cc"],"-print-prog-name="+name],timeout=30,env=env).decode().strip()
        actual=(Path(value) if "/" in value else Path(shutil.which(value))).resolve(strict=True)
        assert str(actual)==row["path"]
        guard.capture(actual,{k:row[k] for k in ("bytes","sha256")})
    helper_c=a.helper_source/"observation_legacy_status_helpers_native.c"
    guard.capture(helper_c,mechanical["source"])
    guard.capture(a.helper_source/"observation_legacy_status_helpers_native_bridge.h",mechanical["header"])
    helper_asm=a.output/"legacy-helpers-reproduced.S"
    commands.run("reproduce-helper-C",[tools["cc"],*mechanical["flags"],"-S",helper_c,"-o",helper_asm],timeout=30,env=env)
    previous=mechanical["variants"]["production"]
    assert guard.capture(helper_asm)==guard.capture(Path(previous["assembly"]),previous["assembly_identity"])
    source=a.status_source/"observation_legacy_status_owner_native_bridge.S"
    operation=a.operation_source/"observation_legacy_status_operation_native_bridge.S"
    for label,path in (("status",source),("operation",operation)):
        guard.capture(path);obj=a.output/(label+"-production.o")
        commands.run("assemble-"+label,[tools["as"],"--64","-o",obj,path],timeout=30)
        raw=guard.capture(obj);support.elf_domain(raw)
        commands.run(label+"-sections",[tools["readelf"],"-SW",obj],timeout=30)
        commands.run(label+"-undefined",[tools["nm"],"-u",obj],timeout=30)
    projection_path=a.status_source/"observation_legacy_status_native_projection.py"
    projection=support.module("legacy_status_carrier_whole_inverse",projection_path,guard.capture(projection_path))
    old_s=guard.capture(a.status_gate_source/"observation_status_owner_native_bridge.S")
    old_h=guard.capture(a.status_gate_source/"observation_status_owner_native_bridge.h")
    # Invoke the exact projection API admitted by its normal author; both generated
    # files are independently bound here, including all original lifetime code.
    new_s,proof_s=projection.carrier(old_s)
    new_h,proof_h=projection.header(old_h)
    assert new_s==guard.capture(source)
    assert new_h==guard.capture(a.status_source/"observation_legacy_status_owner_native_bridge.h")
    operation_projection=a.operation_source/"observation_legacy_status_operation_projection.py"
    op=support.module("legacy_status_operation_whole_inverse",operation_projection,guard.capture(operation_projection))
    new_op,op_proof=op.carrier(guard.capture(a.read_carrier_source/"observation_legacy_read_native_bridge.S"))
    assert new_op==guard.capture(operation)
    inputs=[a.runtime/(P+n) for n in ("controller_startup_carrier.c","controller_startup_bridge.S",
        "controller_role_file_bridge.S","helper_process_native_bridge.S","statx_metadata_native_bridge.S","statx_availability_native_bridge.S")]
    inputs.extend((a.status5_source/"observation_status_helpers_native_bridge.S",
        a.helper_source/"legacy_status_helpers_native_test.S",helper_asm,operation,a.source/"legacy_status_native_test.c"))
    for path in inputs:guard.capture(path)
    includes=["-I",a.source,"-I",a.status_source,"-I",a.operation_source,"-I",a.helper_source,"-I",a.status5_source,"-I",a.runtime/P]
    for index,path in enumerate(p for p in inputs if p.suffix==".c"):
        deps=commands.run("headers-"+str(index),[tools["cc"],"-M","-MT","input",*includes,path],timeout=30,env=env)
        for item in shlex.split(deps.decode().replace("\\\n"," ").split(":",1)[1]):guard.capture(Path(item).resolve(strict=True))
    original=guard.capture(a.runtime/(P+"observation_native_operation_bridge.S")).decode()
    clock=original[:original.index("/* Maps retain")]+original[original.index("/* A real monotonic sample."):original.index("/* p, child, input, bytes, output map, extent*.")]
    clock+='\n.section .note.GNU-stack,"",@progbits\n'
    result={}
    for label,clock_prefix,status_prefix in (("controlled",".equ HIA_OBSERVATION_CLOCK_TEST,1\n", ".equ HIA_STATUS_CLOCK_TEST,1\n.equ HIA_STATUS_TRACE_TEST,1\n"),
            ("clock","", ".equ HIA_STATUS_TRACE_TEST,1\n")):
        cpath=a.output/("original-operation-clock-"+label+".S");cpath.write_text(clock_prefix+clock);guard.capture(cpath)
        spath=a.output/("status-"+label+".S");spath.write_bytes(status_prefix.encode()+guard.capture(source));guard.capture(spath)
        library=a.output/("legacy-status-"+label+"-test.so")
        commands.run("link-"+label,[tools["cc"],"-shared","-fPIC","-Wall","-Wextra","-Werror","-Wl,-z,noexecstack","-Wl,-Bsymbolic",
            *includes,"-o",library,*inputs,spath,cpath],timeout=30,env=env)
        guard.capture(library);result[label]=library
    fixture=Path(mechanical["fixture"]["path"])
    raw=guard.capture(fixture,{k:mechanical["fixture"][k] for k in ("bytes","sha256")})
    return result,raw,dict(status_whole_inverse=proof_s,status_header_inverse=proof_h,operation_whole_inverse=op_proof,
        helper_actual_fixed_compiler_assembly_reproduced=True,original_monotonic_slice=support.pin(clock.encode()),
        complete_public_link_not_claimed=True,actor_and_clocks_are_private_test_endpoints=True)

class Buffer:
    def __init__(self,n,raw=None):
        self.size=n;self.memory=ctypes.create_string_buffer(n+128);ctypes.memset(ctypes.addressof(self.memory),0xa5,n+128)
        self.address=ctypes.addressof(self.memory)+64
        if raw is not None:
            assert len(raw)==n
            if n:ctypes.memmove(self.address,raw,n)
    def read(self):
        data=self.memory.raw;assert data[:64]==data[-64:]==b"\xa5"*64;return data[64:64+self.size]

class View(ctypes.Structure):_fields_=[("bytes",PTR),("extent",U64),("code",U64)]
class Trace(ctypes.Structure):_fields_=[(n,U64) for n in ("sequence","phase","child","code","extent","redeliveries")]
class Snapshot(ctypes.Structure):_fields_=[(n,U64) for n in ("accepting","active","uncertain","next_identity")]
class Fixture(ctypes.Structure):
    _fields_=[("capture",PTR),("capture_bytes",U64),("pending",U64),("seconds",U64),("nanos",U64)]+[(n,ctypes.c_int64) for n in
        ("clock_result","start_error","poll_error","reset_error","drop_error","environment_error")]
Observer=ctypes.CFUNCTYPE(None,PTR,PTR,PTR,U64,PTR,U64)

class Frames:
    def __init__(self,a,guard,support,pure):
        self.guard=guard;self.support=support;self.pure=pure;self.rows=[]
        path=a.runtime/(T+"qualify_binding.py");raw=guard.capture(path)
        selected=support.selected_source(raw.decode(),("RECORD","frame"))
        self.original=support.module("legacy_status_original_record_frame",path,selected,dict(pack=words))
        self.root=a.output/"actual-input-projections";self.root.mkdir()
    def make(self,row,public=False):
        params=dict(host=row["host"],job_id=row["job"])
        encoded=json.dumps(params,ensure_ascii=True,separators=(",",":")).encode()
        code,typed=self.pure.invoke("params",b"PJOPQ001"+words(len(encoded),2)+encoded)
        assert code==256 and typed[:8]==b"PJOPR001" and word(typed,8)==0
        assert (word(typed,32),word(typed,40),word(typed,48))==(0,0,16384)
        value=self.original.RECORD|dict(id=row["job"],host=row["host"],ssh_target=row["target"],
            remote_job_dir=row["job_dir"],unit=row["unit"],request_digest=row["digest"],
            system_jobctl=row["route"]==4,execution_mode=row["mode"],idempotency_key=row.get("key"))
        raw=json.dumps(value,ensure_ascii=True,separators=(",",":")).encode();name=row["job"].encode()
        code,record=self.pure.invoke("record",b"PJRCQ001"+words(1,len(name),len(raw),0,0,0,0)+name+raw)
        assert code==512 and record[:8]==b"PJRCR001" and word(record,8)==0,row["case"]
        profile=dict(ssh_target=row["target"],remote_state_dir=row["root"],execution_mode=row["mode"],native=False)
        wire=self.original.frame(dict(stage="plan",profile=profile,record=value,pooled=False),typed,record)
        code,plan=self.pure.invoke("binding",wire)
        assert code==64 and word(plan,8)==0 and word(plan,16)==row["route"] and len(plan)==64,(row["case"],plan)
        config=wire[32+len(typed)+len(record):];fields=[plan,typed,record,config,b""]
        preflight=b"PJOGR001"+words(0,2,*map(len,fields))+b"".join(fields)
        outer=b"PJOOQ001"+words(2,0,len(preflight),0)+preflight
        key=(row.get("key") or "").encode()
        request=outer if public else b"PJLSQ001"+words(row["wait"],len(key),len(outer),0,0)+key+outer
        if public:assert row["wait"]==0
        root=self.root/str(len(self.rows));root.mkdir()
        for label,data in (("arguments.json",encoded),("record.json",raw),("params.bin",typed),("record.bin",record),
                ("binding-input.bin",wire),("binding-output.bin",plan),("request.bin",request)):
            path=root/label;path.write_bytes(data);self.guard.capture(path)
        self.rows.append(dict(case=row["case"],public=public,request=self.support.pin(request),
            actual_record_params_binding_images_executed=True))
        return request

def original_class(a,guard,support):
    path=a.status_gate_source/"status_owner_native_support.py";raw=guard.capture(path)
    original=support.selected_source(raw.decode(),("Original",));derived=original
    pairs=(("def __init__(self,binary,manifest,pin,commands,guard,support,label):",
            "def __init__(self,binary,manifest,pin,commands,guard,support,label,environment):"),
           ("self.argv=[str(binary),str(manifest),pin]","self.argv=[str(binary)]+([str(manifest),pin] if manifest else [])"),
           ("stderr=subprocess.PIPE)","stderr=subprocess.PIPE,env=environment)"))
    for old,new in pairs:
        assert derived.count(old)==1 and new not in derived;derived=derived.replace(old,new)
    inverse=derived
    for old,new in reversed(pairs):inverse=inverse.replace(new,old)
    assert inverse==original
    module=support.module("legacy_status_original_process_transport",path,derived,
        dict(subprocess=subprocess,queue=queue,threading=threading,json=json))
    return module.Original,dict(whole_source=support.pin(raw),original=support.pin(original.encode()),
        derived=support.pin(derived.encode()),whole_inverse_exact=True,each_response_seconds=20,terminal_wait_seconds=5)

class Native:
    def __init__(self,library,images,cell,environment,anchor):
        self.library=library;self.images=images;self.cell=cell;self.owner=None;self.operation=None
        self.events=[];self.evidence=[];self.callback_errors=[];self.started=None;self.transport_index=0
        self.callback=Observer(self.observed)
        self.trace_callback=bind(library,"legacy_status_test_trace",[PTR],None)
        self.trace_callback(ctypes.cast(self.callback,PTR))
        self.cap5=bind(library,"legacy_status_test_cap5_new",[PTR,PTR],PTR)(images["status"]["status_helpers"]._address,ctypes.addressof(cell))
        assert self.cap5
        values=[key+b"="+value for key,value in environment.items()]
        self.env_values=values;self.envp=(ctypes.c_char_p*(len(values)+1))(*values,None)
        self.cap_images=(PTR*3)(*(images["helpers"][key]._address for key in ("legacy_helpers","sha256","metadata")))
        self.cap=bind(library,"runtime_observation_legacy_helpers_new_native",[PTR,PTR,PTR,PTR],PTR)(
            ctypes.addressof(self.cap_images),self.cap5,ctypes.cast(self.envp,PTR),anchor)
        assert self.cap
        self.helper_images=(PTR*4)(*(images["status"]["helper_"+key]._address for key in ("owner","registry","shutdown","diagnostic")))
        self.registry=bind(library,"legacy_status_test_registry_new",[PTR],PTR)(ctypes.addressof(self.helper_images));assert self.registry
        self.im=(PTR*7)(*(images["status"][key]._address for key in ("owner","schedule","terminal","lifecycle","value","error","errno")))
        self.op_images=(PTR*8)(*(images["operation"][key]._address for key in ("owner","wire","materialize","command","result","value","error","materialize_tail")))
        self.new=bind(library,"legacy_status_api_new",[PTR,PTR,PTR,PTR,PTR],PTR)
        for name,args in (("start",[PTR,PTR,U64]),("poll",[PTR,PTR]),("result",[PTR,PTR,U64,PTR]),
                ("trace",[PTR,PTR]),("drop",[PTR]),("reset",[PTR]),("free",[PTR])):
            setattr(self,name,bind(library,"legacy_status_api_"+name,args))
        self.configure_endpoint=bind(library,"legacy_status_test_configure",[PTR,U64,PTR,U64,U64],ctypes.c_int)
        self.clock=bind(library,"legacy_status_test_clock",[PTR,U64],ctypes.c_int)
        self.clock_used=bind(library,"legacy_status_test_clock_used",[],U64)
        self.stats=bind(library,"legacy_status_test_stats",[U64],U64)
        self.command=bind(library,"legacy_status_test_command",[U64,PTR,PTR,PTR],PTR)
        self.snapshot=bind(library,"legacy_status_test_registry_snapshot",[PTR,PTR])
        self.environment=[b"PATH=/usr/bin:/bin",b"LC_ALL=C",b"RAW=\xff",b"DUP=1",b"DUP=2"]
        self.environment_raw=b"".join(words(len(x))+x+b"\0" for x in self.environment)
        self.environment_memory=ctypes.create_string_buffer(self.environment_raw)
    def command_event(self,index):
        size,low,high=U64(),U64(),U64()
        pointer=self.command(index,ctypes.byref(size),ctypes.byref(low),ctypes.byref(high))
        if not pointer:return None
        raw=ctypes.string_at(pointer,size.value)
        assert raw[:8]==b"PJODCR01" and word(raw,8)==0 and raw[32:64]==bytes(32)
        extent,payload=word(raw,16),word(raw,24)
        assert extent>=64 and len(raw)==64+extent+payload
        assert word(raw,72)==3 and word(raw,80)==12 and word(raw,88)==len(self.environment)
        assert word(raw,96)==7 and word(raw,104)==extent and raw[112:128]==bytes(16)
        at=128;program=raw[at:at+3];assert raw[at+3]==0;at+=4;argv=[]
        for _ in range(12+len(self.environment)):
            n=word(raw,at);at+=8;argv.append(raw[at:at+n]);assert raw[at+n]==0;at+=n+1
        assert at==64+extent and program==argv[0] and argv[12:]==self.environment
        result=dict(target=argv[10].decode(),argv=[list(v) for v in argv[:12]],stdin=list(raw[64+extent:]),
            deadline=str(low.value+(high.value<<64)))
        self.command_evidence.append(raw)
        return dict(transport=result)
    def observed(self,owner,trace,input_pointer,n,output_pointer,extent):
        try:
            t=Trace.from_buffer_copy(ctypes.string_at(trace,ctypes.sizeof(Trace)))
            wire=ctypes.string_at(input_pointer,n);raw=ctypes.string_at(output_pointer,extent)
            self.evidence.append(dict(trace={key:getattr(t,key) for key,_ in Trace._fields_},input=wire,output=raw,
                observed_monotonic_ns=time.monotonic_ns()))
            if t.child==1:self.events.append(dict(acquire=word(wire,8)))
            elif t.child==3:
                assert raw[:8]==b"PJONCT01" and word(raw,8)==0
                now=word(raw,24)*1_000_000_000+word(raw,32)
                if t.phase==10:self.started=now;self.events.append(dict(clock="started"))
                else:
                    assert t.phase==17 and self.started is not None
                    self.events.append(dict(clock="elapsed",age=str(max(0,now-self.started))))
            elif t.child==4:
                event=self.command_event(self.transport_index)
                if event is not None:self.events.append(event);self.transport_index+=1
            elif t.child==8:
                role=word(wire,8);cap=word(wire,24)
                assert wire[:8]==b"PJSFFQ01" and word(wire,48)==5 and word(wire,40)==word(wire,56)==0
                self.events.append(dict(filter=role,frame=list(wire[64:]),capacity=cap,stderr_present=False,timeout_seconds=5))
                assert raw[:8]==b"PHPRS001" and len(raw)==64+word(raw,32)+word(raw,40)+word(raw,48)
                if word(raw,8)==0:
                    self.events.append(dict(filter_result=role,status=word(raw,24),stdout=list(raw[64:])))
                else:self.events.append(dict(filter_result=role,error=raw[64:64+word(raw,48)].decode()))
            elif t.child==10:self.events.append(dict(sleep=100))
        except BaseException as error:self.callback_errors.append(repr(error))
    def configure(self,row,clock_rows,pending=0):
        assert self.owner is None and self.operation is None
        self.events=[];self.evidence=[];self.command_evidence=[];self.callback_errors=[];self.started=None;self.transport_index=0
        self.capture_raw=[]
        for sample in row["samples"]:
            if sample.get("capture_reason") is not None:
                raw=b"HRSCAP01"+words(1,sample["capture_reason"],sample.get("capture_errno",0),0,0,0,0)+bytes(64)
            else:
                output=sample["raw"].encode() if "raw" in sample else bytes(sample["output"])
                error=bytes(sample.get("error",[]))
                raw=b"HRSCAP01"+words(0,0,0,sample.get("wait_status",0),len(output),len(error),0)+bytes(64)+output+error
            self.capture_raw.append(raw)
        self.capture_memory=[ctypes.create_string_buffer(raw) for raw in self.capture_raw]
        values=[]
        for sample,raw,memory in zip(row["samples"],self.capture_raw,self.capture_memory):
            values.append(Fixture(ctypes.addressof(memory),len(raw),pending,sample.get("seconds",1),sample.get("nanos",0),
                sample.get("clock_result",0),*(sample.get(name,0) for name in ("start_error","poll_error","reset_error","drop_error","environment_error"))))
        self.fixtures=(Fixture*len(values))(*values)
        assert self.configure_endpoint(ctypes.addressof(self.fixtures),len(values),ctypes.addressof(self.environment_memory),
            len(self.environment_raw),len(self.environment))==0
        self.clock_memory=(ctypes.c_int64*(3*len(clock_rows)))(*(x for row_ in clock_rows for x in row_))
        assert self.clock(ctypes.addressof(self.clock_memory),len(clock_rows))==0
        self.operation=bind(self.library,"legacy_status_test_operation_new",[PTR],PTR)(ctypes.addressof(self.op_images));assert self.operation
        self.owner=self.new(ctypes.addressof(self.im),self.cap,self.registry,self.operation,ctypes.addressof(self.cell));assert self.owner
    def invoke(self,wire,deadline=20):
        source=Buffer(len(wire),wire);assert self.start(self.owner,source.address,len(wire))==0
        ctypes.memset(source.address,0x73,len(wire))
        until=time.monotonic()+deadline;waits=0;view=View()
        while True:
            code=self.poll(self.owner,ctypes.byref(view))
            assert not self.callback_errors,self.callback_errors
            if code!=WAIT:break
            assert not view.bytes and view.extent==view.code==0
            waits+=1;assert time.monotonic()<until,("legacy status pending",self.events[-4:])
            time.sleep(.0005)
        raw=ctypes.string_at(view.bytes,view.extent) if view.extent else b""
        assert view.code==code
        count=len(self.evidence);again=View()
        assert self.poll(self.owner,ctypes.byref(again))==code and again.code==code and again.extent==len(raw)
        assert (ctypes.string_at(again.bytes,again.extent) if again.extent else b"")==raw and len(self.evidence)==count
        if code==32:
            assert raw[:8]==b"PJOOR001" and word(raw,16)==0 and word(raw,24)==len(raw)-32
            out=Buffer(len(raw)-1);used=U64(99)
            assert self.result(self.owner,out.address,out.size,ctypes.byref(used))==SHORT
            assert used.value==0 and out.read()==b"\xa5"*out.size
            out=Buffer(len(raw));assert self.result(self.owner,out.address,out.size,ctypes.byref(used))==32
            assert used.value==len(raw) and out.read()==raw and len(self.evidence)==count
        return code,raw,waits
    def finish_case(self):
        assert self.owner and self.reset(self.owner)==0 and self.free(self.owner)==0
        self.owner=None
        assert bind(self.library,"legacy_status_test_operation_free",[PTR])(self.operation)==0
        self.operation=None
        assert self.environment_memory.raw[:len(self.environment_raw)]==self.environment_raw
        for memory,raw in zip(self.capture_memory,self.capture_raw):assert memory.raw[:len(raw)]==raw
        return [self.stats(i) for i in range(7)]
    def close(self):
        if self.owner:
            assert self.drop(self.owner)==0
            assert self.reset(self.owner)==0 and self.free(self.owner)==0;self.owner=None
        if self.operation:
            assert bind(self.library,"legacy_status_test_operation_free",[PTR])(self.operation)==0;self.operation=None
        before=time.monotonic();snapshot=Snapshot()
        while True:
            assert self.snapshot(self.registry,ctypes.byref(snapshot))==0
            if not snapshot.active:break
            assert time.monotonic()-before<3,(snapshot.active,snapshot.uncertain)
            time.sleep(.001)
        assert not snapshot.uncertain
        assert bind(self.library,"legacy_status_test_registry_free",[PTR])(self.registry)==0
        assert bind(self.library,"runtime_observation_legacy_helpers_free_native",[PTR],U64)(self.cap)==0
        assert bind(self.library,"legacy_status_test_cap5_free",[PTR],U64)(self.cap5)==0
        self.trace_callback(None)
        assert bind(self.library,"legacy_status_test_clear",[],ctypes.c_int)()==0

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualification-only transports and complete original admission for legacy read."""
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import shlex
import shutil
import struct
from types import ModuleType

P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
INVALID,SHORT,RESOURCE,FAULT,CANCELLED=0xffffffff,0xfffffffe,0xfffffffc,0xfffffff9,0xfffffff7
CALL,GROW,WAIT,DELIVERY,FIRST_ERROR=0xfffffff0,0xffffffd0,0xffffffdf,0xffffffcd,0xffff0000
PTR,U64,U32=ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint32
def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def changed(raw,at,value):return raw[:at]+words(value)+raw[at+8:]
def message(status,payload=b""):return b"PJOOR001"+words(status,0,len(payload))+payload

def predecessor(path,guard):
    report=json.loads(guard.capture(path))
    assert report["status"]=="PASS" and report["all_inputs_terminal_reread"] is True
    for name,row in report["qualification_inputs"].items():
        guard.capture(Path(name),{key:row[key] for key in ("bytes","sha256")})
        assert guard.files[Path(name)]==row,name
    return report

def admission(args,guard,support):
    built=predecessor(args.build/"RESULT.json",guard)
    assert built["complete_original_cold_admission"] is True and built["legacy_read_behavior_qualified"] is False
    construction=json.loads(guard.capture(args.build/"CONSTRUCTION.json",built["construction"]))
    assert construction["components"]==built["components"]
    path=args.runtime/"scripts/public_hia_service_compiler.py"
    cm=support.module("legacy_read_qualification_compiler",path,guard.capture(path))
    compiler=cm.CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
    guard.capture(args.output/"COMPILER_ADMISSION.json")
    old=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
    for key in ("source_identity","source_inputs","profile","cold_receipt","compiler",
                "original_complete_admission_executed","original_physical_phase_readback","cold_limits"):
        assert old[key]==compiler.authority[key],key
    for name,row in construction["components"].items():
        path=args.build/row["manifest"];meta=json.loads(guard.capture(path,row["manifest_identity"]))
        guard.capture(Path(row["source_path"]),row["source"])
        guard.capture(path.parent/meta["source"],row["source"])
        guard.capture(path.parent/meta["image"],row["image_identity"])
        assert meta["source_sha256"]==row["source"]["sha256"] and meta["image_sha256"]==row["image_identity"]["sha256"]
    reader,loader_proof=support.loader(args.runtime,guard)
    images=reader.load_images(args.runtime,args.build)
    assert set(images)==set(construction["components"]) and len(images)==10
    actual={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
    assert all(support.pin(raw)==construction["components"][name]["image_identity"] for name,raw in actual.items())
    original=predecessor(args.original/"RESULT.json",guard)
    assert original["behavior_executed"] is False
    binary=Path(original["original"]["binary"]["path"])
    guard.capture(binary,{key:original["original"]["binary"][key] for key in ("bytes","sha256")})
    path=args.runtime/(T+"qualify_controller_startup.py");raw=guard.capture(path)
    assert support.pin(raw)["sha256"]=="320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b"
    selected=support.selected_source(raw.decode(),("Guarded","native_call"))
    module=support.module("legacy_read_original_guarded_calls",path,selected,dict(ctypes=ctypes,mmap=mmap))
    scope={"Guarded":module.Guarded,"native_call":module.native_call}
    return compiler,images,actual,construction,loader_proof,binary,original,scope

def original_runner(args,guard,support,scope):
    path=args.runtime/(T+"qualify_observation_body.py");raw=guard.capture(path)
    assert support.pin(raw)["sha256"]=="f19a91eb8e40be405d5d901a896302f30aea4f8ba6dd5ef5013eb8bee49fe7fe"
    original=support.selected_source(raw.decode(),("Runner",));derived=original
    pairs=(("b\"PJOWR001\"","b\"PJOOR001\""),("b\"PJOWBA01\"","b\"PJOLRA01\""),("0<=child<4","0<=child<8"))
    for old,new in pairs:
        assert derived.count(old)==1 and new not in derived
        derived=derived.replace(old,new)
    inverse=derived
    for old,new in reversed(pairs):inverse=inverse.replace(new,old)
    assert inverse==original
    module=support.module("legacy_read_original_continuation_runner",path,derived,
        dict(ctypes=ctypes,struct=struct,support=support,word=word,GROW=GROW,CALL=CALL,
             DELIVERY=DELIVERY,INVALID=INVALID,FIRST_ERROR=FIRST_ERROR))
    return module.Runner(args,guard,scope["images"]["owner"],scope),dict(original_file=support.pin(raw),
        original_class=support.pin(original.encode()),derived_class=support.pin(derived.encode()),whole_inverse_exact=True)

class Pure:
    def __init__(self,images,scope,support):self.images=images;self.scope=scope;self.support=support;self.rows=[];self.calls=0
    def invoke(self,name,wire):
        initial={"record":(512,0),"params":(256,0),"binding":(64,4096),"error":(1024,256<<20)}
        o,w=initial.get(name,(64,4096));out=self.scope["Guarded"](o);work=self.scope["Guarded"](w);growth=[]
        try:
            for _ in range(64):
                ctypes.memset(out.address,0xa5,out.size);self.calls+=1
                code=self.scope["native_call"](self.images[name],wire,out,work)
                raw=out.read(out.size);kind=need=0
                if code==GROW:
                    assert raw[:8]==b"HGRWS002" and word(raw,24)==0
                    kind,need=word(raw,8),word(raw,16)
                elif code==SHORT and name=="wire":kind,need=2,out.size*2
                elif name=="value" and code==32:
                    assert raw[:8]==b"HJSVR002"
                    if word(raw,8) in (2,3):kind,need=word(raw,8)-1,word(raw,24)
                    else:assert word(raw,8) in (0,1)
                elif name in ("record","params") and code=={"record":512,"params":256}[name]:
                    if word(raw,8) in (2,3):kind,need=word(raw,8)-1,word(raw,64 if name=="record" else 80)
                elif name=="binding" and code==64 and word(raw,8)==2:
                    kind,need=2,64+word(raw,24)
                if kind:
                    assert kind in (1,2) and need<=256<<20,(name,kind,need)
                    previous=work if kind==1 else out;assert need>previous.size
                    replacement=self.scope["Guarded"](need)
                    if previous.size:ctypes.memmove(replacement.address,previous.address,previous.size)
                    previous.close()
                    if kind==1:work=replacement
                    else:out=replacement
                    growth.append([kind,need]);continue
                if code>=FIRST_ERROR:extent=0
                elif name=="result":assert code==64;extent=64+word(raw,56)
                elif name=="value":assert code==32;extent=32+word(raw,16)
                elif name=="record":assert code==512;extent=512+word(raw,56)
                elif name=="params":
                    assert code==256
                    extent=256+(word(raw,56)+word(raw,64) if word(raw,8)==0 else word(raw,72))
                elif name=="binding":assert code==64;extent=64+word(raw,24)
                else:extent=code
                assert extent<=out.size,(name,code,extent,out.size)
                self.rows.append(dict(image=name,input=self.support.pin(wire),output=self.support.pin(raw[:extent]),
                    code=code,growth=growth))
                return code,raw[:extent]
            raise AssertionError("actual pure HIA growth did not terminate")
        finally:out.close();work.close()

class Frames:
    def __init__(self,args,guard,support,pure):
        self.guard=guard;self.support=support;self.pure=pure;self.rows=[]
        path=args.runtime/(T+"qualify_binding.py");raw=guard.capture(path)
        selected=support.selected_source(raw.decode(),("RECORD","frame"))
        self.original=support.module("legacy_read_original_record_base",path,selected,dict(pack=words))
        self.root=args.output/"actual-input-projections";self.root.mkdir()
    def make(self,row):
        params=dict(host=row["host"],job_id=row["job"])
        for name,key in (("stdout_offset","stdout"),("stderr_offset","stderr"),("limit","limit")):
            if not (key=="limit" and row.get("limit_absent")):params[name]=row[key]
        encoded=json.dumps(params,ensure_ascii=True,separators=(",",":")).encode()
        code,typed=self.pure.invoke("params",b"PJOPQ001"+words(len(encoded),1)+encoded)
        assert code==256 and typed[:8]==b"PJOPR001" and word(typed,8)==0,row["case"]
        value=self.original.RECORD|dict(id=row["job"],host=row["host"],ssh_target=row["target"],
            remote_job_dir=row["dir"],unit=row["unit"],request_digest=row["digest"],
            system_jobctl=row["route"]==4,execution_mode=row["mode"])
        raw=json.dumps(value,ensure_ascii=True,separators=(",",":")).encode();name=row["job"].encode()
        code,record=self.pure.invoke("record",b"PJRCQ001"+words(1,len(name),len(raw),0,0,0,0)+name+raw)
        assert code==512 and record[:8]==b"PJRCR001" and word(record,8)==0,row["case"]
        profile=dict(ssh_target=row["target"],remote_state_dir=row["root"],execution_mode=row["mode"],native=False)
        wire=self.original.frame(dict(stage="plan",profile=profile,record=value,pooled=False),typed,record)
        code,plan=self.pure.invoke("binding",wire)
        assert code==64 and word(plan,8)==0 and word(plan,16)==row["route"] and len(plan)==64,(row["case"],plan)
        config=wire[32+len(typed)+len(record):]
        fields=[plan,typed,record,config,b""]
        preflight=b"PJOGR001"+words(0,1,*map(len,fields))+b"".join(fields)
        result=b"PJOOQ001"+words(1,0,len(preflight),0)+preflight
        root=self.root/str(len(self.rows));root.mkdir()
        for label,data in (("public-arguments.json",encoded),("record.json",raw),("params.bin",typed),
                           ("record.bin",record),("binding-request.bin",wire),("binding-result.bin",plan),("request.bin",result)):
            path=root/label;path.write_bytes(data);self.guard.capture(path)
        self.rows.append(dict(case=row["case"],params=self.support.pin(typed),record=self.support.pin(record),
            binding=self.support.pin(plan),request=self.support.pin(result),actual_three_predecessor_images_executed=True))
        return result

class Transcript:
    def __init__(self,pure,row,request,reference):
        self.pure=pure;self.row=row;self.request=request;self.reference=reference;self.actions=[]
        self.environment=[b"PATH=/usr/bin:/bin",b"LC_ALL=C",b"RAW=\xff",b"DUP=1",b"DUP=2"]
        self.env=b"".join(words(len(x))+x+b"\0" for x in self.environment)
        self.capture=(b"HRSCAP01"+words(1,row["capture_reason"],row.get("capture_errno",0),0,0,0,0)+bytes(64)
            if row.get("capture_reason") is not None else
            b"HRSCAP01"+words(0,0,0,row["wait_status"],len(row["output"]),len(row["error"]),0)+bytes(64)+bytes(row["output"])+bytes(row["error"]))
        self.encoded=None
    def invoke(self,child,wire):
        self.actions.append(child)
        if child==0:
            assert wire==b"PJONC001"
            failure=self.row.get("clock_failure",0)
            return 40,b"PJONCT01"+words(int(bool(failure)),failure,0 if failure else self.row["seconds"],0 if failure else self.row["nanos"])
        if child==1:return self.pure.invoke("wire",wire)
        if child==2:
            assert wire[:8]==b"PJOLMQ01" and word(wire,8)==self.row["route"]
            frame=b"PJOLMI01"+wire[8:32]+words(len(self.env),len(self.environment),0,0)+wire[32:]+self.env
            return self.pure.invoke("materialize",frame)
        if child==3:
            code,self.encoded=self.pure.invoke("command",wire);return code,self.encoded
        if child==4:
            assert self.encoded is not None
            assert wire[:8]==b"PJODSQ01" and word(wire,24)==len(self.encoded) and word(wire,32)==0
            assert wire[40:]==self.encoded
            expected=int(self.reference["events"][0]["deadline"])
            assert word(wire,8)+(word(wire,16)<<64)==expected
            compare_command(self.encoded,self.reference["events"][0],self.environment)
            return 128,self.capture
        return self.pure.invoke({5:"result",6:"value",7:"error"}[child],wire)
    def expected(self):
        if self.row.get("clock_failure") or self.reference["result"].get("panic"):return FAULT,b""
        result=self.reference["result"]
        return 32,message(result["status"],bytes(result["payload"]))

def compare_command(raw,event,environment):
    assert raw[:8]==b"PJODCR01" and word(raw,8)==0 and raw[32:64]==bytes(32)
    frame=word(raw,16);payload=word(raw,24)
    assert frame>=64 and frame+payload+64==len(raw)
    assert word(raw,72)==3 and word(raw,80)==12 and word(raw,88)==len(environment)
    assert word(raw,96)==7 and word(raw,104)==frame and raw[112:128]==bytes(16)
    at=128;program=raw[at:at+3];assert raw[at+3]==0;at+=4
    args=[]
    for _ in range(12+len(environment)):
        n=word(raw,at);at+=8;args.append(raw[at:at+n]);assert raw[at+n]==0;at+=n+1
    assert at==64+frame
    assert args[12:]==environment and program==args[0]
    assert args[:12]==[bytes(v) for v in event["argv"]]
    assert raw[64+frame:]==bytes(event["stdin"])

class View(ctypes.Structure):_fields_=[("bytes",PTR),("extent",U64),("code",U64)]
class Trace(ctypes.Structure):_fields_=[(x,U64) for x in ("sequence","phase","child","code","extent","redeliveries")]
class Fixture(ctypes.Structure):_fields_=[("capture",PTR),("capture_bytes",U64),("pending",U64),("seconds",U64),("nanos",U64)]+[(x,ctypes.c_int64) for x in ("clock_result","start_error","poll_error","reset_error","drop_error","environment_error")]+[("environment",PTR),("environment_bytes",U64),("environment_count",U64)]

def bind(lib,name,args,restype=U32):
    f=getattr(lib,name);f.argtypes=args;f.restype=restype;return f

class Native:
    def __init__(self,path,images):
        self.lib=ctypes.CDLL(str(path));self.images=(PTR*7)(*(images[n]._address for n in ("owner","wire","materialize","command","result","value","error")))
        self.configure=bind(self.lib,"legacy_read_fixture",[PTR],ctypes.c_int)
        self.hub=bind(self.lib,"legacy_read_test_hub",[],PTR)
        self.new=bind(self.lib,"legacy_read_api_new",[PTR,PTR],PTR)
        for name,args in (("start",[PTR,PTR,U64]),("poll",[PTR,PTR]),("result",[PTR,PTR,U64,PTR]),
                          ("trace",[PTR,PTR]),("drop",[PTR]),("reset",[PTR]),("free",[PTR])):
            setattr(self,name,bind(self.lib,"legacy_read_api_"+name,args))
        self.stats=bind(self.lib,"legacy_read_test_stats",[U64],U64)
        self.command=bind(self.lib,"legacy_read_test_command",[PTR,PTR,PTR],PTR)
        self.failures=bind(self.lib,"legacy_read_test_failures",[ctypes.c_int64,ctypes.c_int64],None)
        self.clock=bind(self.lib,"legacy_read_real_clock",[PTR,U64,PTR,U64],U64)
    def begin(self,t,pending=0,**errors):
        self.capture=ctypes.create_string_buffer(t.capture);self.environment=ctypes.create_string_buffer(t.env)
        row=t.row
        self.fixture=Fixture(ctypes.addressof(self.capture),len(t.capture),pending,row["seconds"],row["nanos"],
            -row.get("clock_failure",0),*(errors.get(name,0) for name in ("start_error","poll_error","reset_error","drop_error","environment_error")),
            ctypes.addressof(self.environment),len(t.env),len(t.environment))
        assert self.configure(ctypes.byref(self.fixture))==0
        self.owner=self.new(ctypes.addressof(self.images),self.hub());assert self.owner
        self.request=ctypes.create_string_buffer(t.request)
        assert self.start(self.owner,ctypes.addressof(self.request),len(t.request))==0
        return self.owner
    def finish(self,t,pending=0):
        self.begin(t,pending);view=View();waits=0
        try:
            for _ in range(pending+2):
                code=self.poll(self.owner,ctypes.byref(view))
                if code==WAIT:
                    assert not view.bytes and view.extent==view.code==0;waits+=1;continue
                break
            assert code!=WAIT and waits==pending
            raw=ctypes.string_at(view.bytes,view.extent) if view.extent else b""
            assert code==view.code and (code,raw)==t.expected(),(t.row["case"],hex(code),raw[:500],t.expected())
            assert self.request.raw[:len(t.request)]==t.request
            assert self.capture.raw[:len(t.capture)]==t.capture and self.environment.raw[:len(t.env)]==t.env
            trace=Trace();assert self.trace(self.owner,ctypes.byref(trace))==0
            used=U64(99);out=ctypes.create_string_buffer(max(1,len(raw)))
            if raw:
                before=out.raw
                assert self.result(self.owner,out,len(raw)-1,ctypes.byref(used))==SHORT and used.value==0 and out.raw==before
            assert self.result(self.owner,out,len(raw),ctypes.byref(used))==code and used.value==len(raw) and out.raw[:len(raw)]==raw
            assert self.poll(self.owner,ctypes.byref(view))==code
            calls=[self.stats(i) for i in range(7)]
            assert calls[0]==1 and calls[1]<=1 and calls[2]<=1
            size,low,high=U64(),U64(),U64();command=self.command(ctypes.byref(size),ctypes.byref(low),ctypes.byref(high))
            if calls[2]:
                encoded=ctypes.string_at(command,size.value);compare_command(encoded,t.reference["events"][0],t.environment)
                assert low.value+(high.value<<64)==int(t.reference["events"][0]["deadline"])
            else:encoded=b""
            assert self.reset(self.owner)==0
            return dict(case=t.row["case"],code=code,result=raw,command=encoded,calls=calls,waits=waits,
                trace={k:getattr(trace,k) for k,_ in Trace._fields_})
        finally:
            self.failures(0,0)
            code=self.free(self.owner)
            if code==INVALID:
                assert self.drop(self.owner)==0 and self.free(self.owner)==0
            else:assert code==0

def libraries(args,guard,commands,support):
    original_path=args.runtime/(P+"observation_native_operation_bridge.S")
    original=guard.capture(original_path)
    path=args.carrier_source/"observation_legacy_read_native_projection.py"
    projection=support.module("legacy_read_whole_carrier_projection",path,guard.capture(path))
    derived,proof=projection.derive(original)
    source=args.carrier_source/"observation_legacy_read_native_bridge.S"
    assert guard.capture(source)==derived
    guard.capture(args.carrier_source/"observation_legacy_read_native_bridge.h")
    guard.capture(args.source/"legacy_read_native_test.c")
    guard.capture(args.runtime/(P+"borrowed_bytes_carrier.h"))
    tools={n:Path(shutil.which(n)).resolve(strict=True) for n in ("as","cc","nm","readelf")}
    for name,path in tools.items():commands.run(name+"-version",[path,"--version"],timeout=30)
    obj=args.output/"legacy-read-production.o"
    commands.run("assemble-production",[tools["as"],"--64","-o",obj,source],timeout=30);guard.capture(obj)
    undefined=commands.run("production-undefined",[tools["nm"],"-u",obj],timeout=30).decode()
    assert {l.split()[-1] for l in undefined.splitlines()}=={
        "runtime_observation_monotonic_native",*("runtime_observation_direct_"+name+"_native" for name in ("environment","start","poll","drop","reset"))}
    sections=commands.run("production-sections",[tools["readelf"],"-SW",obj],timeout=30).decode()
    # Every allocated nonempty section must be executable .text, never .data/.bss.
    raw=guard.capture(obj);header=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    assert raw[:6]==b"\x7fELF\x02\x01" and header[1]==1 and header[2]==62
    at,ents,num,strings=header[6],header[11],header[12],header[13]
    headers=[struct.unpack_from("<IIQQQQIIQQ",raw,at+i*ents) for i in range(num)]
    stringtab=raw[headers[strings][4]:headers[strings][4]+headers[strings][5]]
    allocated=[]
    for section in headers:
        name=stringtab[section[0]:].split(b"\0",1)[0].decode()
        if section[2]&2 and section[5]:
            assert name==".text" and section[2]&4 and not section[2]&1,(name,section)
            allocated.append(dict(name=name,bytes=section[5]))
    assert len(allocated)==1
    text=original.decode();clock=text[:text.index("/* Maps retain")]+text[text.index("/* A real monotonic sample."):text.index("/* p, child, input, bytes, output map, extent*.")]
    clock+='\n.section .note.GNU-stack,"",@progbits\n'
    includes=["-I",args.source,"-I",args.carrier_source,"-I",args.runtime/P]
    dependencies=commands.run("test-headers",[tools["cc"],"-M","-MT","input",*includes,args.source/"legacy_read_native_test.c"],timeout=30).decode().replace("\\\n"," ")
    assert dependencies.startswith("input:")
    for name in shlex.split(dependencies.split(":",1)[1]):guard.capture(Path(name).resolve(strict=True))
    for name in ("cc1","collect2"):
        selected=commands.run("test-compiler-"+name,[tools["cc"],"-print-prog-name="+name],timeout=30).decode().strip()
        guard.capture(Path(selected).resolve(strict=True))
    result={}
    for label,prefix in (("controlled",".equ HIA_OBSERVATION_CLOCK_TEST,1\n"),("clock","")):
        path=args.output/("original-clock-"+label+".S");path.write_text(prefix+clock);guard.capture(path)
        assert path.read_text()[len(prefix):]==clock
        library=args.output/("legacy-read-"+label+"-test.so")
        commands.run("link-"+label,[tools["cc"],"-shared","-fPIC","-Wall","-Wextra","-Werror",*includes,
            "-Wl,-z,noexecstack","-o",library,source,path,args.source/"legacy_read_native_test.c"],timeout=30)
        guard.capture(library);result[label]=library
    return result,dict(projection=proof,production_object=support.pin(raw),allocated=allocated,
        only_private_clock_and_actor_externals=True,test_libraries_are_endpoint_only=True,
        original_clock_selected=support.pin(clock.encode()),production_complete_link_not_claimed=True)

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run six real HIA owners against original Rust decoding, wire and time methods."""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support
import observation_native_operation_oracle as original

P,T=support.P,support.T
INVALID,SHORT,FAULT,CANCELLED=0xffffffff,0xfffffffe,0xfffffff9,0xfffffff7
CALL,GROW,WAIT,DELIVERY=0xfffffff0,0xffffffd0,0xffffffdf,0xffffffcd
FIRST_ERROR=0xffff0000
BODY_QUALIFIER="f19a91eb8e40be405d5d901a896302f30aea4f8ba6dd5ef5013eb8bee49fe7fe"
def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def changed(raw,at,value):
    result=bytearray(raw);struct.pack_into("<Q",result,at,value);return bytes(result)
def message(status,payload):return b"PJOOR001"+words(status,0,len(payload))+payload
def compact(row):return {name:value for name,value in row.items() if name!="result_bytes"}

def runner_type(args,guard):
    path=args.runtime/(T+"qualify_observation_body.py");raw=guard.capture(path)
    assert support.pin(raw)["sha256"]==BODY_QUALIFIER
    part=support.selected(raw,"Runner",ast.ClassDef)
    pairs=((b'b"PJOWR001"',b'b"PJOOR001"'),(b'b"PJOWBA01"',b'b"PJONOA01"'),
        (b"0<=child<4",b"0<=child<8"))
    source=part
    for before,after in pairs:
        assert source.count(before)==1 and after not in source
        source=source.replace(before,after)
    restored=source
    for before,after in reversed(pairs):restored=restored.replace(after,before)
    assert restored==part
    scope=dict(globals());exec(compile(source,str(path),"exec"),scope)
    return scope["Runner"],dict(original_file=support.pin(raw),original_class=support.pin(part),
        adapted_class=support.pin(source),whole_class_inverse_exact=True,
        replacements=[[a.decode(),b.decode()] for a,b in pairs])

class Pure:
    def __init__(self,images,scope):self.images=images;self.scope=scope;self.calls=0;self.rows=[]
    def invoke(self,name,wire):
        # The original diagnostic ABI has SHORT, not grow negotiation; its
        # whole 8 MiB RawValue domain requires the declared 256 MiB arena.
        out=self.scope["Guarded"](1024 if name=="error" else 64)
        work=self.scope["Guarded"](256<<20 if name=="error" else 4096);growth=[]
        try:
            for _ in range(64):
                ctypes.memset(out.address,0xa5,out.size)
                self.calls+=1;code=self.scope["native_call"](self.images[name],wire,out,work)
                kind=need=0;raw=out.read(out.size)
                if code==GROW:
                    assert raw[:8]==b"HGRWS002" and word(raw,24)==0
                    kind,need=word(raw,8),word(raw,16)
                elif name=="value" and code==32:
                    assert raw[:8]==b"HJSVR002"
                    status=word(raw,8)
                    if status in (2,3):kind,need=status-1,word(raw,24)
                    elif status==4:raise AssertionError("unexpected real Value owner resource exhaustion")
                if kind:
                    assert kind in (1,2) and need<=256<<20
                    previous=work if kind==1 else out;assert need>previous.size
                    replacement=self.scope["Guarded"](need)
                    if previous.size:ctypes.memmove(replacement.address,previous.address,previous.size)
                    previous.close()
                    if kind==1:work=replacement
                    else:out=replacement
                    growth.append([kind,need]);continue
                if code>=FIRST_ERROR:
                    self.rows.append(dict(owner=name,input=support.pin(wire),return_word=code,extent=0,growth=growth))
                    return code,b""
                if name in ("materialize","command","error"):extent=code
                elif name=="result":assert code==64;extent=64+word(raw,56)
                else:assert name=="value" and code==32;extent=32+word(raw,16)
                assert extent<=out.size,(name,code,extent,out.size)
                actual=raw[:extent]
                self.rows.append(dict(owner=name,input=support.pin(wire),return_word=code,
                    output=support.pin(actual),extent=extent,growth=growth))
                return code,actual
            raise AssertionError("pure HIA growth did not terminate")
        finally:out.close();work.close()

class Transcript:
    def __init__(self,pure,oracle,*,kind=1,target=b"user@native-host",seconds=17,nanos=987654321,
                 stdout=b'{"z":2,"a":[true,null,1.25]}',stderr=b"",exit_status=0,
                 image_size=256,payload_extra=0,preparation_error=None,capture_reason=None,
                 capture_errno=0,clock_failure=None):
        self.pure=pure;self.oracle=oracle;self.kind=kind;self.target=target;self.seconds=seconds;self.nanos=nanos
        self.stdout=stdout;self.stderr=stderr;self.exit_status=exit_status;self.preparation_error=preparation_error
        self.capture_reason=capture_reason;self.capture_errno=capture_errno;self.clock_failure=clock_failure
        self.profile=b"PJBNP001"+words(0,0,0)
        self.payload=b"HIAJOBQ1"+words(kind-1,0,0,16384,0,0,0,0,63 if kind==2 else 0)+b"p"*payload_extra
        self.image=(bytes(range(256))*((image_size+255)//256))[:image_size]
        self.header=b"HIAJEX01"+words(2,len(self.image),len(self.payload))+hashlib.sha256(self.image).hexdigest().encode()
        self.command=b"'/already-admitted/entry'";self.epoch=7
        self.prepared=b"PJNPR001"+words(0,len(self.command),96,len(self.payload),len(self.image),self.epoch,2)+self.command+self.header+self.payload
        if preparation_error is not None:self.prepared=b"PJNPR001"+words(1,0,0,len(preparation_error),0,0,0)+preparation_error
        self.environment=[b"PATH=/usr/bin:/bin",b"LC_ALL=C",b"RAW=\xff",b"DUP=1",b"DUP=2"]
        self.env=b"".join(words(len(item))+item+b"\0" for item in self.environment)
        self.request=b"PJONOQ01"+words(kind,len(target),len(self.profile),len(self.payload),0,0,0)+target+self.profile+self.payload
        self.clock_calls=0;self.prepare_calls=0;self.capture_calls=0;self.wire_compared=False
        self.deadline=oracle.invoke(b"PJTMRQ01"+words(seconds,nanos,15 if kind==1 else 10))
        assert self.deadline[:8]==b"PJTMRS01"
    def invoke(self,child,wire):
        if child==0:
            assert wire==b"PJONC001";self.clock_calls+=1
            return 40,b"PJONCT01"+words(int(self.clock_failure is not None),self.clock_failure or 0,self.seconds,self.nanos)
        if child==1:
            assert self.clock_calls==1
            assert wire==b"PJNPQ001"+words(0,len(self.profile),len(self.payload),0)+self.profile+self.payload
            self.prepare_calls+=1;return len(self.prepared),self.prepared
        if child==2:
            assert wire==b"PJONMQ01"+words(len(self.target),len(self.prepared),0)+self.target+self.prepared
            material=b"PJOMQ001"+words(len(self.target),len(self.prepared),len(self.env),len(self.environment),len(self.image),self.epoch,2)
            material+=self.target+self.prepared+self.env+self.image
            code,self.materialized=self.pure.invoke("materialize",material)
            expected=self.oracle.invoke(b"PJWIRQ01"+words(96,len(self.image),len(self.payload))+self.header+self.image+self.payload)
            start=64+len(self.target)+len(self.command)+len(self.env)
            assert self.materialized[start:]==expected
            self.wire_compared=True;return code,self.materialized
        if child==3:
            assert wire==self.materialized
            code,self.encoded=self.pure.invoke("command",wire);return code,self.encoded
        if child==4:
            assert self.clock_calls==1 and self.prepare_calls==1 and word(self.deadline,8)==0
            assert wire==b"PJODSQ01"+self.deadline[16:32]+words(len(self.encoded),0)+self.encoded
            self.capture_calls+=1
            if word(self.encoded,8)==1:
                return 128,b"HRSCAP01"+words(1,205,0,0,0,0,0)+bytes(64)
            if self.capture_reason is not None:
                return 128,b"HRSCAP01"+words(1,self.capture_reason,self.capture_errno,0,0,0,0)+bytes(64)
            raw=b"HRSCAP01"+words(0,0,0,self.exit_status,len(self.stdout),len(self.stderr),0)+bytes(64)+self.stdout+self.stderr
            return 128,raw
        assert child in (5,6,7)
        return self.pure.invoke({5:"result",6:"value",7:"error"}[child],wire)
    def expected(self):
        if self.clock_failure is not None:return FAULT,b""
        if word(self.deadline,8)==1:return 32,message(1,b"SSH deadline exceeds the monotonic clock range")
        if self.preparation_error is not None:return 32,message(1,self.preparation_error)
        if b"\0" in self.target:return 32,message(1,self.oracle.spawn_prefix+self.target)
        if self.capture_reason is not None:
            assert self.capture_reason==205
            return 32,message(1,self.oracle.spawn_prefix+self.target)
        request=b"PJRORQ01"+words(len(self.target),self.exit_status,len(self.stdout),len(self.stderr),0)+self.target+self.stdout+self.stderr
        return 32,self.oracle.invoke(request)

def qualify(runner,pure,oracle):
    rows=[];controls=[]
    def flow(label,**kwargs):
        t=Transcript(pure,oracle,**kwargs);actual=runner.drive(label,t,work_size=0)
        code,expected=t.expected()
        assert (actual["return_word"],actual["result_bytes"])==(code,expected),(label,actual["result_bytes"],expected)
        assert t.clock_calls==1 and t.prepare_calls<=1 and t.capture_calls<=1
        actual.update(clock_calls=t.clock_calls,prepare_calls=t.prepare_calls,capture_calls=t.capture_calls,
            same_absolute_deadline_before_prepare=True,original_wire_compared=t.wire_compared)
        rows.append(compact(actual));return actual
    valid=[b"null",b"true",b"[]",b'"scalar"',b'{"z":1,"a":2,"a":3}',b"18446744073709551615",
        b"-9223372036854775808",b"-0.0",b"5e-324",b"1.7976931348623157e308",b"0.100000000000000005",
        '{"路径":"行\\n末尾","slash":"/","escape":"\\u0000"}'.encode(),b"["*127+b"0"+b"]"*127,
        b'{"$serde_json::private::RawValue":"null"}',
        b'{"$serde_json::private::RawValue":"[1,2]"}',
        b'{"ordinary":0,"$serde_json::private::RawValue":"[1,2]"}',
        b'{"nested":{"$serde_json::private::RawValue":"false"}}']
    bad=[b"",b" ",b"{",b"{\"x\":}",b"[1,]",b"true false",b"01",b"1e999",b"NaN",
        b'"\xff"',b'"\\ud800"',b'"\\u000g"',b'{"\xe4\xb8\xad":1,\n "x": ]}',
        b"["*128+b"0"+b"]"*128,b"["*129+b"0"+b"]"*129,
        b'{"$serde_json::private::RawValue":"{"}',
        b'{"$serde_json::private::RawValue":"null","extra":1}']
    for index,value in enumerate(valid+bad):flow("original-json-"+str(index),kind=1+index%2,stdout=value)
    for index,(seconds,nanos) in enumerate(((0,0),((1<<32)-16,999999999),((1<<32)-1,1),
        ((1<<64)//1_000_000_000-16,999999999),((1<<64)//1_000_000_000,999999999),
        ((1<<63)-17,999999999),((1<<63)-16,0),((1<<63)-15,0),((1<<63)-11,0),((1<<63)-10,0))):
        for kind in (1,2):flow(f"original-deadline-{index}-{kind}",kind=kind,seconds=seconds,nanos=nanos)
    for index,(status,out,err) in enumerate(((1<<8,b" stdout\n",b"\tstderr\r\n"),(255<<8,b"\xff\xc0",b"\xfe"),
        (9,b"\xe3\x80\x80x\xc2\xa0",b"\xe2\x80\x83y\xe2\x80\xaf"),(11|128,b"",b""))):
        flow("original-exit-error-"+str(index),exit_status=status,stdout=out,stderr=err)
    flow("prepare-error-before-command",preparation_error=b"original native admission denied")
    flow("clock-failure-before-prepare",clock_failure=4)
    flow("owner-spawn-error-errno-zero",capture_reason=205)
    flow("nul-target-original-None-errno-boundary",target=b"before\0after")
    flow("image-and-control-grow-with-cached-delivery",image_size=4<<20,payload_extra=65536,stdout=b'"'+b"v"*65536+b'"')

    def rejected(label,target=None,transform=None,**kwargs):
        t=Transcript(pure,oracle)
        def mutate(child,code,raw):return transform(code,raw) if child==target else (code,raw)
        actual=runner.drive(label,t,mutate=mutate if transform else None,**kwargs)
        assert actual["return_word"]==INVALID,(label,hex(actual["return_word"]))
        controls.append(compact(actual))
    base=Transcript(pure,oracle).request
    for name,raw in (("short",base[:63]),("magic",b"BADMAGIC"+base[8:]),("trailing",base+b"x"),
        *(("field-"+str(at)+"-"+str(value),changed(base,at,value)) for at,value in
        ((8,0),(8,3),(8,(1<<32)+1),(16,(1<<64)-1),(24,31),(24,(1<<64)-1),
         (32,79),(32,(1<<64)-1),(40,1),(48,1),(56,1)))):
        rejected("request-"+name,wire=raw)
    for capacity in (0,8,31):
        actual=runner.drive("short-output-"+str(capacity),Transcript(pure,oracle),capacity=capacity)
        assert actual["return_word"]==SHORT and not actual["actions"];controls.append(compact(actual))
    modifications={0:((8,2),(16,4096),(16,1),(24,1<<63),(32,1_000_000_000)),
        1:((8,2),(16,(1<<64)-1),(24,95),(32,(1<<64)-1),(40,63),(40,4194305),(48,0),(56,1)),
        2:((8,0),(16,(1<<64)-1),(24,(1<<64)-1),(40,0),(48,1),(56,1)),
        3:((8,2),(16,63),(24,(1<<64)-1),(32,1),(40,1),(48,1),(56,1)),
        4:((8,2),(16,1),(24,1),(40,8388609),(48,(1<<64)-1),(64,1),(120,1)),
        5:((8,3),(16,1),(48,1),(56,(1<<64)-1)),6:((8,2),(16,(1<<64)-1),(24,1))}
    for child,items in modifications.items():
        for index,(at,value) in enumerate(items):
            rejected(f"child-{child}-field-{index}",target=child,
                transform=lambda code,raw,at=at,value=value:(code,changed(raw,at,value)))
    for child in range(7):
        for label,transform in (("high-return",lambda code,raw:(code+(1<<32),raw)),
            ("magic",lambda code,raw:(code,b"BADMAGIC"+raw[8:])),
            ("short-frame",lambda code,raw:(code,raw[:7])),
            ("error-with-bytes",lambda code,raw:(FAULT,raw))):
            rejected(f"child-{child}-"+label,target=child,transform=transform)
    for at,value in ((0,0),(8,0),(16,8),(24,2),(32,0),(40,0),(48,0),(56,0),(64,0),
        (72,(1<<32)+40),(72,CALL),(72,GROW),(72,WAIT),(72,DELIVERY),(80,1),(88,1),(96,(1<<64)-1),(104,1)):
        rejected("ack-"+str(at)+"-"+str(value),ack_mutation=lambda child,raw,at=at,value=value:changed(raw,at,value))
    for child in range(8):
        t=Transcript(pure,oracle,stdout=b"{")
        actual=runner.drive("cancel-child-"+str(child),t,
            mutate=lambda current,code,raw,child=child:(CANCELLED,b"") if current==child else (code,raw))
        assert actual["return_word"]==32 and actual["result_bytes"]==message(3,b"")
        assert actual["actions"][-1]["child"]==child
        controls.append(compact(actual))
    rejected("changed-kind-after-clock",change_input=lambda raw:changed(raw,8,2))
    rejected("unrequested-output-growth",unauthorized_output_growth=True)
    return rows,controls

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build"):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-native-operation-qualification.v1",status="FAIL");modules={}
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(name),name
        guard=support.Guard()
        for module in (sys.modules[__name__],support,original):
            path=Path(module.__file__);guard.capture(path)
            assert guard.capture(path)==guard.capture(args.runtime/(T+path.name))
        guard.capture(Path(sys.executable).resolve(strict=True))
        guard.capture(args.runtime/"native/serde_error_abi.md")
        closure=support.python_closure(args.runtime,[args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        builder=support.load(args.runtime/(T+"build_observation_native_operation.py"),"observation_native_operation_builder",guard)
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-native-operation-build.v1" and construction["status"]=="PASS"
        assert construction["all_inputs_terminal_reread"] and construction["author_regeneration_byte_exact"]
        assert set(construction["sources"])==builder.SOURCES and set(construction["components"])==set(builder.COMPONENTS)
        for name,row in construction["sources"].items():guard.capture(args.runtime/name,row)
        for name,row in construction["qualification_inputs"].items():guard.capture(Path(name),row)
        for name,row in construction["components"].items():assert row["source_path"]==builder.COMPONENTS[name]
        support.components(args.runtime,args.hepta,args.build,construction,guard)
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        readback=args.output/"complete-compiler-readback";readback.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,readback)
        guard.capture(readback/"COMPILER_ADMISSION.json")
        previous=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
        for field in ("source_identity","compiler","profile","source_inputs","cold_receipt","original_physical_phase_readback"):
            assert previous[field]==compiler.authority[field],field
        scope,selected=support.loader(args.runtime,guard);guard.recheck()
        modules=scope["load_images"](args.runtime,args.build)
        build=support.Build(args.output,guard);oracle=original.Oracle(args,guard,build)
        Runner,runner_proof=runner_type(args,guard)
        runner=Runner(args,guard,modules["operation"],scope);pure=Pure(modules,scope)
        rows,controls=qualify(runner,pure,oracle)
        for module in modules.values():module.close()
        modules={};oracle.recheck();compiler._recheck();build.recheck();guard.recheck()
        result.update(status="PASS",construction=support.pin(construction_raw),original=oracle.report,
            original_calls=oracle.calls,flows=rows,controls=controls,flow_count=len(rows),control_count=len(controls),
            operation_native_calls=runner.calls,pure_native_calls=pure.calls,pure_calls=pure.rows,
            selected_original_loader=selected,original_runner_inverse=runner_proof,commands=build.rows,
            tools=build.selections,python_import_sources=closure,
            actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            six_real_hia_images_executed=True,actual_original_rust_decode_wire_and_deadline_method=True,
            clock_prepare_view_capture_are_private_test_inputs=True,
            actual_monotonic_clock_or_installed_capability_or_ssh_actor_executed=False,
            complete_status_postprocessing_qualified=False,global_routes_registered=False,public_route_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc()
        if "guard" in locals():result["captured_inputs_before_failure"]=guard.identities()
        if "pure" in locals():result["completed_pure_calls_before_failure"]=pure.rows
        if "build" in locals():result["commands_before_failure"]=build.rows
        raise
    finally:
        for module in modules.values():module.close()
        support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",flows=len(rows),controls=len(controls),operation_calls=runner.calls,pure_calls=pure.calls)),flush=True)

if __name__=="__main__":main()

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real HIA request continuation with explicit private child transcripts."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import struct
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
INVALID,SHORT,FAULT,CANCELLED=0xffffffff,0xfffffffe,0xfffffff9,0xfffffff7
CALL,GROW,WAIT,DELIVERY=0xfffffff0,0xffffffd0,0xffffffdf,0xffffffcd
FIRST_ERROR=0xffff0000

def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def changed(raw,at,value):
    result=bytearray(raw);struct.pack_into("<Q",result,at,value);return bytes(result)
def public_request(kind,arguments):return b"PJOWQ001"+words(kind,len(arguments),0)+arguments
def message(magic,status,payload):return magic+words(status,0,len(payload))+payload
def reference(kind,extra=0,native=False):
    # Framing only. These deliberately private bytes are not installed record,
    # profile or route capabilities and are never passed to a real executor.
    fields=[b"p"*64,b"a"*256,b"r"*(512+extra),b"h"*64,b"n"*112 if native else b""]
    return b"PJOGR001"+words(0,kind,*map(len,fields))+b"".join(fields)

class Transcript:
    def __init__(self,kind=1,pool=0,arguments=b'{"host":"fixture","job_id":"job"}',
                 preflight=None,value=b'{"stdout":"opaque","audit_warning":"keep"}',
                 pretty=b'{\n  "audit_recorded": true,\n  "audit_warning": "keep"\n}'):
        self.kind=kind;self.pool=pool;self.arguments=arguments
        self.reference=reference(kind) if preflight is None else preflight
        self.value=value;self.pretty=pretty
        self.request=public_request(kind,arguments)
        self.answers={0:(24,b"PJOPC001"+words(pool,0)),1:(64,self.reference),
            2:(32,message(b"PJOOR001",0,value)),3:(32,message(b"HRCFGM01",0,pretty))}

    def invoke(self,child,wire):
        if child==0:assert wire==b"PJOPCQ01"
        elif child==1:assert wire==b"PJOGQ001"+words(self.kind,self.pool,len(self.arguments),0)+self.arguments
        elif child==2:assert wire==b"PJOOQ001"+words(self.kind,self.pool,len(self.reference),0)+self.reference
        else:
            assert child==3
            assert wire==b"PJOFSQ01"+words(self.kind,len(self.reference),len(self.value),0,0,0,0)+self.reference+self.value
        return self.answers[child]

class Runner:
    def __init__(self,args,guard,module,scope):
        self.args=args;self.guard=guard;self.module=module;self.scope=scope;self.calls=0
        self.root=args.output/"transcripts";self.root.mkdir()

    def save(self,root,name,raw):
        path=root/name;path.write_bytes(raw);self.guard.capture(path)
        return dict(path=str(path),identity=support.pin(raw))

    def call(self,wire,out,work):
        self.calls+=1
        return self.scope["native_call"](self.module,wire,out,work)

    def grow(self,old,size):
        assert size>old.size
        result=self.scope["Guarded"](size)
        if old.size:ctypes.memmove(result.address,old.address,old.size)
        old.close();return result

    def drive(self,label,transcript,*,mutate=None,wire=None,capacity=32,work_size=4096,
              ack_mutation=None,change_input=None,unauthorized_output_growth=False):
        root=self.root/label;root.mkdir()
        wire=transcript.request if wire is None else wire
        request=self.save(root,"request.bin",wire)
        out=self.scope["Guarded"](capacity);work=self.scope["Guarded"](work_size)
        delivery={};actions=[];growth=[];redeliveries=0;changed_once=False;acks=[]
        try:
            for _ in range(256):
                ctypes.memset(out.address,0xa5,out.size)
                code=self.call(wire,out,work)
                if code==GROW:
                    raw=out.read(out.size)
                    assert raw[:8]==b"HGRWS002" and word(raw,24)==0
                    assert raw[32:]==b"\xa5"*(out.size-32)
                    kind,size=word(raw,8),word(raw,16);growth.append([kind,size])
                    if kind==1:work=self.grow(work,size)
                    else:assert kind==2;out=self.grow(out,size)
                    continue
                if code!=CALL:
                    raw=out.read(out.size);extent=0
                    if code==32:
                        assert raw[:8]==b"PJOWR001" and word(raw,8)<=3 and word(raw,16)==0
                        extent=32+word(raw,24);assert extent<=out.size
                    else:assert code>=FIRST_ERROR
                    assert raw[extent:]==b"\xa5"*(out.size-extent),(label,hex(code))
                    output=self.save(root,"result.bin",raw[:extent])
                    if code==32:
                        before=work.read(work.size);ctypes.memset(out.address,0xa5,out.size)
                        again=self.call(wire,out,work)
                        assert again==INVALID and out.read(out.size)==b"\xa5"*out.size
                        assert work.read(work.size)==before
                    return dict(case=label,status="PASS",return_word=code,request=request,
                        output=output,result_bytes=raw[:extent],actions=actions,growth=growth,
                        redeliveries=redeliveries,acknowledgements=acks,
                        success_cannot_be_replayed=code==32)
                frame=work.read(112,256)
                assert frame[:8]==b"PJOWBA01" and frame[64:]==bytes(48)
                sequence,child,again,at,size,dst,cap=[word(frame,i) for i in range(8,64,8)]
                assert 0<=child<4 and again<=1
                assert at<=work.size and size<=work.size-at and dst<=work.size and cap<=work.size-dst
                child_input=work.read(size,at)
                if not again:
                    assert sequence==len(actions)+1 and sequence not in delivery
                    child_code,child_output=transcript.invoke(child,child_input)
                    if mutate is not None:child_code,child_output=mutate(child,child_code,child_output)
                    delivery[sequence]=(child,child_input,child_code,child_output)
                    actions.append(dict(sequence=sequence,child=child,
                        input=self.save(root,str(sequence)+"-input.bin",child_input),
                        output=self.save(root,str(sequence)+"-output.bin",child_output),return_word=child_code))
                else:
                    redeliveries+=1
                    previous,input_before,child_code,child_output=delivery[sequence]
                    assert previous==child and input_before==child_input
                if len(child_output)>cap:reply_code=DELIVERY;extent=len(child_output)
                else:
                    reply_code=child_code;extent=len(child_output)
                    if extent:ctypes.memmove(work.address+dst,child_output,extent)
                acknowledgement=bytearray(frame)
                for offset,value in ((64,sequence),(72,reply_code),(96,extent)):
                    struct.pack_into("<Q",acknowledgement,offset,value)
                if ack_mutation is not None:acknowledgement=ack_mutation(child,bytes(acknowledgement))
                acks.append(list(struct.unpack("<14Q",acknowledgement)))
                ctypes.memmove(work.address+256,bytes(acknowledgement),112)
                if change_input is not None and not changed_once:
                    wire=change_input(wire);self.save(root,"changed-request.bin",wire);changed_once=True
                if unauthorized_output_growth and not changed_once:
                    out=self.grow(out,out.size+1);changed_once=True
            raise AssertionError("HIA observation continuation did not terminate")
        finally:out.close();work.close()

def compact(row):
    return {name:value for name,value in row.items() if name!="result_bytes"}

def qualification(runner):
    flows=[];controls=[]
    def expect(label,t,verdict=0,payload=None,children=(0,1,2,3),**kwargs):
        actual=runner.drive(label,t,**kwargs)
        payload=t.pretty if payload is None else payload
        assert actual["return_word"]==32 and actual["result_bytes"]==message(b"PJOWR001",verdict,payload),label
        assert [a["child"] for a in actual["actions"]]==list(children),label
        flows.append(compact(actual));return actual
    for kind in (1,2):
        for pool in (0,1):
            t=Transcript(kind,pool,preflight=reference(kind,native=kind==1))
            expect(f"ordered-kind-{kind}-pool-{pool}",t,work_size=0)
    t=Transcript(2,1,arguments=b'{"x":"'+b"a"*65536+b'"}',preflight=reference(2,32768,True),
        value=b'"'+b"v"*65536+b'"',pretty=b'"'+b"p"*131072+b'"')
    actual=expect("all-owned-regions-grow-with-cached-delivery",t)
    assert actual["redeliveries"]>=3 and any(x[0]==2 for x in actual["growth"])
    for index,value in enumerate((b"null",b"[]",b'"scalar"',b"false",b"18446744073709551615")):
        expect("canonical-non-object-reaches-original-finish-"+str(index),Transcript(value=value))
    for verdict in (1,2):
        text=b"original failure text with UTF-8: "+"不存在".encode()
        error=b"PJOGR001"+words(verdict,1,len(text),0,0,0,0)+text
        expect("preflight-error-skips-execution-and-audit-"+str(verdict),Transcript(preflight=error),
            verdict,text,(0,1))
    for verdict in (1,2,3):
        text=b"" if verdict==3 else b"original observation failure"
        t=Transcript();t.answers[2]=(32,message(b"PJOOR001",verdict,text))
        expect("execution-error-skips-audit-"+str(verdict),t,verdict,text,(0,1,2))
    for child in range(4):
        t=Transcript();t.answers[child]=(FAULT,b"")
        actual=runner.drive("child-fault-"+str(child),t)
        assert actual["return_word"]==FAULT and [a["child"] for a in actual["actions"]]==list(range(child+1))
        flows.append(compact(actual))

    def rejected(label,*,target=None,transform=None,**kwargs):
        def mutation(child,code,raw):return transform(code,raw) if child==target else (code,raw)
        actual=runner.drive(label,Transcript(),mutate=mutation if transform else None,**kwargs)
        assert actual["return_word"]==INVALID,(label,actual["return_word"])
        if target is not None:assert [a["child"] for a in actual["actions"]]==list(range(target+1))
        controls.append(compact(actual))
    wire=Transcript().request
    for label,raw in (("request-truncated",wire[:31]),("request-magic",b"BADMAGIC"+wire[8:]),
        ("request-kind-zero",changed(wire,8,0)),("request-kind-three",changed(wire,8,3)),
        ("request-kind-high-u64",changed(wire,8,(1<<32)+1)),("request-size-high-u64",changed(wire,16,(1<<64)-1)),
        ("request-reserved",changed(wire,24,1)),("request-trailing",wire+b"x")):
        rejected(label,wire=raw)
    for capacity in (0,8,31):
        actual=runner.drive("short-output-"+str(capacity),Transcript(),capacity=capacity)
        assert actual["return_word"]==SHORT and not actual["actions"]
        controls.append(compact(actual))
    for size in (1,4095):expect("initial-work-grow-"+str(size),Transcript(),work_size=size)
    for label,transform in (
        ("capability-code",lambda code,raw:(32,raw)),
        ("capability-short",lambda code,raw:(24,raw[:-1])),
        ("capability-magic",lambda code,raw:(code,b"BADMAGIC"+raw[8:])),
        ("capability-pool",lambda code,raw:(code,changed(raw,8,2))),
        ("capability-pool-high-u64",lambda code,raw:(code,changed(raw,8,(1<<32)+1))),
        ("capability-reserved",lambda code,raw:(code,changed(raw,16,1)))):
        rejected(label,target=0,transform=transform)
    for label,offset,value in (("preflight-kind",16,2),("preflight-verdict",8,3),
        *(("preflight-field-overflow-"+str(n),n,(1<<64)-1) for n in (24,32,40,48,56))):
        rejected(label,target=1,transform=lambda code,raw,offset=offset,value=value:(code,changed(raw,offset,value)))
    for label,transform in (
        ("preflight-code",lambda code,raw:(32,raw)),
        ("preflight-header-short",lambda code,raw:(code,raw[:63])),
        ("preflight-magic",lambda code,raw:(code,b"BADMAGIC"+raw[8:])),
        ("preflight-sum-trailing",lambda code,raw:(code,raw+b"x")),
        ("preflight-error-with-record",lambda code,raw:(code,b"PJOGR001"+words(1,1,1,0,1,0,0)+b"xy")),
        ("preflight-short-native-span",lambda code,raw:(code,changed(raw,56,1)+b"x")),
        ("preflight-empty-error",lambda code,raw:(code,b"PJOGR001"+words(1,1,0,0,0,0,0)))):
        rejected(label,target=1,transform=transform)
    for field,minimum in ((24,64),(32,256),(40,512),(48,64)):
        def small(code,raw,field=field,minimum=minimum):
            # Preserve total length while crossing one required span boundary.
            other=56
            updated=changed(raw,field,minimum-1);updated=changed(updated,other,1)
            return code,updated
        rejected("preflight-short-span-"+str(field),target=1,transform=small)
    for child,prefix in ((2,"execution"),(3,"finish")):
        for label,transform in (
            ("code",lambda code,raw:(len(raw),raw)),
            ("magic",lambda code,raw:(code,b"BADMAGIC"+raw[8:])),
            ("short",lambda code,raw:(code,raw[:31])),
            ("reserved",lambda code,raw:(code,changed(raw,16,1))),
            ("length-high-u64",lambda code,raw:(code,changed(raw,24,(1<<64)-1))),
            ("empty-success",lambda code,raw:(code,raw[:8]+words(0,0,0)))):
            rejected(prefix+"-"+label,target=child,transform=transform)
    rejected("execution-unknown-status",target=2,transform=lambda code,raw:(code,changed(raw,8,4)))
    rejected("execution-cancellation-with-bytes",target=2,transform=lambda code,raw:(code,changed(raw,8,3)))
    rejected("finish-nonzero-status",target=3,transform=lambda code,raw:(code,changed(raw,8,1)))
    for label,offset,value in (("magic",0,0),("sequence",8,0),("child",16,4),
        ("retry",24,2),("input",32,0),("input-length",40,0),("output",48,0),
        ("capacity",56,0),("completed-sequence",64,0),("reserved80",80,1),
        ("reserved88",88,1),("reserved104",104,1),("extent",96,(1<<64)-1),
        ("high-u64-code",72,(1<<32)+24),("invalid-call-code",72,CALL),
        ("invalid-grow-code",72,GROW),("invalid-wait-code",72,WAIT)):
        rejected("ack-"+label,target=0,ack_mutation=lambda child,raw,offset=offset,value=value:changed(raw,offset,value))
    rejected("delivery-without-larger-completed-result",target=0,
        ack_mutation=lambda child,raw:changed(raw,72,DELIVERY))
    rejected("error-with-output-prefix",target=0,transform=lambda code,raw:(FAULT,raw))
    rejected("continued-input-kind-changed",change_input=lambda raw:changed(raw,8,2))
    rejected("continued-input-length-changed",change_input=lambda raw:raw+bytes(1))
    rejected("unrequested-output-growth",unauthorized_output_growth=True)
    return flows,controls

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build"):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-body-qualification.v1",status="FAIL");modules={}
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(name),name
        guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
        assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
        guard.capture(Path(sys.executable).resolve(strict=True))
        closure=support.python_closure(args.runtime,[args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        builder=support.load(args.runtime/(T+"build_observation_body.py"),"observation_body_builder",guard)
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-body-build.v1" and construction["status"]=="PASS"
        assert construction["all_inputs_terminal_reread"] and construction["author_regeneration_byte_exact"]
        assert set(construction["sources"])==builder.SOURCES and set(construction["components"])=={"body"}
        for name,row in construction["sources"].items():guard.capture(args.runtime/name,row)
        for name,row in construction["qualification_inputs"].items():guard.capture(Path(name),row)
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
        runner=Runner(args,guard,modules["body"],scope)
        flows,controls=qualification(runner)
        for module in modules.values():module.close()
        modules={};compiler._recheck();guard.recheck()
        result.update(status="PASS",construction=support.pin(construction_raw),flows=flows,controls=controls,
            flow_count=len(flows),control_count=len(controls),actual_native_calls=runner.calls,
            selected_original_loader=selected,python_import_sources=closure,
            actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            actual_hia_body_executed=True,private_child_transcripts=True,
            real_installed_capability_preflight_executor_finish_executed=False,
            actual_retained_audit_or_transport_executed=False,original_rust_public_methods_executed=False,
            global_routes_registered=False,public_route_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        for module in modules.values():module.close()
        support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status=result["status"],flows=len(flows),controls=len(controls),calls=runner.calls)),flush=True)

if __name__=="__main__":main()

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify actual HIA dispatch and its carrier with explicit private route endpoints.

The unchanged record HIA supplies the key projection. These are framing,
dispatch, delivery and ownership controls; no endpoint here claims actual
SSH, installed pool, full status, legacy Python or a registered public route.
"""
import argparse
import ast
import ctypes
import json
from pathlib import Path
import shlex
import struct
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T
U64=ctypes.c_uint64;U32=ctypes.c_uint32;PTR=ctypes.c_void_p
INVALID,SHORT,FAULT,CANCELLED=0xffffffff,0xfffffffe,0xfffffff9,0xfffffff7
CALL,GROW,WAIT,DELIVERY,FIRST_ERROR=0xfffffff0,0xffffffd0,0xffffffdf,0xffffffcd,0xffff0000
ORIGINAL_RUNNER={"bytes":19039,"sha256":"f19a91eb8e40be405d5d901a896302f30aea4f8ba6dd5ef5013eb8bee49fe7fe"}
FILES=[P+n for n in ("observation_execution_native_projection.py","observation_execution_native_bridge.S",
    "observation_execution_native_bridge.h","observation_body_native_bridge.S")]+[T+n for n in (
    "observation_execution_native_test.c","qualify_observation_execution.py","build_observation_execution.py",
    "preflight_native_support.py","qualify_observation_body.py")]

def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def changed(raw,at,value):
    out=bytearray(raw);struct.pack_into("<Q",out,at,value);return bytes(out)
def message(verdict,payload):return b"PJOOR001"+words(verdict,0,len(payload))+payload
def compact(row):return {k:v for k,v in row.items() if k!="result_bytes"}

def original_runner(runtime,guard):
    path=runtime/(T+"qualify_observation_body.py");raw=guard.capture(path,ORIGINAL_RUNNER)
    part=support.selected(raw,"Runner",ast.ClassDef);text=part.decode();before=text;changes=[]
    for old,new in (("class Runner:","class ExecutionRunner:"),("b\"PJOWR001\"","b\"PJOOR001\""),
                    ("b\"PJOWBA01\"","b\"PJOXOA01\""),("0<=child<4","0<=child<8")):
        assert text.count(old)==1,(old,text.count(old));text=text.replace(old,new);changes.append([old,new])
    inverse=text
    for old,new in reversed(changes):
        assert inverse.count(new)==1;inverse=inverse.replace(new,old)
    assert inverse==before
    scope=dict(__name__="execution_exact_selected_runner",ctypes=ctypes,struct=struct,support=support,word=word,GROW=GROW,CALL=CALL,
        DELIVERY=DELIVERY,INVALID=INVALID,FIRST_ERROR=FIRST_ERROR)
    exec(compile(text,str(path),"exec"),scope)
    return scope["ExecutionRunner"],dict(original=ORIGINAL_RUNNER,selected=support.pin(part),
        derived=support.pin(text.encode()),transforms=changes,whole_original_runner_inverse_exact=True)

class Records:
    def __init__(self,args,guard,module,scope):
        self.guard=guard;self.module=module;self.scope=scope;self.rows=[]
        self.root=args.output/"actual-record-projection";self.root.mkdir()
    def make(self,key,system=False,extra=0,omit=False):
        value=dict(id="job",host="fixture",ssh_target="fixture-target",unit="fixture-unit",
            remote_job_dir="/srv/fixture/jobs/job",executable="echo",args=[],cwd=None,env_keys=[],
            created_unix_ms=1,idempotency_key=key,request_fingerprint=1,request_digest="0"*64,
            system_jobctl=system,launch_error="x"*extra)
        if omit:del value["idempotency_key"]
        raw=json.dumps(value,ensure_ascii=True,separators=(",",":")).encode()
        request=b"PJRCQ001"+words(1,3,len(raw),0,0,0,0)+b"job"+raw
        out=self.scope["Guarded"](512);work=self.scope["Guarded"](0);growth=[]
        try:
            for _ in range(12):
                code=self.scope["native_call"](self.module,request,out,work)
                assert code==512,hex(code)
                header=out.read(512);assert header[:8]==b"PJRCR001"
                status=word(header,8)
                if status in (2,3):
                    needed=word(header,64);growth.append([status,needed]);old=work if status==2 else out
                    assert needed>old.size
                    new=self.scope["Guarded"](needed)
                    if old.size:ctypes.memmove(new.address,old.address,old.size)
                    old.close()
                    if status==2:work=new
                    else:out=new
                    continue
                assert status==0,(value,header.hex())
                size=512+word(header,56);assert size<=out.size;result=out.read(size)
                begin,n=word(result,288),word(result,296)
                expected=(key or "").encode()
                assert begin>=512 and begin<=size and n<=size-begin and result[begin:begin+n]==expected
                root=self.root/str(len(self.rows));root.mkdir()
                for name,data in (("input.json",raw),("request.bin",request),("projection.bin",result)):
                    path=root/name;path.write_bytes(data);self.guard.capture(path)
                self.rows.append(dict(input=support.pin(raw),projection=support.pin(result),growth=growth,
                    key=support.pin(expected),offset_word=288,length_word=296,actual_record_image=True))
                return result,value
            raise AssertionError("record projection did not terminate")
        finally:out.close();work.close()

class Transcript:
    def __init__(self,record,value,kind=1,pool=0,tag=3,*,answer=None,target=None):
        self.kind=kind;self.pool=pool;self.tag=tag
        host=value["host"].encode();job=value["id"].encode();root=b"/srv/fixture";
        target=value["ssh_target"].encode() if target is None else target
        strings=[value[n].encode() for n in ("remote_job_dir","id","unit","request_digest")]
        payload=b"HIAJOBQ1"+words(kind-1,11 if kind==1 else 0,17 if kind==1 else 0,
            123 if kind==1 else 16384,*map(len,strings),0 if kind==1 else 63)+b"".join(strings)
        seconds=20 if tag==4 else 15 if kind==1 else 10
        plan=b"PJBOR001"+words(0,tag,len(payload) if tag==3 else 0,0,seconds,0,0)+(payload if tag==3 else b"")
        params=bytearray(256);params[:8]=b"PJOPR001"
        for at,n in ((16,kind),(24,1),(32,11),(40,17),(48,123),(56,len(host)),(64,len(job)),(88,1),(96,123)):
            struct.pack_into("<Q",params,at,n)
        params=bytes(params)+host+job
        profile=b"PJBOP001"+words(0,int(tag==3),pool,len(host),len(target),len(root),1)+host+target+root
        native=b"PJBNP001"+words(2,1,0)+bytes(80) if tag==3 else b""
        fields=[plan,params,record,profile,native]
        reference=b"PJOGR001"+words(0,kind,*map(len,fields))+b"".join(fields)
        self.request=b"PJOOQ001"+words(kind,pool,len(reference),0)+reference
        self.offsets=[];at=104
        for f in fields:self.offsets.append(at);at+=len(f)
        self.route=(kind-1)+(2 if pool else 4 if tag==4 else 6 if tag==5 else 0)
        operation=b"PJONOQ01"+words(kind,len(target),len(native),len(payload),0,0,0)+target+native+payload
        key=(value.get("idempotency_key") or "").encode()
        self.child_input=(operation if kind==1 else b"PJSTQ001"+words(0,len(key),len(operation),0,0)+key+operation) if self.route<2 else self.request
        self.answer=(32,message(0,b'{"stdout":"opaque","audit_warning":"preserved"}')) if answer is None else answer
    def invoke(self,child,wire):
        assert child==self.route,(child,self.route)
        assert wire==self.child_input,(child,support.pin(wire),support.pin(self.child_input))
        return self.answer

class View(ctypes.Structure):_fields_=[("bytes",PTR),("count",U64),("code",U64)]
class Fixture(ctypes.Structure):
    _fields_=[(n,U64) for n in ("input","input_bytes","output","output_bytes","code","waits",
        "start_error","drop_error","reset_error","view_mode")]

def library(path):
    lib=ctypes.CDLL(str(path))
    methods={"execution_test_configure":(ctypes.c_int,[PTR,U64,U64]),"execution_api_new":(PTR,[PTR]),
        "execution_api_start":(U32,[PTR,PTR,U64]),"execution_api_poll":(U32,[PTR,PTR]),
        "execution_api_result":(U32,[PTR,PTR,U64,PTR]),"execution_api_trace":(U32,[PTR,PTR]),
        "execution_api_drop":(U32,[PTR]),"execution_api_reset":(U32,[PTR]),"execution_api_free":(U32,[PTR]),
        "execution_test_pending":(None,[U32,U64]),"execution_test_errors":(None,[U32,U64,U64]),
        "execution_test_stats":(PTR,[U32]),"execution_test_input":(PTR,[U32,PTR]),
        "execution_test_root_calls":(U64,[]),"execution_test_bad_new":(PTR,[U32]),
        "execution_test_corrupt_pending":(None,[PTR,U64,U64])}
    for name,(ret,args) in methods.items():
        fn=getattr(lib,name);fn.restype=ret;fn.argtypes=args
    return lib

class Carrier:
    def __init__(self,args,guard,module,scope,lib,runner):
        self.args=args;self.guard=guard;self.module=module;self.scope=scope;self.lib=library(lib)
        self.runner=runner;self.rows=[];self.polls=0
    def stats(self):return [list(struct.unpack("<8Q",ctypes.string_at(self.lib.execution_test_stats(i),64))) for i in range(8)]
    def setup(self,label,t,*,wire=None,override=None,missing=0,mode=0):
        expected=self.runner.drive(label+"-raw",t,wire=wire);buffers=[];rows=[]
        for i in range(8):
            inp=t.child_input if i==t.route else b"";out=t.answer[1] if i==t.route else b""
            ib=ctypes.create_string_buffer(inp);ob=ctypes.create_string_buffer(out);buffers.extend((ib,ob))
            row=dict(input=ctypes.addressof(ib),input_bytes=len(inp),output=ctypes.addressof(ob),output_bytes=len(out),
                code=t.answer[0] if i==t.route else FAULT,waits=2,start_error=0,drop_error=0,reset_error=0,view_mode=0)
            if i==t.route:row.update(override or {})
            rows.append(Fixture(**row))
        f=(Fixture*8)(*rows);assert self.lib.execution_test_configure(f,mode,missing)==0
        p=self.lib.execution_api_new(self.module._address);assert p
        raw=t.request if wire is None else wire;buf=ctypes.create_string_buffer(raw)
        assert self.lib.execution_api_start(p,buf,len(raw))==0
        return p,(buffers,f,buf),expected
    def close(self,p):
        for i in range(8):self.lib.execution_test_errors(i,0,0);self.lib.execution_test_pending(i,0)
        if self.lib.execution_api_reset(p)!=0:
            assert self.lib.execution_api_drop(p)==0
            assert self.lib.execution_api_reset(p)==0
        assert self.lib.execution_api_free(p)==0
        assert all(row[4]==0 for row in self.stats())
    def poll(self,p):
        v=View();code=self.lib.execution_api_poll(p,ctypes.byref(v));self.polls+=1
        if code==WAIT:assert not v.bytes and not v.count and not v.code
        return code,v,ctypes.string_at(v.bytes,v.count) if v.count else b""
    def drive(self,label,t,wire=None):
        p,keep,expected=self.setup(label,t,wire=wire);codes=[]
        try:
            assert self.lib.execution_api_start(p,keep[2],len(t.request if wire is None else wire))==INVALID
            for _ in range(8):
                before=self.stats();calls=self.lib.execution_test_root_calls();code,v,raw=self.poll(p);codes.append(code)
                assert all(row[0]<=1 and not row[6] for row in self.stats())
                if code!=WAIT:break
                assert self.stats()[t.route][4]==1
                if before[t.route][4]==1:assert calls==self.lib.execution_test_root_calls()
                assert self.lib.execution_api_reset(p)==INVALID
            else:raise AssertionError("execution child did not settle")
            assert (code,v.code,raw)==(expected["return_word"],expected["return_word"],expected["result_bytes"]),(label,code,expected)
            before=self.stats();calls=self.lib.execution_test_root_calls();again=self.poll(p)
            assert again[0]==code and again[2]==raw and self.stats()==before and self.lib.execution_test_root_calls()==calls
            with self.scope["Guarded"](max(1,len(raw))) as out:
                used=U64(123);ctypes.memset(out.address,0xa5,out.size)
                if raw:
                    assert self.lib.execution_api_result(p,out.address,len(raw)-1,ctypes.byref(used))==SHORT and used.value==0
                    assert out.read(out.size)==b"\xa5"*out.size
                assert self.lib.execution_api_result(p,out.address,out.size,ctypes.byref(used))==code
                assert used.value==len(raw) and out.read(used.value)==raw
            for i,row in enumerate(self.stats()):
                if expected["actions"] and i==t.route:
                    assert row[:4]==[1,3,0,1] and row[4:7]==[0,0,0]
                    n=U64();at=self.lib.execution_test_input(i,ctypes.byref(n))
                    assert ctypes.string_at(at,n.value)==t.child_input
                else:assert row==[0]*8,(label,i,row)
            result=dict(case=label,route=t.route,return_word=code,result=support.pin(raw),poll_codes=codes,
                child_counts=self.stats(),same_child_retained=True,short_prefix_unchanged=True)
            self.rows.append(result);return result
        finally:self.close(p)

def qualification(runner,carrier,records):
    flows=[];controls=[];ts=[]
    for tag in (3,4,5):
        record,value=records.make("hia:fixture-key",system=tag==4)
        for kind in (1,2):
            for pool in (0,1):
                t=Transcript(record,value,kind,pool,tag);ts.append(t)
                rows=carrier.drive(f"route-{tag}-{kind}-{pool}",t)
                assert rows["return_word"]==32;flows.append(rows)
    for i,key in enumerate((None,"","quote\" slash\\ newline\n","键😀\u0000suffix","k"*65536)):
        record,value=records.make(key);t=Transcript(record,value,2)
        flows.append(carrier.drive("actual-key-"+str(i),t))
    record,value=records.make(None,omit=True);flows.append(carrier.drive("omitted-key",Transcript(record,value,2)))
    record,value=records.make("large",extra=65536);t=Transcript(record,value,2,answer=(32,message(0,b'"'+b"v"*131072+b'"')))
    flows.append(carrier.drive("large-input-delivery-output-growth",t))
    t=ts[0]
    for verdict in (0,1,2,3):
        payload=b"" if verdict==3 else b"null" if verdict==0 else b"original error bytes"
        q=Transcript(records.make("result")[0],dict(value,idempotency_key="result"),answer=(32,message(verdict,payload)))
        flows.append(carrier.drive("result-status-"+str(verdict),q))
    for code in (INVALID,FAULT,CANCELLED):
        q=Transcript(records.make("error")[0],dict(value,idempotency_key="error"),answer=(code,b""))
        flows.append(carrier.drive("native-error-"+str(code),q))
    def rejected(label,wire=None,**kwargs):
        row=runner.drive(label,t,wire=wire,**kwargs);assert row["return_word"]==INVALID,(label,row)
        controls.append(compact(row))
    request=t.request;plan,params,record,profile,native=t.offsets
    invalid=[("short",request[:39]),("magic",b"BADMAGIC"+request[8:]),("trailing",request+b"x")]
    fields=((8,0),(8,3),(8,(1<<32)+1),(16,2),(16,1<<32),(24,(1<<64)-1),(32,1),
        (48,1),(56,2),(64,(1<<64)-1),(plan,0),(plan+8,1),(plan+16,2),(plan+16,6),
        (plan+24,0),(plan+32,1),(plan+40,16),(plan+48,1),(plan+56,1),
        (params,0),(params+8,1),(params+16,2),(params+24,0),(params+24,2),
        (params+56,(1<<64)-1),(params+64,0),(record,0),(record+8,1),(record+16,2),
        (record+56,0),(record+288,0),(record+296,(1<<64)-1),(profile,0),(profile+8,2),
        (profile+16,2),(profile+24,1),(profile+32,(1<<64)-1),(profile+40,(1<<64)-1),
        (profile+48,0),(profile+56,0),(native,0),(native+8,1),(native+24,1),
        (plan+64,0),(plan+72,1))
    invalid.extend(("word-"+str(i),changed(request,at,n)) for i,(at,n) in enumerate(fields))
    for label,wire in invalid:rejected("request-"+label,wire)
    for at,n in ((0,0),(8,2),(16,7),(24,2),(32,0),(40,(1<<64)-1),(48,0),(56,0),
                 (64,2),(72,(1<<32)+32),(80,1),(88,1),(96,(1<<64)-1),(104,1)):
        rejected("ack-"+str(at),ack_mutation=lambda child,raw,at=at,n=n:changed(raw,at,n))
    for i,(code,raw) in enumerate(((32,b"BADMAGIC"+t.answer[1][8:]),(32,changed(t.answer[1],8,4)),
        (32,changed(t.answer[1],8,3)),(32,changed(t.answer[1],16,1)),(32,changed(t.answer[1],24,0)),
        (31,t.answer[1]),(WAIT,b""),(CALL,b""),(GROW,b""),(FAULT,b"x"))):
        rejected("child-invalid-"+str(i),mutate=lambda child,c,b,code=code,raw=raw:(code,raw))
    rejected("unauthorized-output-growth",unauthorized_output_growth=True)
    for row in controls[:len(invalid)]:
        wire=Path(row["request"]["path"]).read_bytes();carrier.drive("carrier-"+row["case"],t,wire=wire)
    return flows,controls,ts

def carrier_controls(c,ts):
    rows=[];lib=c.lib
    for field in range(42):assert not lib.execution_test_bad_new(field);rows.append(dict(case="partial-binding-"+str(field)))
    unique={t.route:t for t in ts}
    assert set(unique)==set(range(8))
    for route,t in sorted(unique.items()):
        p,keep,expect=c.setup("cancel-"+str(route),t,override={"waits":100})
        try:
            assert c.poll(p)[0]==WAIT;before=c.stats();assert lib.execution_api_drop(p)==0
            code,v,raw=c.poll(p);assert code==CANCELLED and not raw
            after=c.stats();assert after[route][0]==1 and after[route][2:5]==[1,1,0]
            assert all(after[i]==before[i] for i in range(8) if i!=route)
            rows.append(dict(case="cancel-route-"+str(route),counts=after))
        finally:c.close(p)
        p,keep,expect=c.setup("missing-"+str(route),t,missing=1<<route)
        try:
            assert c.poll(p)[0]==INVALID and c.stats()==[[0]*8 for _ in range(8)]
            rows.append(dict(case="missing-route-"+str(route),no_fallback=True))
        finally:c.close(p)
    t=ts[0]
    for label,override,expected in (("high-view-code",{"waits":0,"view_mode":2},INVALID),
        ("nonempty-wait-view",{"waits":1,"view_mode":1},INVALID),
        ("start-fault",{"start_error":FAULT},FAULT),("start-nonerror-code",{"start_error":2},INVALID)):
        p,keep,expect=c.setup(label,t,override=override)
        try:
            assert c.poll(p)[0]==expected;rows.append(dict(case=label,counts=c.stats()))
        finally:c.close(p)
    p,keep,expect=c.setup("full-u64-parent",t,mode=1)
    try:assert c.poll(p)[0]==INVALID and c.stats()==[[0]*8 for _ in range(8)];rows.append(dict(case="full-u64-parent"))
    finally:c.close(p)
    p,keep,expect=c.setup("drop-retry",t,override={"waits":100,"drop_error":FAULT})
    try:
        assert c.poll(p)[0]==WAIT and lib.execution_api_drop(p)==FAULT and c.stats()[t.route][4]==1
        lib.execution_test_errors(t.route,0,0);assert lib.execution_api_drop(p)==0
        assert c.stats()[t.route][0]==1 and c.stats()[t.route][2:5]==[2,1,0]
        rows.append(dict(case="drop-retry",counts=c.stats()))
    finally:c.close(p)
    p,keep,expect=c.setup("reset-retry",t,override={"waits":0,"reset_error":FAULT})
    try:
        assert c.poll(p)[0]==FAULT and c.stats()[t.route][4]==2 and lib.execution_api_reset(p)==FAULT
        lib.execution_test_errors(t.route,0,0);assert lib.execution_api_reset(p)==0
        assert c.stats()[t.route][0]==1;rows.append(dict(case="reset-retry",counts=c.stats()))
    finally:c.close(p)
    for at,n in ((8,99),(16,7),(24,1),(40,(1<<64)-1),(104,1)):
        p,keep,expect=c.setup("pending-frame-"+str(at),t,override={"waits":100})
        try:
            assert c.poll(p)[0]==WAIT;before=c.stats();calls=lib.execution_test_root_calls()
            lib.execution_test_corrupt_pending(p,at,n);assert c.poll(p)[0]==INVALID
            assert c.stats()==before and calls==lib.execution_test_root_calls()
            assert lib.execution_api_drop(p)==0;rows.append(dict(case="pending-frame-"+str(at),no_repoll=True))
        finally:c.close(p)
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","hepta","cold","build"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir();guard=support.Guard();modules={}
    result=dict(schema="hepta.runtime.observation-execution-qualification.v1",status="FAIL")
    try:
        guard.capture(Path(__file__));guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__))==guard.capture(a.runtime/(T+Path(__file__).name))
        assert guard.capture(Path(support.__file__))==guard.capture(a.runtime/(T+"preflight_native_support.py"))
        sources={n:guard.capture(a.runtime/n) for n in FILES}
        closure=support.python_closure(a.runtime,[a.runtime/(T+"qualify_observation_execution.py"),
            a.runtime/(T+"build_observation_execution.py"),a.runtime/"scripts/public_hia_service_compiler.py"],guard)
        construction_raw=guard.capture(a.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-execution-build.v1" and construction["status"]=="PASS"
        assert set(construction["components"])=={"execution","record"}
        builder=support.load(a.runtime/(T+"build_observation_execution.py"),"execution_exact_builder",guard)
        assert set(construction["sources"])==builder.SOURCES
        for n,pin in construction["sources"].items():guard.capture(a.runtime/n,pin)
        support.components(a.runtime,a.hepta,a.build,construction,guard)
        sys.path.insert(0,str(a.runtime/"scripts"));from public_hia_service_compiler import CurrentServiceCompiler
        readback=a.output/"compiler-readback";readback.mkdir()
        compiler=CurrentServiceCompiler(a.runtime,a.hepta,a.cold,readback)
        guard.capture(readback/"COMPILER_ADMISSION.json")
        previous=json.loads(guard.capture(a.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
        for field in ("source_identity","compiler","profile","source_inputs","cold_receipt","original_physical_phase_readback"):
            assert previous[field]==compiler.authority[field],field
        projection=support.load(a.runtime/(P+"observation_execution_native_projection.py"),"execution_projection",guard)
        assembly,proof=projection.derive(sources[P+"observation_body_native_bridge.S"])
        assert assembly==sources[P+"observation_execution_native_bridge.S"]
        support.write(a.output/"PROJECTION.json",proof);guard.capture(a.output/"PROJECTION.json")
        build=support.Build(a.output,guard);test=a.runtime/(T+"observation_execution_native_test.c")
        headers=build.run("actual-headers",[build.tools["cc"],"-std=c11","-I",a.runtime/P,"-M",test])
        paths=shlex.split(headers.decode().replace("\\\n"," ").split(":",1)[1]);assert paths
        for path in paths:guard.capture(Path(path).resolve(strict=True))
        lib=a.output/"execution-native.so"
        build.run("compile",[build.tools["cc"],"-std=c11","-O2","-shared","-fPIC","-Wall","-Wextra","-Werror",
            "-Wl,-z,noexecstack","-I",a.runtime/P,a.runtime/(P+"observation_execution_native_bridge.S"),test,"-o",lib],120)
        guard.capture(lib);symbols=build.run("symbols",[build.tools["nm"],"-D",lib]);assert b"execution_api_poll" in symbols
        scope,selected=support.loader(a.runtime,guard);guard.recheck();modules=scope["load_images"](a.runtime,a.build)
        Runner,runner_proof=original_runner(a.runtime,guard);runner=Runner(a,guard,modules["execution"],scope)
        records=Records(a,guard,modules["record"],scope);carrier=Carrier(a,guard,modules["execution"],scope,lib,runner)
        flows,controls,ts=qualification(runner,carrier,records);mechanical=carrier_controls(carrier,ts)
        for module in modules.values():module.close()
        modules={};compiler._recheck();build.recheck();guard.recheck()
        result.update(status="PASS",sources={n:support.pin(v) for n,v in sources.items()},projection=proof,
            construction=support.pin(construction_raw),raw_runner_projection=runner_proof,
            flows=flows,flow_count=len(flows),hia_controls=controls,hia_control_count=len(controls),
            carrier_flows=carrier.rows,carrier_flow_count=len(carrier.rows),carrier_controls=mechanical,
            carrier_control_count=len(mechanical),actual_record_projections=records.rows,
            actual_record_projection_count=len(records.rows),actual_hia_calls=runner.calls,actual_carrier_polls=carrier.polls,
            selected_loader=selected,python_closure=closure,commands=build.rows,tools=build.selections,
            actual_loaded_runtime_modules=support.check_loaded_modules(a.runtime,guard),qualification_inputs=guard.identities(),
            all_inputs_terminal_reread=True,actual_hia_execution_and_record=True,private_route_endpoints=True,
            actual_installed_config=False,real_transport_or_complete_status_executed=False,
            public_routes_registered=False,public_route_qualified=False,whole_runtime_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        for module in modules.values():module.close()
        support.write(a.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",flows=len(flows),hia_controls=len(controls),carrier_flows=len(carrier.rows),
        carrier_controls=len(mechanical),actual_record_projections=len(records.rows),public_route=False)),flush=True)


if __name__=="__main__":main()

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual legacy read HIA/carrier versus complete original Rust direct branches."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

def encode(value):return json.dumps(value,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()

def cases():
    rows=[]
    def row(label,route=5,**changes):
        value=dict(case=label,route=route,host="configured-host",target="user@configured-host",job="job-01",
            root="/private",dir="/private/jobs/job-01",unit="unit",digest="a"*64,mode="isolated",
            stdout=None,stderr=None,limit=None,seconds=17,nanos=987654321,
            wait_status=0,output=list(b'{"z":2,"a":[true,null,1.25]}'),error=[])
        value.update(changes);rows.append(value);return value
    maximum=(1<<64)-1
    for route in (4,5):
        for index,value in enumerate(("absent",None,0,1,16383,16384,16385,65536,maximum)):
            row(f"raw-limit-{route}-{index}",route,limit=None if value=="absent" else value,
                limit_absent=value=="absent",stdout=maximum,stderr=109)
        for index,(out,err) in enumerate(((None,None),(0,0),(1,maximum),(maximum,1))):
            row(f"offsets-{route}-{index}",route,stdout=out,stderr=err)
    valid=[b"null",b"true",b"[]",b'"scalar"',b'{"z":1,"a":2,"a":3}',b"18446744073709551615",
        b"-9223372036854775808",b"-0.0",b"5e-324",b"1.7976931348623157e308",b"0.100000000000000005",
        '{"路径":"行\\n末尾","slash":"/","escape":"\\u0000"}'.encode(),b"["*127+b"0"+b"]"*127,
        b'{"$serde_json::private::RawValue":"null"}',b'{"$serde_json::private::RawValue":"[1,2]"}',
        b'{"ordinary":0,"$serde_json::private::RawValue":"[1,2]"}',
        b'{"nested":{"$serde_json::private::RawValue":"false"}}']
    bad=[b"",b" ",b"{",b'{"x":}',b"[1,]",b"true false",b"01",b"1e999",b"NaN",
        b'"\xff"',b'"\\ud800"',b'"\\u000g"',b'{"\xe4\xb8\xad":1,\n "x": ]}',
        b"["*128+b"0"+b"]"*128,b"["*129+b"0"+b"]"*129,
        b'{"$serde_json::private::RawValue":"{"}',b'{"$serde_json::private::RawValue":"null","extra":1}']
    for route in (4,5):
        for i,value in enumerate(valid+bad):row(f"serde-{route}-{i}",route,output=list(value))
        for i,(status,out,err) in enumerate(((1<<8,b" stdout\n",b"\tstderr\r\n"),
            (255<<8,b"\xff\xc0",b"\xfe"),(9,b"\xe3\x80\x80x\xc2\xa0",b"\xe2\x80\x83y\xe2\x80\xaf"),
            (11|128,b"",b""),(256,b"ignored",b" \t\r\n"),(256,b"",b"\xff"*65536))):
            row(f"exit-{route}-{i}",route,wait_status=status,output=list(out),error=list(err))
        for i,(sec,nano) in enumerate(((0,0),((1<<32)-16,999999999),((1<<32)-1,1),
            ((1<<64)//1_000_000_000-16,999999999),((1<<64)//1_000_000_000,999999999),
            ((1<<63)-22,999999999),((1<<63)-21,0),((1<<63)-20,0),((1<<63)-16,0),((1<<63)-15,0))):
            row(f"deadline-{route}-{i}",route,seconds=sec,nanos=nano)
        for i,digest in enumerate((None,"",'"\0\x1f\r\b\n\t\\🇺🇸',"☕"*25)):
            root='/private/é"\n'
            row(f"escaped-fields-{route}-{i}",route,root=root,dir=root+"/jobs/job-01",digest=digest,unit='u☕\0"')
        row(f"operator-mode-{route}",route,mode="operator")
        row(f"root-trailing-slash-{route}",route,root="/private///")
        row(f"root-only-{route}",route,root="///",dir="/jobs/job-01")
        row(f"target-utf8-{route}",route,target="operator@宿主 ' ; $PATH\n")
        row(f"huge-value-{route}",route,unit="u"*65536,output=list(b'"'+b"v"*65536+b'"'))
        row(f"spawn-context-{route}",route,capture_reason=205,capture_errno=0,
            transport_error="failed to start ssh for user@configured-host")
    assert len({r["case"] for r in rows})==len(rows)
    return rows

def raw_controls(args,guard,support,s,runner,pure,frames,base,reference):
    rows=[];wire=frames.make(base);standard=s.Transcript(pure,base,wire,reference)
    def reject(label,**kwargs):
        transcript=s.Transcript(pure,base,wire,reference)
        result=runner.drive("control-"+label,transcript,**kwargs)
        assert result["return_word"]==s.INVALID,(label,result["return_word"])
        rows.append({k:v for k,v in result.items() if k!="result_bytes"})
    changes=((8,0),(8,2),(8,(1<<32)+1),(16,1),(24,(1<<64)-1),(32,1),
        (40,0),(48,1),(56,2),(64,63),(72,255),(80,511),(88,63),(96,1),
        (104+16,3),(104+16,6),(104+40,14),(104+56,1))
    for at,value in changes:reject(f"request-{at}-{value}",wire=s.changed(wire,at,value))
    for label,value in (("short",wire[:103]),("trailing",wire+b"x"),("magic",b"BADMAGIC"+wire[8:])):
        reject(label,wire=value)
    for capacity in (0,8,31):
        result=runner.drive("control-short-"+str(capacity),standard,capacity=capacity)
        assert result["return_word"]==s.SHORT and not result["actions"]
        rows.append({k:v for k,v in result.items() if k!="result_bytes"})
    for child in range(8):
        # Invalid JSON reaches both the Value and diagnostic children.
        row=base|dict(output=list(b"{"));t=s.Transcript(pure,row,wire,reference)
        for label,transform in (("high-word",lambda code,raw:(code+(1<<32),raw)),
            ("magic",lambda code,raw:(code,b"BADMAGIC"+raw[8:])),
            ("short-frame",lambda code,raw:(code,raw[:7])),("error-with-bytes",lambda code,raw:(s.FAULT,raw))):
            result=runner.drive(f"control-child-{child}-{label}",t,
                mutate=lambda c,code,raw,child=child,transform=transform:transform(code,raw) if c==child else (code,raw))
            assert result["return_word"]==s.INVALID,(child,label,result)
            rows.append({k:v for k,v in result.items() if k!="result_bytes"})
        result=runner.drive("control-cancel-"+str(child),t,
            mutate=lambda c,code,raw,child=child:(s.CANCELLED,b"") if c==child else (code,raw))
        assert result["return_word"]==32 and result["result_bytes"]==s.message(3)
        assert result["actions"][-1]["child"]==child
        rows.append({k:v for k,v in result.items() if k!="result_bytes"})
    for at,value in ((0,0),(8,0),(16,8),(24,2),(32,0),(40,0),(48,0),(56,0),(64,0),
        (72,(1<<32)+40),(72,s.CALL),(72,s.GROW),(72,s.WAIT),(72,s.DELIVERY),(80,1),(88,1),
        (96,(1<<64)-1),(104,1)):
        reject("ack-"+str(at)+"-"+str(value),ack_mutation=lambda c,raw,at=at,value=value:s.changed(raw,at,value))
    reject("changed-kind-after-clock",change_input=lambda raw:s.changed(raw,8,2))
    reject("unrequested-output-growth",unauthorized_output_growth=True)
    return rows

def lifecycle(s,native,t):
    rows=[]
    failed_json=s.Transcript(t.pure,t.row|dict(output=list(b"{")),t.request,t.reference)
    high=s.bind(native.lib,"legacy_read_test_high_image",[],s.PTR)()
    for index in range(7):
        saved=native.images[index];native.images[index]=high
        try:
            native.begin(failed_json);view=s.View()
            assert native.poll(native.owner,ctypes.byref(view))==s.INVALID
            assert view.extent==0 and native.stats(6)==1
            rows.append(dict(case="carrier-full-u64-image-"+str(index),high_return_rejected=True))
            assert native.free(native.owner)==0
        finally:native.images[index]=saved
    for name,kwargs,expected in (("start-resource",dict(start_error=-12),s.RESOURCE),
        ("start-fault",dict(start_error=-71),s.FAULT),("poll-fault",dict(poll_error=-5),s.FAULT),
        ("environment-error",dict(environment_error=-22),s.INVALID)):
        native.begin(t,**kwargs);view=s.View()
        try:
            code=native.poll(native.owner,ctypes.byref(view))
            assert code==expected and view.code==code and view.extent==0
            assert native.stats(0)==1 and native.stats(2)<=1
            rows.append(dict(case=name,code=code,calls=[native.stats(i) for i in range(7)]))
        finally:assert native.free(native.owner)==0
    for name,drop_error,reset_error in (("pending-drop",0,0),("drop-retained-error",-5,0),("reset-retained-error",0,-5)):
        native.begin(t,pending=10);view=s.View()
        assert native.poll(native.owner,ctypes.byref(view))==s.WAIT
        assert native.stats(0)==native.stats(1)==native.stats(2)==1
        assert native.reset(native.owner)==s.INVALID and native.free(native.owner)==s.INVALID
        assert native.start(native.owner,native.request,len(t.request))==s.INVALID
        native.failures(drop_error,reset_error)
        code=native.drop(native.owner)
        assert code==(s.FAULT if drop_error or reset_error else 0)
        if code==s.FAULT:
            native.failures(0,0);assert native.drop(native.owner)==0
        assert native.poll(native.owner,ctypes.byref(view))==s.CANCELLED and view.extent==0
        calls=[native.stats(i) for i in range(7)]
        assert calls[0]==calls[1]==calls[2]==1
        assert native.reset(native.owner)==0 and native.free(native.owner)==0
        rows.append(dict(case=name,code=code,calls=calls,retained_retry_explicit=True))
    # Each private image capability must exist; public bytes cannot supply one.
    assert native.new(None,native.hub()) is None and native.new(ctypes.addressof(native.images),None) is None
    for index in range(7):
        images=(s.PTR*7)(*native.images);images[index]=None
        assert native.new(ctypes.addressof(images),native.hub()) is None
        rows.append(dict(case="missing-image-"+str(index),rejected=True))
    bad=s.bind(native.lib,"legacy_read_test_bad_hub",[],None);bad()
    assert native.new(ctypes.addressof(native.images),native.hub()) is None
    rows.append(dict(case="foreign-hub-magic",rejected=True))
    return rows

def real_clock(s,native):
    rows=[];request=ctypes.create_string_buffer(b"PJONC001");out=ctypes.create_string_buffer(40)
    for i in range(3):
        before=time.monotonic_ns();code=native.clock(request,8,out,40);after=time.monotonic_ns()
        raw=out.raw;assert code==40 and raw[:8]==b"PJONCT01" and s.word(raw,8)==s.word(raw,16)==0
        value=s.word(raw,24)*1_000_000_000+s.word(raw,32);assert before<=value<=after
        rows.append(dict(before=before,actual=value,after=after))
    for capacity in (0,8,39):
        ctypes.memset(out,0xa5,40);assert native.clock(request,8,out,capacity)==s.SHORT and out.raw==b"\xa5"*40
        rows.append(dict(short_capacity=capacity,no_prefix_write=True))
    assert native.clock(None,8,out,40)==s.INVALID
    assert native.clock(request,7,out,40)==s.INVALID
    rows.append(dict(null_and_truncated_request_rejected=True))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","original","source","support","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--carrier-source",type=Path)
    a=parser.parse_args()
    if a.carrier_source is None:a.carrier_source=a.source
    for name in vars(a):
        if name!="output":setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(exist_ok=False)
    raw=a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
    support=ModuleType("legacy_read_gate_support");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);images={};start=time.monotonic()
    report=dict(schema="runtime-observation-legacy-read-qualification-v1",status="FAIL",public_route_qualified=False,
        actual_installed_capability_qualified=False,physical_ssh_executed=False,pool_and_status_not_implemented=True)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(name),name
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        path=a.source/"legacy_read_native_support.py"
        s=support.module("legacy_read_actual_native_support",path,guard.capture(path))
        compiler,images,actual,construction,loader_proof,binary,original,scope=s.admission(a,guard,support)
        scope["images"]=images
        runner,runner_proof=s.original_runner(a,guard,support,scope)
        pure=s.Pure(images,scope,support);frames=s.Frames(a,guard,support,pure)
        libraries,library_proof=s.libraries(a,guard,commands,support)
        native=s.Native(libraries["controlled"],images)
        rows=cases()
        # These original code literals are checked against the full bound Rust
        # source, then the original Rust capture endpoint returns their errors.
        direct=guard.capture(a.runtime/"src/mcp/runtime/ssh_direct.rs")
        assert direct.count(b'.with_context(|| format!("failed to start ssh for {}", request.target))?;')==1
        batch=b"".join(encode(row)+b"\n" for row in rows)+b"null\n"
        output=commands.run("original-entire-read-branches",[binary],body=batch,timeout=30)
        references=[json.loads(line) for line in output.splitlines()]
        assert len(references)==len(rows)
        flows=[];carrier=[]
        for index,(row,reference) in enumerate(zip(rows,references,strict=True)):
            assert reference["clock_calls"]==1
            request=frames.make(row);t=s.Transcript(pure,row,request,reference)
            actual_row=runner.drive(row["case"],t,work_size=0)
            assert (actual_row["return_word"],actual_row["result_bytes"])==t.expected(),(
                row["case"],actual_row["result_bytes"][:500],t.expected())
            flows.append({k:v for k,v in actual_row.items() if k!="result_bytes"})
            observation=native.finish(t,pending=index%3 if reference["events"] else 0)
            for key in ("result","command"):
                observation[key]=commands.evidence("carrier-"+str(index)+"-"+key,observation[key])
            carrier.append(observation)
        controls=raw_controls(a,guard,support,s,runner,pure,frames,rows[0],references[0])
        base=s.Transcript(pure,rows[0],frames.make(rows[0]),references[0])
        lifecycle_rows=lifecycle(s,native,base)
        clock_rows=real_clock(s,s.Native(libraries["clock"],images))
        # Preserve the entire original direct-read leaf corpus, including its
        # intentionally unbound large job and escaped directory cases. Those
        # rows prove the leaf only; they do not bypass the full input binding.
        path=a.runtime/(s.T+"qualify_legacy_wire.py");raw=guard.capture(path)
        leaf=support.module("legacy_read_original_leaf_fixtures",path,
            support.selected_source(raw.decode(),("SYSTEM_COMMAND","fixtures","request")),dict(json=json,pack=s.words))
        leaf_cases=[r for r in leaf.fixtures() if r["kind"]==1 and r["pooled"] is False]
        leaf_rows=[];leaf_requests=[]
        for index,row in enumerate(leaf_cases):
            leaf_requests.append(rows[0]|{k:row[k] for k in ("route","job","dir","unit","digest","stdout","stderr","limit")}|dict(case="original-leaf-"+str(index),limit_absent=False))
        result=commands.run("original-complete-direct-leaf-corpus",[binary],body=b"".join(encode(r)+b"\n" for r in leaf_requests)+b"null\n",timeout=30)
        original_leaf=[json.loads(line) for line in result.splitlines()]
        assert len(original_leaf)==len(leaf_cases)
        for row,reference in zip(leaf_cases,original_leaf,strict=True):
            request=leaf.request(row);code,raw=pure.invoke("wire",request)
            assert code==len(raw) and raw[:8]==b"PJLWR001" and s.word(raw,8)==0
            assert raw[48:]==bytes(reference["events"][0]["stdin"])
            leaf_rows.append(dict(case=row["case"],request=support.pin(request),result=support.pin(raw),
                full_unmodified_original_fixture=True,full_owner_binding_not_claimed=True))
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck()
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==actual[name],name
        guard.recheck()
        report.update(status="PASS",flow_count=len(flows),flows=flows,carrier_flow_count=len(carrier),carrier_flows=carrier,
            raw_control_count=len(controls),raw_controls=controls,lifecycle_controls=lifecycle_rows,real_clock_controls=clock_rows,
            original_direct_leaf_cases=leaf_rows,original_direct_leaf_count=len(leaf_rows),
            original_compiled=original["original"],construction=construction,selected_original_loader=loader_proof,
            original_continuation_runner=runner_proof,carrier_construction=library_proof,
            actual_three_predecessor_projections=frames.rows,actual_pure_calls=pure.rows,pure_calls=pure.calls,owner_calls=runner.calls,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,actual_images_terminal_reread=True,
            complete_original_cold_admission=True,complete_original_read_job_and_ssh_branches_executed=True,
            source_protocol_sysv_mechanics_qualified=True,all_seven_production_hia_images_executed=True)
    except BaseException:
        report["traceback"]=traceback.format_exc()
        if "guard" in locals():report["captured_inputs_before_failure"]=guard.identities()
        if "flows" in locals():report["completed_flows_before_failure"]=flows
        if "carrier" in locals():report["completed_carrier_flows_before_failure"]=carrier
        raise
    finally:
        for image in images.values():image.close()
        report["elapsed_seconds"]=time.monotonic()-start;support.write(a.output/"RESULT.json",report)
        print(json.dumps({k:report.get(k) for k in ("status","elapsed_seconds","flow_count","carrier_flow_count","raw_control_count","original_direct_leaf_count")}),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()

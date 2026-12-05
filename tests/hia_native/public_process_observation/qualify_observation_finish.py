#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify completion continuations and retained real audit handoff separately."""
import argparse
import base64
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
import tomllib
import traceback
from types import ModuleType
sys.path.insert(0,str(Path(__file__).resolve().parent))
from finish_support import PREFIX,TESTS,Guard,pin,write,source_paths,member,admit_audit

U64=ctypes.c_uint64;PTR=ctypes.c_void_p
INVALID,SHORT,FAULT,WAIT,CALL,GROW,DELIVERY=0xffffffff,0xfffffffe,0xfffffff9,0xffffffdf,0xfffffff0,0xffffffd0,0xffffffcd
FIRST_ERROR=0xffff0000
COMPLETION_SHA="fd21a28434beba16a1d2f3bed9c25f60485f39a9dca05a72e02d002c32377daf"
HELPER_SHA="54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def put(raw,at,value):struct.pack_into("<Q",raw,at,value)
def text_json(value):return json.dumps(value,ensure_ascii=False,separators=(",",":"))
def message(value=b"",failure=0,number=0):return b"HRCFGM01"+words(failure,number,len(value))+value

def preflight(kind,host,job):
    """Private continuation framing fixture, not an installed public lookup."""
    host=host.encode();job=job.encode()
    params=bytearray(256);params[:8]=b"PJOPR001";put(params,16,kind)
    put(params,56,len(host));put(params,64,len(job));params+=host+job
    record=bytearray(512);record[:8]=b"PJRCR001";put(record,16,1);put(record,56,len(host)+len(job))
    at=512
    for i in range(17):
        value=job if i==2 else host if i==3 else b""
        put(record,96+16*i,at);put(record,104+16*i,len(value));record+=value;at+=len(value)
    return b"PJOGR001"+words(0,kind,0,len(params),len(record),0,0)+params+record

def request(kind,reference,value):return b"PJOFSQ01"+words(kind,len(reference),len(value),0,0,0,0)+reference+value

def admitted(args,guard):
    raw=guard.capture(args.native/"CONSTRUCTION.json");construction=json.loads(raw)
    assert construction["schema"]=="hepta.runtime.observation-finish-build.v1" and construction["status"]=="PASS"
    assert construction["installed_public_route_qualified"] is False
    assert construction["all_inputs_terminal_reread"] and construction["author_regeneration_byte_exact"]
    assert set(construction["sources"])==source_paths()
    for name,identity in construction["sources"].items():guard.capture(args.runtime/name,identity)
    assert construction["audit_build"]["path"]==str(args.audit_build)
    guard.capture(args.audit_build/"CONSTRUCTION.json",construction["audit_build"]["construction"])
    assert set(construction["components"])=={"finish","completion","pretty"}
    manifests={}
    for role,row in construction["components"].items():
        assert row["source"]==construction["sources"][row["source_path"]]
        path=member(args.native,row["manifest"]);metadata=json.loads(guard.capture(path,row["manifest_identity"]))
        assert metadata["source_sha256"]==row["source"]["sha256"] and metadata["image_sha256"]==row["image_identity"]["sha256"]
        guard.capture(member(path.parent,metadata["source"]),row["source"])
        guard.capture(member(path.parent,metadata["image"]),row["image_identity"])
        guard.capture(path.parent/"build.json");manifests[role]=path
    assert set(construction["dependencies"])=={"library","common_library"}
    for row in [construction["library"],*construction["dependencies"].values()]:
        guard.capture(member(args.native,row["path"]),row["identity"])
    admission=construction["compiler_admission"]
    previous=json.loads(guard.capture(member(args.native,admission["path"]),admission["identity"]))
    compiler,audit,images,original=admit_audit(args.runtime,args.hepta,args.cold,args.audit_build,args.output,guard)
    for key in ("source_identity","source_inputs","profile","cold_receipt","compiler",
                "original_complete_admission_executed","original_physical_phase_readback","cold_limits"):
        assert previous[key]==compiler.authority[key],key
    for name,row in construction["dependencies"].items():assert row["identity"]==audit[name+"_identity"]
    loader=type(images["worker"])
    finish={role:loader(path,manifest_sha256=construction["components"][role]["manifest_identity"]["sha256"])
            for role,path in manifests.items()}
    guard.recheck()
    return compiler,construction,audit,images,finish,original

def oracle(args,guard):
    helper_raw=guard.capture(args.runtime/(TESTS+"qualify_helper_process.py"));assert pin(helper_raw)["sha256"]==HELPER_SHA
    helper=ModuleType("finish_fixed_toolchain_support");helper.__file__=str(args.runtime/(TESTS+"qualify_helper_process.py"))
    exec(compile(helper_raw,helper.__file__,"exec"),helper.__dict__)
    author,author_sources=helper.authority(args.runtime)
    for name,raw in author_sources.items():guard.capture(args.runtime/name,pin(raw))
    inputs=helper.InputGuard();context=helper.rust_context(args,inputs,author,args.output/"oracle")
    completion=guard.capture(args.runtime/(TESTS+"qualify_completion.py"));assert pin(completion)["sha256"]==COMPLETION_SHA
    binding=guard.capture(args.runtime/(TESTS+"qualify_binding.py"))
    selected={name:helper.selected_source(completion,name,constant=name=="DRIVER")
              for name in ("DRIVER","cases","encode")}
    selected["exact_item"]=helper.selected_source(binding,"exact_item")
    scope=dict(base64=base64,json=json)
    for name,raw in selected.items():exec(compile(raw,"original-completion::"+name,"exec"),scope)
    jobs=guard.capture(args.runtime/"src/mcp/runtime/jobs.rs").decode()
    items=[scope["exact_item"](jobs,name) for name in ("fn prepare_audit_at(","fn retain_observation_after_audit(")]
    source=(scope["DRIVER"]+"\n"+"\n".join(items)).encode()
    root=args.output/"oracle";(root/"src").mkdir(parents=True)
    (root/"src/main.rs").write_bytes(source);inputs.capture(root/"src/main.rs")
    runtime_manifest=guard.capture(args.runtime/"Cargo.toml");runtime_lock=guard.capture(args.runtime/"Cargo.lock")
    original=tomllib.loads(runtime_manifest.decode())["dependencies"]["serde_json"]
    assert set(original["features"])=={"float_roundtrip","raw_value"}
    packages=tomllib.loads(runtime_lock.decode())["package"]
    versions={name:next(p["version"] for p in packages if p["name"]==name) for name in ("anyhow","serde_json")}
    manifest=('[package]\nname = "original-process-observation-completion"\nversion = "0.0.0"\nedition = "2024"\n'
        '[dependencies]\nanyhow = "='+versions["anyhow"]+'"\n'
        'serde_json = { version = "='+versions["serde_json"]+'", features = ["float_roundtrip", "raw_value"] }\n')
    (root/"Cargo.toml").write_text(manifest);inputs.capture(root/"Cargo.toml")
    (root/"Cargo.lock").write_bytes(runtime_lock)
    derive=helper.run([context["cargo"],"metadata","--offline","--format-version","1"],args.output,"oracle-metadata",300,
        env=context["environment"],cwd=root);inputs.process(derive)
    lock=inputs.capture(root/"Cargo.lock")
    pinned={(p["name"],p["version"],p.get("source"),p.get("checksum")) for p in packages}
    assert all((p["name"],p["version"],p.get("source"),p.get("checksum")) in pinned
               for p in tomllib.loads(lock.decode())["package"] if "source" in p)
    build=helper.run([context["cargo"],"build","--locked","--offline","--message-format=json"],args.output,"oracle-build",300,
        env=context["environment"],cwd=root);inputs.process(build)
    artifacts=[json.loads(line) for line in (args.output/"oracle-build.stdout").read_text().splitlines()]
    executables=[Path(row["executable"]) for row in artifacts if row.get("reason")=="compiler-artifact" and row.get("executable")]
    assert len(executables)==1;inputs.capture(executables[0]);inputs.recheck()
    return executables[0],scope["cases"],inputs,dict(source=pin(source),selected={name:pin(raw) for name,raw in selected.items()},
        fixed_toolchain=context["report"],rust_version=context["rust"],metadata=derive,build=build,
        original_runtime_manifest=pin(runtime_manifest),original_runtime_lock=pin(runtime_lock),derived_lock=pin(lock))

def rust(executable,rows,output,label,guard):
    request_raw=("".join(text_json(row)+"\n" for row in rows)).encode()
    request_path=output/(label+".input.ndjson");request_path.write_bytes(request_raw);guard.capture(request_path)
    result=subprocess.run([str(executable)],input=request_raw,capture_output=True,timeout=30,check=True)
    for stream in ("stdout","stderr"):
        path=output/(label+"."+stream);path.write_bytes(getattr(result,stream));guard.capture(path)
    answers=[json.loads(line) for line in result.stdout.splitlines()];assert len(answers)==len(rows)
    return answers

def grown(original,buffer,size):
    assert size>buffer.size
    replacement=original.Guarded(size);ctypes.memmove(replacement.address,buffer.address,buffer.size)
    buffer.close();return replacement

def pure(original,image,wire,capacity=512):
    out=original.Guarded(max(32,capacity));work=original.Guarded(4096)
    try:
        while True:
            code=original.call(image,wire,out,work)
            if code==GROW:
                reply=out.read();assert reply[:8]==b"HGRWS002" and word(reply,24)==0
                if word(reply,8)==1:work=grown(original,work,word(reply,16))
                else:assert word(reply,8)==2;out=grown(original,out,word(reply,16))
                continue
            assert code<FIRST_ERROR,(hex(code),wire[:48])
            reply=out.read();assert reply[:8]==b"HRCFGM01" and word(reply,8)==word(reply,16)==0
            size=32+word(reply,24);assert size<=out.size and code in (32,size)
            return code,reply[:size]
    finally:out.close();work.close()

def drive(original,images,wire,*,root=b"/private-completion-fixture",recorded=True,clock=0,
          clock_reply=None,config_failure=False,start_failure=False):
    out=original.Guarded(32);work=original.Guarded(4096);deliveries={};actions=[];growth=[];retries=0;event=None
    try:
        for _ in range(1000):
            code=original.call(images["finish"],wire,out,work)
            if code==GROW:
                response=out.read();assert response[:8]==b"HGRWS002" and word(response,24)==0
                kind,size=word(response,8),word(response,16);growth.append([kind,size])
                if kind==1:work=grown(original,work,size)
                else:assert kind==2;out=grown(original,out,size)
                continue
            if code!=CALL:
                answer=out.read();extent=32+word(answer,24) if code==32 else 0
                assert extent<=out.size
                return dict(code=code,output=answer[:extent],actions=actions,growth=growth,retries=retries,event=event)
            frame=work.read()[256:368];assert frame[:8]==b"PJOFSA01"
            seq,which,again,at,size,dst,capacity=[word(frame,i) for i in range(8,64,8)]
            assert which<=5 and again<=1 and at+size<=work.size and dst+capacity<=work.size
            child_input=ctypes.string_at(work.address+at,size)
            if not again:
                assert seq not in deliveries
                if which==0:
                    assert child_input==b"HRCFGQ01"+words(6,0)
                    child_output=message(b"retained configuration unavailable",1,5) if config_failure else message(root)
                    child_code=len(child_output)
                elif which==1:
                    assert child_input==b"PJOFSC01"
                    child_output=clock_reply if clock_reply is not None else b"PJOFST01"+words(0,0,clock//1000,(clock%1000)*1000000)
                    child_code=len(child_output)
                elif which in (2,5):child_code,child_output=pure(original,images["completion" if which==2 else "pretty"],child_input,capacity)
                elif which==3:
                    assert child_input[:8]==b"HPOAQ001" and word(child_input,8)==1
                    n=word(child_input,16);m=word(child_input,24)
                    assert child_input[64:64+n]==root and len(child_input)==64+n+m
                    event=child_input[64+n:];child_code=16;child_output=b"PJOFSB01"+words(int(start_failure))
                else:
                    assert child_input==b"PJOFSP01";child_code=16;child_output=b"PJOFSR01"+words(int(recorded))
                deliveries[seq]=(child_input,child_code,child_output)
                actions.append(dict(sequence=seq,child=which,input=pin(child_input),output=pin(child_output)))
            else:
                retries+=1;previous,child_code,child_output=deliveries[seq];assert previous==child_input
            if len(child_output)>capacity:reply_code=DELIVERY;extent=len(child_output)
            else:
                reply_code=child_code;extent=len(child_output)
                ctypes.memmove(work.address+dst,child_output,extent)
            for offset,value in ((64,seq),(72,reply_code),(96,extent)):
                ctypes.memmove(work.address+256+offset,words(value),8)
        raise AssertionError("completion continuation did not finish")
    finally:out.close();work.close()

def raw_qualification(args,guard,images,original):
    executable,cases,oracle_inputs,proof=oracle(args,guard)
    rows=[]
    for row in cases():
        # check_ref has already established equality at this private boundary.
        row=dict(row,requested_host="rog",requested_id="job-01",stored_host="rog",stored_id="job-01")
        rows.append(row)
    answers=rust(executable,rows,args.output,"original-completion",guard);results=[]
    for row,wanted in zip(rows,answers,strict=True):
        if wanted.get("decode_failed"):
            results.append(dict(case=row["case"],tool=row["tool"],decode_failed_before_completion=True));continue
        value=wanted["canonical"].encode();wire=request(row["tool"],preflight(row["tool"],"rog","job-01"),value)
        actual=drive(original,images,wire,recorded=row["recorded"],clock=row["time"])
        assert actual["code"]==32 and actual["output"][32:]==wanted["pretty"].encode(),(row,actual)
        assert actual["event"]==wanted["event"].encode()
        assert [a["child"] for a in actual["actions"]]==[0,1,2,3,4,2,5]
        results.append(dict(case=row["case"],tool=row["tool"],recorded=row["recorded"],
            event=pin(actual["event"]),pretty=pin(actual["output"][32:]),growth=actual["growth"]))
    base=dict(case="boundary",raw='{"audit_warning":"keep","x":1}',tool=1,time=123,
        requested_host="rog",requested_id="job-01",stored_host="rog",stored_id="job-01",recorded=False)
    wanted=rust(executable,[base],args.output,"original-refusal",guard)[0]
    wire=request(1,preflight(1,"rog","job-01"),wanted["canonical"].encode())
    controls=[]
    for label,options,children in (("config-refusal",dict(config_failure=True),[0,2,5]),
        ("thread-not-started",dict(start_failure=True,clock=123),[0,1,2,3,2,5])):
        result=drive(original,images,wire,**options)
        assert result["code"]==32 and result["output"][32:]==wanted["pretty"].encode()
        assert [a["child"] for a in result["actions"]]==children
        controls.append(dict(case=label,children=children,pretty=pin(result["output"][32:])))
    for label,clock_reply,code in (
        ("clock-explicit-failure-zero-errno",b"PJOFST01"+words(1,0,0,0),FAULT),
        ("clock-failure",b"PJOFST01"+words(1,5,0,0),FAULT),
        ("clock-success-with-errno",b"PJOFST01"+words(0,5,0,0),INVALID),
        ("clock-invalid-nanoseconds",b"PJOFST01"+words(0,0,0,1000000000),INVALID),
        ("clock-u128-ms-outside-serde-u64",b"PJOFST01"+words(0,0,18446744073709551,616000000),FAULT),
        ("clock-truncated",b"PJOFST01"+words(0,0,0),INVALID)):
        result=drive(original,images,wire,clock_reply=clock_reply)
        assert result["code"]==code and [a["child"] for a in result["actions"]]==[0,1]
        assert result["event"] is None
        controls.append(dict(case=label,code=code,audit_started=False))
    for label,clock_reply,stamp in (
        ("pre-epoch-zero",b"PJOFST01"+words(0,0,(1<<64)-1,999999999),0),
        ("maximum-u64-milliseconds",b"PJOFST01"+words(0,0,18446744073709551,615999999),(1<<64)-1)):
        expected=rust(executable,[dict(base,recorded=True,time=stamp)],args.output,label,guard)[0]
        result=drive(original,images,wire,recorded=True,clock_reply=clock_reply)
        assert result["code"]==32 and result["event"]==expected["event"].encode()
        assert result["output"][32:]==expected["pretty"].encode()
        controls.append(dict(case=label,event=pin(result["event"])))
    result=drive(original,images,wire,clock=123,recorded=False,root=b"/"+b"x"*2048)
    assert result["code"]==32 and result["output"][32:]==wanted["pretty"].encode()
    assert result["retries"]>=1 and len(result["actions"])==7
    controls.append(dict(case="completed-child-delivery-without-reexecution",retries=result["retries"],effects=len(result["actions"])))
    for label,changed in (("bad-magic",b"BADMAGIC"+wire[8:]),("truncated",wire[:63]),
                         ("wrong-reference-kind",wire[:80]+words(2)+wire[88:])):
        result=drive(original,images,changed)
        assert result["code"]==INVALID and not result["actions"]
        controls.append(dict(case=label,code=INVALID,effects=0))
    oracle_inputs.recheck()
    return dict(original_rows=len(rows),comparisons=results,controls=controls,
        actual_original_pretty_and_event_bytes_compared=True,canonical_value_never_reparsed=True,
        private_reference_fixture=True,installed_public_route_qualified=False,oracle=proof,
        oracle_executable=dict(path=str(executable),identity=pin(executable.read_bytes())),
        oracle_inputs=oracle_inputs.identities(),oracle_missing_inputs=sorted(map(str,oracle_inputs.missing)))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","native","audit-build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","native","audit_build"):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir()
    guard=Guard();guard.capture(Path(__file__))
    assert Path(__file__).read_bytes()==guard.capture(args.runtime/(TESTS+"qualify_observation_finish.py"))
    loaded=[]
    try:
        compiler,construction,audit,images,finish,original=admitted(args,guard);loaded=list(images.values())+list(finish.values())
        results=raw_qualification(args,guard,finish,original)
        compiler._recheck();guard.recheck()
        report=dict(schema="hepta.runtime.observation-finish-qualification.v1",status="PASS",raw=results,
            native_construction=pin((args.native/"CONSTRUCTION.json").read_bytes()),
            compiler_admission=pin((args.output/"full-compiler-readback/COMPILER_ADMISSION.json").read_bytes()),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            installed_public_route_qualified=False,physical_finish_carrier_qualified=False)
        write(args.output/"RESULT.json",report)
        print(json.dumps(dict(status="PASS",original_rows=results["original_rows"],controls=len(results["controls"]),
            installed_public_route_qualified=False)),flush=True)
    except BaseException as error:
        write(args.output/"FAILURE.json",dict(status="FAIL",type=type(error).__name__,message=str(error),traceback=traceback.format_exc()))
        raise
    finally:
        for image in loaded:image.close()
if __name__=="__main__":main()

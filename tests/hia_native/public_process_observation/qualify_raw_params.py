#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check retained typed frames and raw-limit delivery to original Rust wire."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from types import ModuleType

import qualify_binding as binding
import qualify_legacy_wire as legacy
from qualify_binding import encode, pack, sha, word
from qualify_native_wire import CARRIER_PIN, INVALID, original_reply


MAX = (1 << 64) - 1


def parse(module, magic, kind, value, *, output=262144, workspace=262144):
    payload = value if isinstance(value, bytes) else encode(value)
    return module.invoke_raw(magic + pack(len(payload), kind) + payload,
                             output_capacity=output, workspace_capacity=workspace)[:2]


def parser_cases():
    base = {"host":"rog","job_id":"job-01"}
    for kind in (1,2):
        for label, value in (("valid",base), ("empty", {"host":"","job_id":""}),
                ("utf8", {"host":"宿主\n☕","job_id":"a\0b"}), ("large",{"host":"a"*70000,"job_id":"b"*70001}),
                ("missing-host",{"job_id":"job-01"}),("missing-job",{"host":"rog"}),
                ("duplicate-job",b'{"host":"rog","job_id":"a","job_id":"b"}'),
                ("unknown",base | {"time":None})):
            yield f"{kind}-{label}",kind,value,{}
        for field in ("host","job_id"):
            for value in (None,-1,17,True,[],{}):
                yield f"{kind}-{field}-{value!r}",kind,base | {field:value},{}
        for output, workspace in ((255,262144),(256,1024),(256,262144),(287,262144)):
            yield f"{kind}-growth-{output}-{workspace}",kind,base | {"host":"A"*1000},{
                "output":output,"workspace":workspace}
        yield f"{kind}-diagnostic-growth",kind,{}, {"output":256}
    for number in (None,0,1,16383,16384,16385,65536,MAX):
        yield f"valid-limit-{number}",1,base | {"limit":number,"stdout_offset":MAX,"stderr_offset":1},{}
    for key in ("limit","stdout_offset","stderr_offset"):
        for value in (-1,True,"1",{},[], 1<<64,float(5)):
            yield f"invalid-{key}-{value!r}",1,base | {key:value},{}
        yield f"status-reject-read-field-{key}",2,base | {key:None},{}


def compare_typed(modules):
    rows=[]
    for label,kind,params,space in parser_cases():
        prior_code,prior=parse(modules["params"],b"PJPRQ001",kind,params,**space)
        code,raw=parse(modules["observation_params"],b"PJOPQ001",kind,params,**space)
        assert code==prior_code, (label,code,prior_code)
        if code==256:
            assert raw[:8]==b"PJOPR001" and prior[:8]==b"PJPRR001"
            status=word(raw,8)
            if status==0:
                end=256+word(raw,56)+word(raw,64)
            elif status==1:
                end=256+word(raw,72)
            else:
                end=256
            prior_end=256+word(prior,72) if status==1 else end
            value=params.get("limit") if status==0 and kind==1 and isinstance(params,dict) else None
            expected=prior[:prior_end]
            if kind==2 and status==1:
                old=b"`, expected one of `host`, `job_id`"
                new=b"`, expected `host` or `job_id`"
                diagnostic=expected[256:]
                if diagnostic.endswith(old):
                    diagnostic=diagnostic[:-len(old)]+new
                    expected=expected[:72]+pack(len(diagnostic))+expected[80:256]+diagnostic
                    end=len(expected)
            expected=b"PJOPR001"+expected[8:88]+pack(value is not None,value or 0)+expected[104:]
            assert raw[:end]==expected, (label,status,raw[:112].hex(),expected[:112].hex())
        else:
            end=len(raw)
            prior_end=len(prior)
            assert raw==prior, label
        rows.append({"case":label,"code":code,"original_sha256":sha(prior[:prior_end]),"output_sha256":sha(raw[:end])})
    for kind in (0,3,4,MAX):
        code,_=parse(modules["observation_params"],b"PJOPQ001",kind,{})
        assert code==INVALID,kind
    return rows


def bind_record(modules, args, *, system, pooled, kind=1):
    result, typed=parse(modules["observation_params"],b"PJOPQ001",kind,args)
    assert result==256 and word(typed,8)==0
    params=typed[:256+word(typed,56)+word(typed,64)]
    record=binding.RECORD | {"system_jobctl":system}
    raw=encode(record)
    name=record["id"].encode()
    code,value,_=modules["record"].invoke_raw(b"PJRCQ001"+pack(1,len(name),len(raw),0,0,0,0)+name+raw,
                                             output_capacity=262144,workspace_capacity=262144)
    assert code==512 and word(value,8)==0
    projected=value[:512+word(value,56)]
    wire=binding.frame({"stage":"plan","profile":binding.PROFILE | {"native":False},
                        "record":record,"pooled":pooled},params,projected)
    status,route,_=modules["binding"].invoke_raw(wire,output_capacity=4096,workspace_capacity=4096)
    assert status==64 and route[:8]==b"PJBOR001" and word(route,8)==0
    assert word(route,16)==(4 if system else 5)
    return params,wire,record,word(route,16)


def compare_legacy_chain(modules, runtime, output):
    program,original_source=legacy.oracle(runtime,output)
    rows=[]
    with subprocess.Popen([program],stdin=subprocess.PIPE,stdout=subprocess.PIPE,encoding="utf-8") as original:
        for system in (False,True):
            for pooled in (False,True):
                for limit in ("absent",None,0,1,16383,16384,16385,65536,MAX):
                    args=binding.PARAMS | {"stdout_offset":MAX,"stderr_offset":109}
                    if limit!="absent":
                        args["limit"]=limit
                    params,wire,record,route=bind_record(modules,args,system=system,pooled=pooled)
                    original_row={"route":route,"kind":1,"pooled":pooled,"wait":0,"facts":0,
                        "job":record["id"],"dir":"" if system else record["remote_job_dir"],
                        "unit":"" if system else record["unit"],"digest":None if system else record["request_digest"],
                        "stdout":args["stdout_offset"],"stderr":args["stderr_offset"],"limit":args.get("limit"),
                        "command":(len(legacy.SYSTEM_COMMAND) if system else 40) if pooled else 0}
                    routed_row=original_row | {"stdout":word(params,32),"stderr":word(params,40),
                                               "limit":word(params,96) if word(params,88) else None}
                    expected=original_reply(original,original_row)
                    legacy_wire=legacy.request(routed_row)
                    code,raw,_=modules["legacy_wire"].invoke_raw(legacy_wire,output_capacity=4096,workspace_capacity=4096)
                    assert code>=48 and raw[:8]==b"PJLWR001" and word(raw,8)==0, original_row
                    actual={"wire":raw[48:48+word(raw,16)].decode(),"timeout":word(raw,24)}
                    assert actual==expected,(system,pooled,limit,actual,expected)
                    rows.append({"system":system,"pooled":pooled,"caller_limit":limit,
                                 "binding_request_sha256":sha(wire),"legacy_request_sha256":sha(legacy_wire),
                                 "original_wire_sha256":sha(expected["wire"].encode()),
                                 "wire_limit":json.loads(actual["wire"])["limit"]})
        original.stdin.write("null\n")
        original.stdin.flush()
        assert original.wait(timeout=10)==0
    return rows,original_source


def binding_controls(modules):
    _,wire,_,_=bind_record(modules,binding.PARAMS | {"limit":65536},system=True,pooled=False)
    _,status_wire,_,_=bind_record(modules,binding.PARAMS,system=True,pooled=False,kind=2)
    rows=[]
    changes=(("kind-list",48,3),("host-extent",88,MAX),
            ("job-extent",96,0),("error-in-success",104,1),("growth-in-success",112,1),
            ("raw-presence",120,2),("inconsistent-clamp",128,16383),("capped-mismatch",80,15),
            ("unexpected-reserved",136,1),("last-reserved",280,1))
    cases=[(wire,name,offset,value) for name,offset,value in changes]
    cases.extend((status_wire,name,offset,1) for name,offset in
                 (("status-stdout-offset",64),("status-stderr-offset",72),("status-raw-presence",120)))
    for valid,name,offset,value in cases:
        corrupt=valid[:offset]+pack(value)+valid[offset+8:]
        code,raw,_=modules["binding"].invoke_raw(corrupt,output_capacity=1024,workspace_capacity=4096)
        assert code==INVALID and raw==bytes(len(raw)),name
        rows.append({"case":name,"code":code})
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ("runtime","native","carrier","output"):
        parser.add_argument("--"+field,type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir()
    loaded=args.carrier.read_bytes()
    assert sha(loaded)==CARRIER_PIN
    carrier=ModuleType("current_observation_params_qualification")
    exec(compile(loaded,str(args.carrier),"exec"),carrier.__dict__)
    compiled=json.loads((args.native/"CONSTRUCTION.json").read_bytes())
    assert compiled["status"]=="PASS" and not compiled["public_route_qualified"]
    modules={}
    try:
        for name,row in compiled["components"].items():
            modules[name]=binding.Invocation(carrier,carrier.CurrentImage(
                args.native/row["manifest"],manifest_sha256=row["manifest_identity"]["sha256"],
                admission=args.native/"COMPILER_ADMISSION.json",admission_sha256=compiled["compiler_admission"]["sha256"]))
        typed=compare_typed(modules)
        untouched=args.output/"retained-binding"
        untouched.mkdir()
        binary,binding_source=binding.oracle(args.runtime,untouched)
        original_bindings,original_controls=binding.compare(untouched,modules,binary)
        chained=args.output/"legacy-chain"
        chained.mkdir()
        rows,legacy_source=compare_legacy_chain(modules,args.runtime,chained)
        controls=binding_controls(modules)
    finally:
        for module in modules.values():
            module.image.close()
    report={"status":"PASS","typed_parser":typed,"retained_bindings":original_bindings,
            "retained_binding_controls":original_controls,"raw_limit_chain":rows,
            "private_binding_controls":controls,"original_binding_rust_source_sha256":binding_source,
            "original_legacy_rust_source_sha256":legacy_source,"public_route_qualified":False}
    (args.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(f"PASS: {len(typed)} native typed comparisons, {len(original_bindings)} retained Rust bindings, "
          f"{len(rows)} raw-limit Rust chains and {len(controls)+len(original_controls)} binding controls")


if __name__=="__main__":
    os.umask(0o077)
    main()

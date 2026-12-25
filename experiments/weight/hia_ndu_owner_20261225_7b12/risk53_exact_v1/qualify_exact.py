# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual bounded-limb native qualification and atomic malformed-wire refusal."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import resource
import struct
import time
from exact_contract import *
from exact_native import NativeKernel


def binding():
    return {k:hashlib.sha256(("exact-qualification:"+k).encode()).hexdigest()
            for k in DIGESTS if k not in ("profile","source_profile")}


def row(index,scores,*,tick=0,mask=55,label="row"):
    return dict(source_index=index,tick=tick,mask=mask,scores=scores,
                state_fee_sha256=hashlib.sha256((label+":"+str(index)).encode()).hexdigest())


class Qualification:
    def __init__(self,kernel):
        self.kernel,self.cases = kernel,[]
        self.rows,self.refusals,self.comparisons = 0,0,0

    def valid(self,label,rows,expected=None,source_rows=None):
        total=max(r["source_index"] for r in rows)+1 if source_rows is None else source_rows
        raw=pack(binding(),total,rows)
        extent=HEADER+len(rows)*OUT_ROW+SCRATCH
        actual=self.kernel.invoke(raw,extent)
        assert actual == reference(raw,extent) and actual[0] == 0,label
        decoded=decode(actual[1])
        if expected is not None:
            assert [r["chosen"] for r in decoded["rows"]] == expected,label
        self.rows+=len(rows)
        self.comparisons+=sum(r["comparisons"] for r in decoded["rows"])
        self.cases.append(dict(label=label,kind="valid",rows=len(rows),input=pin(raw),output=pin(actual[1])))
        return raw,extent

    def invalid(self,label,raw,extent,expected_code):
        actual=self.kernel.invoke(raw,extent)
        assert actual == reference(raw,extent) == (expected_code,b"\xa5"*extent),label
        self.refusals+=1
        self.cases.append(dict(label=label,kind="atomic-refusal",code=expected_code,input=pin(raw),output_bytes=extent))


def exercise(q,smoke=False):
    z=(0,1)
    q.valid("unreduced-positive-tie",[row(0,[z,(1,2),(2,4),z,(-1,3),(1,3)])],[1])
    if smoke:
        return
    m=MAX_INTEGER
    gold=[
        ([z,z,z,z,z,z],55,0),
        ([z,(-m,1),(-1,m),(-1,1),(-1,m),(0,m)],55,0),
        ([z,(m,m),(m-1,m-2),(m-2,m-1),(-m,m),(1,2)],55,2),
        ([z,(m-1,m),(m-2,m-1),z,(-1,1),(1,2)],55,1),
        ([z,(m,1),(m,1),(m,1),(1,3),(2,6)],49,4),
        ([z,(1,2),(m,1),(m,1),(1,2),(1,2)],51,1),
        ([z,(1,3),(m,1),(1,2),(1,2),(1,2)],59,3),
    ]
    for i,(scores,mask,action) in enumerate(gold):
        q.valid("512-bit-golden-"+str(i),[row(0,scores,tick=6 if mask==49 else 0,mask=mask,label=str(i))],[action])
    rng=random.Random(202612250512)
    rows=[]
    for i in range(512):
        scores=[z]
        for _ in range(5):
            numerator=rng.getrandbits(rng.randrange(1,513))
            denominator=rng.getrandbits(rng.randrange(1,513)) or 1
            scores.append((numerator if rng.randrange(2) else -numerator,denominator))
        tick=i%7
        mask=49 if tick==6 else (51,55,59)[i%3]
        rows.append(row(i,scores,tick=tick,mask=mask,label="random"))
    q.valid("max-512-row-seeded-signed-ratios",rows)
    sparse=[row(0,[z,(1,2),(2,4),z,(-1,3),(1,3)]),row(511,[z,z,z,z,z,z])]
    raw,extent=q.valid("sparse-source-indices",sparse,[1,0],source_rows=512)
    malformed(q,raw,extent)


def malformed(q,raw,extent):
    def word(label,offset,value,code):
        changed=bytearray(raw)
        struct.pack_into("<Q",changed,offset,value)
        q.invalid(label,bytes(changed),extent,code)
    for length in (0,HEADER-1): q.invalid("short-header-"+str(length),raw[:length],extent,10)
    for offset in (0,8,24,32,40,48,64,72,80,88,96,128): word("fixed-"+str(offset),offset,99,10)
    for offset,value in ((16,0),(16,513),(56,1),(56,513)):
        word("count-"+str(offset)+"-"+str(value),offset,value,11)
    q.invalid("short-body",raw[:-1],extent,12)
    q.invalid("extra-body",raw+b"\0",extent,12)
    q.invalid("short-output",raw,extent-1,12)
    q.invalid("extra-output",raw,extent+1,12)
    for at in range(160,HEADER,32):
        changed=bytearray(raw);changed[at:at+32]=b"\0"*32
        q.invalid("zero-binding-"+str(at),bytes(changed),extent,13)
    word("wrong-sequence",HEADER,2,1000)
    word("out-of-range-source-index",HEADER+8,512,2000)
    word("duplicate-source-index",HEADER+ROW+8,0,2001)
    word("invalid-tick",HEADER+16,7,3000)
    word("invalid-mask",HEADER+24,0,3000)
    changed=bytearray(raw);changed[HEADER+32:HEADER+64]=b"\0"*32
    q.invalid("zero-state-binding",bytes(changed),extent,4000)
    changed=bytearray(raw);changed[HEADER+ROW+32:HEADER+ROW+64]=raw[HEADER+32:HEADER+64]
    q.invalid("duplicate-state-binding",bytes(changed),extent,5001)
    word("invalid-sign",HEADER+64+RATIONAL,2,6000)
    word("negative-zero",HEADER+64+3*RATIONAL,1,6000)
    word("wide-numerator-limb",HEADER+72+RATIONAL,1 << 32,6000)
    word("wide-denominator-limb",HEADER+200+RATIONAL,1 << 32,6000)
    changed=bytearray(raw);at=HEADER+200+RATIONAL;changed[at:at+128]=b"\0"*128
    q.invalid("zero-denominator",bytes(changed),extent,6000)
    word("nonzero-STOP",HEADER+72,1,7000)
    word("bad-final-row-after-valid-first",HEADER+ROW+64+5*RATIONAL,2,6001)


def main():
    p=argparse.ArgumentParser()
    for name in ("compiler","compiler-identity","output","build"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--smoke",action="store_true")
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent
    prior=here.parent/"risk53_native_v1"
    manifest_raw=(prior/"PUBLISH_MANIFEST_RISK53_V1.json").read_bytes()
    assert pin(manifest_raw)["sha256"] == "1b833216dcd0129457d167713a5471a479959628757157125e19b35fae85f0aa"
    reused={}
    for item in json.loads(manifest_raw)["files"]:
        name=Path(item["repository_path"]).name
        if name in ("hia_builder.py","native_kernel.py","risk_contract.py","generate_risk_hia.py"):
            expected={k:item[k] for k in ("bytes","sha256")}
            assert pin((prior/name).read_bytes()) == expected
            reused[name]=expected
    assert len(reused) == 4
    wall,cpu=time.monotonic(),time.process_time()
    child0=resource.getrusage(resource.RUSAGE_CHILDREN)
    record=dict(schema="hepta.risk53.exact512-native-qualification.v1",completed=False,
        profile=PROFILE,profile_sha256=PROFILE_SHA,smoke=args.smoke,random_seed=202612250512,
        new_native_model_forwards=0,new_weights=0,new_teacher_DPs=0,new_worlds=0,gradient_steps=0,
        reused_interval_source_manifest=pin(manifest_raw),reused_sources=reused,
        source_pins={f.name:pin(f.read_bytes()) for f in here.glob("*.py")})
    (args.output/"INTENT.json").write_bytes(canonical(record))
    kernel,q=None,None
    try:
        kernel=NativeKernel(args.compiler,args.compiler_identity,args.build)
        q=Qualification(kernel)
        exercise(q,args.smoke)
        kernel.verify_sources()
        record.update(completed=True,build=kernel.build_identity,valid_rows=q.rows,
                      exact_rational_comparisons=q.comparisons,atomic_refusals=q.refusals)
    except Exception as exc:
        record.update(error_type=type(exc).__name__,error=str(exc)[:1800])
    finally:
        child1=resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(native_calls=0 if kernel is None else kernel.calls,
            native_cpu_ns=0 if kernel is None else kernel.native_cpu_ns,
            native_wall_ns=0 if kernel is None else kernel.native_wall_ns,
            cases=[] if q is None else q.cases,self_cpu_seconds=time.process_time()-cpu,
            child_cpu_seconds=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime,
            wall_seconds=time.monotonic()-wall)
        if kernel is not None: kernel.close()
        (args.output/"RESULT.json").write_bytes(canonical(record))
        print(json.dumps({k:v for k,v in record.items() if k not in
            ("cases","profile","source_pins","reused_sources")},sort_keys=True))
    if not record["completed"]: raise SystemExit(1)


if __name__ == "__main__":
    main()

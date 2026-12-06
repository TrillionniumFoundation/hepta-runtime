#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare actual HIA arithmetic with the complete unchanged Rust owner."""
import argparse,hashlib,json,pathlib,random,struct,subprocess,sys,time
sys.dont_write_bytecode=True
MAGIC=int.from_bytes(b"HWCERQ01","little")
STATE_BYTES=968576
def bits(x):return struct.unpack("<Q",struct.pack("<d",x))[0]
def wire(op,a=0,b=0,c=0,body=b""):return struct.pack("<8Q",MAGIC,1,op,a,b,c,0,0)+body
def row(target=1,competitor=2,y=1.0,hidden=None):
    return {"target":target,"competitor":competitor,"multiplier":bits(y),
        "hidden":[bits(x) for x in (hidden if hidden is not None else [0.0]*48+[1.0])]}
def cases():
    out=[]
    def add(name,center,rows):out.append((name,{"center":[bits(x) for x in center],"rows":rows}))
    add("zero",[0.0]*147,[row()])
    c=[0.0]*147;c[48]=-1.0;c[97]=1.0
    add("strict-separation",c,[row()])
    add("zero-multiplier",c,[row(y=0.0),row(y=-0.0)])
    add("signed-zero-center",[-0.0]*147,[row(y=-0.0)])
    add("subnormal-center",[5e-324]*147,[row(y=5e-324)])
    add("maximum-multiplier",c,[row(y=float.fromhex("0x1.fffffffffffffp+1023"))])
    add("minimum-multiplier",c,[row(y=5e-324)])
    add("cancellation",c,[row(),row(target=2,competitor=1)])
    add("noninteger-radius",[0.5]*147,[row(hidden=[-1.0,1.0]*24+[1.0])])
    add("large-safe-center",[float.fromhex("0x1p+980")]*147,[row(y=float.fromhex("0x1p+1000"))])
    add("overflow-center",[float.fromhex("0x1p+1000")]*147,[row()])
    add("nan-center",[float("nan")]+[0.0]*146,[row()])
    add("infinite-center",[float("inf")]+[0.0]*146,[row()])
    add("negative-y",c,[row(y=-1.0)])
    add("infinite-y",c,[row(y=float("inf"))])
    add("invalid-bias",c,[row(hidden=[0.0]*49)])
    add("hidden-over-one",c,[row(hidden=[1.0000000000000002]+[0.0]*47+[1.0])])
    add("same-actions",c,[row(target=2,competitor=2)])
    add("zero-action",c,[row(target=0)])
    add("fourth-action",c,[row(target=4)])
    rng=random.Random(488123)
    for i in range(96):
        scale=rng.randint(-900,900)
        center=[rng.uniform(-1,1)*2.0**scale for _ in range(147)]
        rows=[]
        for j in range(1+i%7):
            a,b=rng.sample((1,2,3),2)
            hidden=[rng.uniform(-1,1) if j%3 else rng.choice((0.0,-0.0,5e-324,-5e-324,1.0,-1.0)) for _ in range(48)]+[1.0]
            rows.append(row(a,b,rng.random()*2.0**rng.randint(-1000,1000),hidden))
        add("random-"+str(i),center,rows)
    add("maximum-rows",c,[row(target=1,competitor=2,y=1.0,hidden=[1.0]*49) for _ in range(8192)])
    return out
ERRORS={1:"certificate requires finite binary64 encodings",2:"certificate center violates the uniform 2^1000 no-overflow guard",
3:"certificate comparison needs distinct WAIT/READ/REPAIR actions",4:"certificate hidden row needs 48 coordinates and an exact +1 bias",
5:"certificate multiplier must be nonnegative",7:"certificate hidden coordinates must have absolute value at most one"}
def native(module,q):
    with module.session(output_capacity=524288,workspace_capacity=STATE_BYTES) as session:
        replies=[]
        def call(v):
            raw=session(v)
            assert len(raw)>=64 and raw[:8]==b"HWCERS01"
            header=struct.unpack("<8Q",raw[:64])
            assert header[1]==1 and header[5]==len(raw)-64 and header[6:]==(0,0)
            replies.append(header)
            return header[2],raw[64:]
        code,_=call(wire(1,147,body=struct.pack("<147Q",*q["center"])))
        if code:return {"error":ERRORS[code]}
        for r in q["rows"]:
            code,_=call(wire(2,r["target"],r["competitor"],r["multiplier"],struct.pack("<49Q",*r["hidden"])))
            if code:return {"error":ERRORS[code]}
        code,payload=call(wire(3))
        assert code==0
        proof=json.loads(payload)
        assert replies[-1][3]==len(q["rows"])
        assert replies[-1][4]==proof["nonzero_multipliers"]
        return {"ok":proof}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("runtime","manifest","oracle","output"):p.add_argument("--"+x,type=pathlib.Path,required=True)
    a=p.parse_args()
    sys.path.insert(0,str(a.runtime/"scripts"))
    from hia_native_loader import NativeModule
    source=a.runtime/"src/mcp/weight_certificate_exact.rs"
    original=source.read_bytes()
    rows=cases()
    inputs=b"".join(json.dumps(q,separators=(",",":")).encode()+b"\n" for _,q in rows)
    expected=subprocess.run([str(a.oracle)],input=inputs,capture_output=True,timeout=180,check=True)
    assert not expected.stderr
    results=[json.loads(s) for s in expected.stdout.splitlines()]
    assert len(results)==len(rows)
    a.output.mkdir(parents=True,exist_ok=True)
    (a.output/"original-inputs.jsonl").write_bytes(inputs)
    (a.output/"original-results.jsonl").write_bytes(expected.stdout)
    observed=[];started=time.monotonic()
    with NativeModule(a.manifest,manifest_sha256=hashlib.sha256(a.manifest.read_bytes()).hexdigest()) as module:
        for (name,q),want in zip(rows,results,strict=True):
            begin=time.monotonic()
            got=native(module,q)
            if got!=want:
                (a.output/"mismatch.json").write_text(json.dumps({"case":name,"input":q,"expected":want,"actual":got},indent=2))
                raise AssertionError("whole original/native result differs: "+name)
            observed.append({"name":name,"seconds":time.monotonic()-begin,"status":"PASS",
                "result_sha256":hashlib.sha256(json.dumps(got,sort_keys=True,separators=(",",":")).encode()).hexdigest()})
            print(name,"PASS",round(observed[-1]["seconds"],4),flush=True)
        # A caller-owned state that was refused on initialization cannot be resumed.
        with module.session(output_capacity=524288,workspace_capacity=STATE_BYTES) as session:
            session(wire(1,147,body=struct.pack("<147Q",*([bits(float("nan"))]+[0]*146))))
            from hia_native_loader import NativeRejected
            try:session(wire(3))
            except NativeRejected:pass
            else:raise AssertionError("refused initialization resumed")
    assert source.read_bytes()==original
    report={"schema":"hepta.runtime.continuation-certificate-arithmetic.native.v1","status":"PASS","cases":observed,
        "whole_original_source_sha256":hashlib.sha256(original).hexdigest(),"manifest_sha256":hashlib.sha256(a.manifest.read_bytes()).hexdigest(),
        "seconds":time.monotonic()-started,"public_handler_qualified":False}
    (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"status":"PASS","cases":len(rows),"seconds":report["seconds"]}),flush=True)
if __name__=="__main__":main()

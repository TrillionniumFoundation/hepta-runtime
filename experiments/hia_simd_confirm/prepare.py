# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build but do not run a fixed Z-only harness with independent column offsets."""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent


def need(ok):
    if not ok:
        raise ValueError("input changed")


def read(path, key):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == key)
    return raw


def main():
    os.environ["TMPDIR"] = os.getcwd()
    rows = json.loads(read(HERE/"cases.json", "599ca77c01f7f24da927f21381719565dd11abf0152f23bb5d2cd81693939e0b"))
    order = json.loads(read(Path("order.json"), "a0047240bad522ecb7767323ec5d12c36dfe8ec6998a2ba877352d3a4857e9c8"))
    old = HERE.parent/"hia_simd_forward"/"prepare.py"
    read(old, "93bac5d5edcb597923324e95aae889dc0ae4dffc2cbf1061101d1d630bd76650")
    hooks = runpy.run_path(str(old))["setup"]()
    change = hooks["change"]
    prior = hooks["build"].__globals__["harness"]
    source = read(Path("compile.py"), "efbf49eae7979ddb00df17a72fee970dcf021093fbabe62de83c8797e42921b5").decode()
    source = change(source, "len(payload)==15", "len(payload)==19")
    source = change(source, "len(symbols)==25", "len(symbols)==29")
    lib = {"__name__": "pinned_suite"}
    exec(compile(source, "compile.py", "exec"), lib)
    lens = ",".join(str(n) for n, *_ in rows)
    shifts = ",".join("{%d,%d,%d}" % (a//4, b//4, z//4) for _, a, b, z in rows)
    context = (
        "constexpr u lengths[]={"+lens+"};\n"
        "constexpr u offsets[][3]={"+shifts+"};\n"
        "u words(u skew,u col){\n"
        "  if(skew<4) return col==6 ? skew : (skew ? (skew+col)%4 : 0);\n"
        "  if(skew>=13) std::abort();\n"
        "  return col<2 ? offsets[skew-4][col] : col==6 ? offsets[skew-4][2] : 0;\n"
        "}"
    )
    need(len(rows) == 9 and all(0 < n <= 131072 and max(x) <= 60 and min(x) >= 0 and
                                all(q % 4 == 0 for q in x) for n, *x in rows))

    def harness(src):
        s = prior(src)
        for a, b in [
            ("impl[5]", "impl[7]"), ('"u2","u4"', '"v4","w4","x4","y4"'),
            ("id=0;id<5", "id=4;id<5"), ("m<5;m++", "m<7;m++"),
            ("cases!=7020", "cases!=1404"), ("cases*5", "cases*7"),
            ("draws[71]", "draws[15]"), ("draws[1+10*group+2*id+mode]", "draws[1+2*group+mode]"),
            ("draws,4,71,stdin)!=71", "draws,4,15,stdin)!=15"),
            ("permutation[]={0,1,2,3,4}", "permutation[]={0,1,2,3,4,5,6}"),
            ("permutation,5", "permutation,7"), ("r<5;r++", "r<7;r++"), ("p<5;p++", "p<7;p++"),
            ("(r+p)%5", "(r+p)%7"),
            ("array<int,40>", "array<int,18>"), ("i=0;i<10", "i=8;i<10"),
            ("for(int j:{0,4,5,8})", "for(int j=0;j<9;j++)"), ("jobs.data(),40", "jobs.data(),18"),
            ("constexpr u lengths[]={N,N+1,N+2,N+3,N,2051,N+7,N+11,N+15};", context),
            ('"base","tail1","tail2","tail3","offset","small","tail7","tail11","tail15"',
             '"c1","c2","c3","c4","c5","c6","c7","c8","c9"'),
            ('"batch","batch_close"', '"edges","ramp"'),
            ("layout==4?1u:0u", "4u+u(layout)"),
            ("out=output+pad+skew", "out=output+pad+words(skew,6)"), (" || skew>=4", " || skew>=13"),
            ("input[k]+pad+(skew ? (skew+k)%4 : 0)", "input[k]+pad+words(skew,k)"),
            ("if (mode==1) { a&=1023; b=a+1; c&=31; d=c+1; e=0; }",
             "if(!edges && mode==0){ if((i&7)==0) a=~u(0); if((i&7)==1) b=0; }\n"
             "      if(!edges && mode==1){ a=seed+3u*i; b=(seed^0xa5a5a5a5u)-7u*i; }")
        ]:
            s = change(s, a, b)
        return s

    def inputs():
        _, batch = hooks["inputs"]()
        reg = batch["files"]["all.inc"]
        sig, = [s for s in reg.splitlines() if "u4_batch_z(" in s]
        more = [sig.replace("u4_batch_z", t+"4_batch_z") for t in "vwxy"]
        batch["files"]["all.inc"] = "\n".join(more)+"\n"+change(
            reg, "u2_batch_z,u4_batch_z}}", "v4_batch_z,w4_batch_z,x4_batch_z,y4_batch_z}}")
        batch["payload"].update(order)
        return lib, batch

    hooks["build"].__globals__.update(harness=harness, inputs=inputs)
    hooks["build"]()
    text = Path("variant.asm").read_text()
    loop = text.split("\n_invokeBlock:\n", 1)[1].split("\n_", 1)[0]
    print("block", sha256(loop.encode()).hexdigest())
    for k in ("loops.cpp", "vector.rs", "order.json", "inputs.json", "repeat.inc", "compile.py"):
        print(k, sha256(Path(k).read_bytes()).hexdigest())


if __name__ == "__main__":
    main()

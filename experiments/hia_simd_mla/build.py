# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check complete MLAs against a separate assembler before linking the test."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
os.umask(0o077)
os.environ["TMPDIR"] = os.getcwd()


def check(ok):
    if not ok:
        raise ValueError("invalid MLA experiment")


def pin(path, key):
    body = path.read_bytes()
    check(hashlib.sha256(body).hexdigest() == key)
    return body


def oracle(width):
    steps = 4*width
    code = [".text", "movi v16.8h, #1", f"cmp x7, #{steps}", "b.lo Ltail", "Lwide:"]
    for col in range(2):
        for i in range(0, width, 2):
            n = col*width+i
            code.append(f"ldp q{n}, q{n+1}, [x{col}], #32")
    for j in range(width):
        code.append(f"mla v{width+j}.4s, v{j}.4s, v16.4s")
    for j in range(width, 2*width, 2):
        code.append(f"stp q{j}, q{j+1}, [x6], #32")
    code.extend([f"sub x7, x7, #{steps}", f"cmp x7, #{steps}", "b.hs Lwide", "Ltail:",
                 "cmp x7, #4", "b.lo Lsmall", "Lq:", "ldr q0, [x0], #16", "ldr q1, [x1], #16",
                 "mla v1.4s, v0.4s, v16.4s", "str q1, [x6], #16", "sub x7, x7, #4", "cmp x7, #4",
                 "b.hs Lq", "Lsmall:", "cbz x7, Ldone", "Ls:", "ldr s0, [x0], #4", "ldr s1, [x1], #4",
                 "mla v1.4s, v0.4s, v16.4s", "str s1, [x6], #4", "subs x7, x7, #1", "b.ne Ls",
                 "Ldone:", "ret"])
    out = f"check{width}.o"
    subprocess.run(["/usr/bin/clang", "-c", "-x", "assembler", "-", "-o", out],
                   input=("\n".join(code)+"\n").encode(), check=True, timeout=10)
    obj = Path(out).read_bytes()
    size, offset = struct.unpack_from("<QI", obj, 32+72+40)
    return obj[offset:offset+size]


def main():
    check(__debug__ and sys.platform == "darwin" and os.uname().machine == "arm64")
    pin(Path("compact.hepta"), "8f8fa48c002a510d63b7e9eed4e619fe773e2bf7da65bd3f6c9bf511b5c9960a")
    extras = json.loads(pin(Path("compact.json"), "41e77765ecce2e5b207c6bcca484e9b2676a7b5e62be8c6cb659ac894a52d762"))
    for w in (2, 4):
        candidate = extras[f"m{w}_batch_z"]
        check(oracle(w) == struct.pack("<"+"I"*len(candidate["words"]), *candidate["words"]))
    prep = ROOT/"hia_simd_forward"/"prepare.py"
    pin(prep, "93bac5d5edcb597923324e95aae889dc0ae4dffc2cbf1061101d1d630bd76650")
    controls = runpy.run_path(str(prep))["setup"]()
    change = controls["change"]
    prior = controls["build"].__globals__["harness"]
    compiler = pin(Path("compile.py"), "efbf49eae7979ddb00df17a72fee970dcf021093fbabe62de83c8797e42921b5").decode()
    compiler = change(compiler, "len(payload)==15", "len(payload)==17")
    compiler = change(compiler, "len(symbols)==25", "len(symbols)==27")
    env = {"__name__": "fixed_test_driver"}
    exec(compile(compiler, "compile.py", "exec"), env)

    def harness(src):
        s = prior(src)
        for a, b in [
            ("impl[5]", "impl[7]"), ('"u2","u4"', '"u2","u4","m2","m4"'),
            ("groups=7;", "groups=14;"), ("id=0;id<5", "id=4;id<5"), ("m<5;m++", "m<7;m++"),
            ("cases!=7020", "cases!=1404"), ("cases*5", "cases*7"),
            ("draws[71]", "draws[29]"), ("draws[1+10*group+2*id+mode]", "draws[1+2*group+mode]"),
            ("draws,4,71,stdin)!=71", "draws,4,29,stdin)!=29"),
            ("permutation[]={0,1,2,3,4}", "permutation[]={0,1,2,3,4,5,6}"),
            ("permutation,5", "permutation,7"), ("r<5;r++", "r<7;r++"), ("p<5;p++", "p<7;p++"),
            ("(r+p)%5", "(r+p)%7"),
            ("array<int,40>", "array<int,8>"), ("i=0;i<10", "i=8;i<10"), ("jobs.data(),40", "jobs.data(),8")
        ]:
            s = change(s, a, b)
        return s

    def inputs():
        _, batch = oldinputs()
        reg = batch["files"]["all.inc"]
        additional = [s.replace("u2_batch_z", "m2_batch_z").replace("u4_batch_z", "m4_batch_z")
                      for s in reg.splitlines() if "_batch_z(" in s and ("u2_" in s or "u4_" in s)]
        check(len(additional) == 2)
        batch["files"]["all.inc"] = "\n".join(additional)+"\n"+change(
            reg, "u2_batch_z,u4_batch_z}}", "u2_batch_z,u4_batch_z,m2_batch_z,m4_batch_z}}")
        batch["payload"].update(extras)
        return env, batch

    oldinputs = controls["inputs"]
    ctx = controls["build"].__globals__
    ctx.update(inputs=inputs, harness=harness)
    controls["build"]()


if __name__ == "__main__":
    main()

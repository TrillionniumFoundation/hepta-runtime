# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create independent Apple assembly for four layouts and reuse the fixed timing suite."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
PAIR = HERE.parent / "hia_simd_pair"


def reference(kind):
    low_input = kind in "wy"
    low_output = kind in "xy"
    offsets = [(0, low_input), (1, low_input), (6, low_output)]
    code = [".text"] + [f"add x{i}, x{i}, #{32*low}" for i, low in offsets]
    code += ["movi v16.8h, #1", "subs x7, x7, #16", "b.lo Lrestore", "Lwide:"]
    for (i, low), first in zip(offsets, [0, 4, 4]):
        op = "ldp"
        if i == 6:
            op = "stp"
            code += [f"mla v{n+4}.4s, v{n}.4s, v16.4s" for n in range(4)]
        reverse = i == 6 and low_input != low_output
        a, b = (first+2, first) if reverse else (first, first+2)
        code += [f"{op} q{a}, q{a+1}, [x{i}, #{-32 if low else 32}]",
                 f"{op} q{b}, q{b+1}, [x{i}], #64"]
    code += ["subs x7, x7, #16", "b.hs Lwide", "Lrestore:", "add x7, x7, #16"]
    code += [f"sub x{i}, x{i}, #{32*low}" for i, low in offsets]
    path = Path("reference-"+kind+".o")
    if path.exists():
        raise ValueError("need fresh directory")
    subprocess.run(["/usr/bin/clang", "-c", "-x", "assembler", "-", "-o", str(path)],
                   input=("\n".join(code)+"\n").encode(), timeout=10, check=True)
    obj = path.read_bytes()
    size, start = struct.unpack_from("<QI", obj, 32+72+40)
    if size != 22*4:
        raise ValueError("unexpected prologue or branch size")
    return obj[start:start+size] + tail


def build():
    global tail
    source = (PAIR/"build.py").read_bytes()
    if sha256(source).hexdigest() != "5f736dc9f0722f9f2b5b339a92668ca33e7f01c76d91aef93deb10c3c7cc9635":
        raise ValueError("paired suite changed")
    # Bind to the four new plans. Preserve all surrounding benchmark code.
    body = source.decode()
    for a, b in [
        ("paired.hepta", "order.hepta"), ("paired.json", "order.json"),
        ("7d189997b155350696efa3b09d7765265232f4aebc4e8f3ce974017120a5b8a1",
         "3b1264037d0060624f524d382e62edce1cecb8547c1a435500a0689c03ef5d7d"),
        ("94cb6043cebca52c4beb3057a33cf8428f0d7fd0920300d54948a52ea84593f8",
         "a0047240bad522ecb7767323ec5d12c36dfe8ec6998a2ba877352d3a4857e9c8"),
        ('oracle(kind) == struct.pack("<33I"', 'reference(kind) == struct.pack("<39I"'),
        ("mpqr", "vwxy"),
        ('("m4", (13, 6)), ("p4", (13, 3)), ("q4", (12, 6)), ("r4", (12, 3))',
         '("v4", (12, 3)), ("w4", (12, 3)), ("x4", (12, 3)), ("y4", (12, 3))'),
        ('"m4","p4","q4","r4"', '"v4","w4","x4","y4"'),
        ("m4_batch_z,p4_batch_z,q4_batch_z,r4_batch_z", "v4_batch_z,w4_batch_z,x4_batch_z,y4_batch_z")
    ]:
        if a not in body:
            raise ValueError(a)
        body = body.replace(a, b)
    env = dict(__name__="order_driver", __file__=__file__, reference=reference)
    exec(compile(body, "pair_driver.py", "exec"), env)
    # The last 17 words are the unchanged cleanup path. Assemble them independently as before.
    tail = env["oracle"]("r")[-68:]
    env["build"]()


if __name__ == "__main__":
    build()

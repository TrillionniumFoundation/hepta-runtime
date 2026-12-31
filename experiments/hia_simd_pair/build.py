# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Assemble a distinct mnemonic oracle, retain the existing seven-way Z benchmark."""
from hashlib import sha256
from pathlib import Path
import json
import os
import runpy
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
PREV = ROOT/"hia_simd_mla"


def need(ok):
    if not ok:
        raise ValueError("invalid trial")


def pin(path, stamp):
    body = path.read_bytes()
    need(sha256(body).hexdigest() == stamp)
    return body


def replace(source, old, new):
    need(source.count(old) == 1)
    return source.replace(old, new)


def oracle(kind):
    pair = kind in ("p", "r")
    fold = kind in ("q", "r")
    code = [".text", "movi v16.8h, #1", "subs x7, x7, #16" if fold else "cmp x7, #16",
            "b.lo Lrestore", "Lwide:"]
    for op, reg, addr in (("ldp", 0, 0), ("ldp", 4, 1), ("stp", 4, 6)):
        if op == "stp":
            code.extend(f"mla v{i+4}.4s, v{i}.4s, v16.4s" for i in range(4))
        for slot in range(2):
            i = reg+2*slot
            access = "], #32" if not pair else (", #32]" if slot == 0 else "], #64")
            code.append(f"{op} q{i}, q{i+1}, [x{addr}{access}")
    if fold:
        code += ["subs x7, x7, #16", "b.hs Lwide", "Lrestore:", "add x7, x7, #16"]
    else:
        code += ["sub x7, x7, #16", "cmp x7, #16", "b.hs Lwide", "Lrestore:"]
    code += ["cmp x7, #4", "b.lo Lsmall", "Lq:", "ldr q0, [x0], #16", "ldr q1, [x1], #16",
             "mla v1.4s, v0.4s, v16.4s", "str q1, [x6], #16", "sub x7, x7, #4", "cmp x7, #4",
             "b.hs Lq", "Lsmall:", "cbz x7, Ldone", "Ls:", "ldr s0, [x0], #4", "ldr s1, [x1], #4",
             "mla v1.4s, v0.4s, v16.4s", "str s1, [x6], #4", "subs x7, x7, #1", "b.ne Ls",
             "Ldone:", "ret"]
    path = Path("ref-"+kind+".o")
    need(not path.exists())
    subprocess.run(["/usr/bin/clang", "-c", "-x", "assembler", "-", "-o", str(path)],
                   input=("\n".join(code)+"\n").encode(), check=True, timeout=10)
    obj = path.read_bytes()
    size, offset = struct.unpack_from("<QI", obj, 32+72+40)
    return obj[offset:offset+size]


def build():
    os.umask(0o077)
    os.environ["TMPDIR"] = os.getcwd()
    need(__debug__ and sys.platform == "darwin" and os.uname().machine == "arm64")
    pin(Path("paired.hepta"), "7d189997b155350696efa3b09d7765265232f4aebc4e8f3ce974017120a5b8a1")
    extra = json.loads(pin(Path("paired.json"), "94cb6043cebca52c4beb3057a33cf8428f0d7fd0920300d54948a52ea84593f8"))
    for kind in "mpqr":
        need(oracle(kind) == struct.pack("<33I", *extra[kind+"4_batch_z"]["words"]))

    # Keep the fixed count, distribution, offsets, warmup and timing driver.
    # Adapt only object counts and the four entries following the controls.
    source = pin(PREV/"build.py", "4d12f4ca868690b54dfaece798d79f97ada38459177aa4ce8145fb0abbea6a9f").decode()
    start = source.index("    prep = ROOT")
    end = source.index('if __name__ == "__main__":')
    body = "def driver(extras):\n"+source[start:end]
    for old, new in [
        ("len(payload)==17", "len(payload)==19"), ("len(symbols)==27", "len(symbols)==29"),
        ('"u2","u4","m2","m4"', '"m4","p4","q4","r4"'),
        ("u2_batch_z,u4_batch_z,m2_batch_z,m4_batch_z}}", "m4_batch_z,p4_batch_z,q4_batch_z,r4_batch_z}}")
    ]:
        body = replace(body, old, new)
    a, b = body.index("        additional ="), body.index('        batch["files"]["all.inc"] =')
    body = body[:a]+('        sig, = [s for s in reg.splitlines() if "u4_batch_z(" in s]\n'
                     '        additional = [sig.replace("u4_batch_z", tag+"4_batch_z") for tag in "mpqr"]\n')+body[b:]
    namespace = dict(ROOT=ROOT, runpy=runpy, pin=pin, Path=Path)
    exec(compile(body, "seven_methods.py", "exec"), namespace)
    namespace["driver"](extra)
    text = Path("variant.asm").read_text()
    counted = text.split("\n_invokeBlock:\n", 1)[1].split("\n_", 1)[0]
    print("invokeBlock", sha256(counted.encode()).hexdigest())
    pin(PREV/"loops.py", "31bc8cd5d8446957c6eb5f9fc7d3ad90bbe33de622e0e55c495ca165dc202356")
    analyze = runpy.run_path(str(PREV/"loops.py"))["analyze"]
    report = {}
    for kind, expected in (("m4", (13, 6)), ("p4", (13, 3)), ("q4", (12, 6)), ("r4", (12, 3)),
                           ("rust", (12, 3)), ("cpp", (12, 3)), ("hia", (9, 3))):
        raw = text.split("\n_"+kind+"_batch_z:\n", 1)[1].split("\n_", 1)[0]
        loop = analyze(raw, 4 if kind == "hia" else 16)
        need((loop["instructions"], loop["pointerWritebacks"]) == expected)
        report[kind] = loop
    with Path("linked.json").open("x") as f:
        print(json.dumps(report, indent=2, sort_keys=True), file=f)
    print("linked.json", sha256(Path("linked.json").read_bytes()).hexdigest())


if __name__ == "__main__":
    build()

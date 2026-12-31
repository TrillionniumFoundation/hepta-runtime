# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independently decode machine words with NZCV-dependent operations."""
import hashlib
import json
import sys
from pathlib import Path

import z3 as z

base = Path(__file__).resolve().parents[1] / "hia_flow_plans"
if hashlib.sha256((base / "prove.py").read_bytes()).hexdigest() != (
        "8fe3579681ebd01a714e3e66628322548bb7c97612a555600aab47b3be6669e7"):
    raise ValueError("unexpected Core interpreter")
sys.path.insert(0, str(base))
from prove import need, check, returns


def conditions(zero, carry):
    return {0: zero, 1: z.Not(zero), 2: carry, 3: z.Not(carry),
            8: z.And(carry, z.Not(zero)), 9: z.Or(z.Not(carry), zero)}


def machine(words, inputs):
    # Decode read-back little-endian words independently of the plan parser.
    need(words[-1] == 0xd65f03c0, "ret x30")
    reg = dict(enumerate(inputs))
    flags = {}
    for w in words[:-1]:
        d, n, m, k = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 10 & 31
        if w & 0xffe0fc00 == 0x2b000000:
            need(d < 10, "adds destination")
            x, y = reg[n], reg[m]
            reg[d] = x + y
            flags = conditions(reg[d] == 0, z.ULT(reg[d], x))
            continue
        if w & 0xfffffc00 == 0x5a9f3000:
            need(d < 10, "sat.hs destination")
            reg[d] = z.If(flags[2], z.BitVecVal(-1, 32), reg[n])
            continue
        if w & 0xffe00c10 == 0x7a400000:
            need(len(flags) == 6, "conditional compare requires Z and C")
            x, y = reg[n], reg[m]
            take = flags[w >> 12 & 15]
            flags = conditions(z.If(take, x == y, bool(w & 4)),
                               z.If(take, z.UGE(x, y), bool(w & 2)))
            continue
        if w & 0xffe0fc1f == 0x6b00001f:  # CMP Wn, Wm
            x, y = reg[n], reg[m]
            flags = {0: x == y, 1: x != y, 2: z.UGE(x, y), 3: z.ULT(x, y),
                     8: z.UGT(x, y), 9: z.ULE(x, y)}
            continue
        if w & 0xfffffc1f == 0x7200001f:  # TST Wn, #1
            t = reg[n] & 1
            flags = {0: t == 0, 1: t != 0}
            continue
        need(d < 10, "destination")
        if w & 0xffffffe0 == 0x12800000:
            reg[d] = z.BitVecVal(-1, 32)
            continue
        x, y = reg[n], reg[m]
        if w & 0xffe00c00 == 0x1a800000:
            value = z.If(flags[w >> 12 & 15], x, y)
        elif w & 0xffe08000 == 0x0b000000:
            value = x + (y << k)
        elif w & 0xffe08000 == 0x4b000000:
            value = x - (y << k)
        elif w & 0xffe0fc00 == 0x1b007c00:
            value = x * y
        elif w & 0xffe0fc00 == 0x4a000000:
            value = x ^ y
        elif w & 0xffe0fc00 == 0x2a000000:
            value = x | y
        elif w & 0xffe0fc00 == 0x0a200000:
            value = x & ~y
        else:
            raise ValueError(hex(w))
        reg[d] = value
    return reg[0]


def prove(case):
    key = case["key"]
    words = [int(w, 16) for w in case["words"]]
    inputs = [z.BitVec(p["name"], 32) for p in case["program"]["params"]]
    need(len(inputs) == case["arity"], "arity")
    exits, unfinished = returns(case["program"], inputs)
    check(unfinished, z.unsat, "no unfinished paths")
    check(z.Not(z.Or(*[g for g, _ in exits])), z.unsat, "total")
    if key == "loop":
        # One fewer block must leave at least one satisfiable path unfinished.
        _, short = returns(case["program"], inputs, limit=33)
        check(short, z.sat, "truncation control")

    def unequal(candidate):
        actual = machine(candidate, inputs)
        return z.Or(*[z.And(g, actual != expected) for g, expected in exits])

    check(unequal(words), z.unsat, "return equality " + key)
    mutant = words.copy()
    # Invert the final CSEL predicate or replace the last ADD by SUB.
    if key == "late":
        mutant[0] ^= 0x10000  # Change second addend from w1 to w0.
    else:
        mutant[-2] ^= 0x40000000 if key == "edit" else 0x1000
    model = check(unequal(mutant), z.sat, "mutated " + key)
    witness = [model.eval(x, model_completion=True).as_long() for x in inputs]
    check(z.And(unequal(mutant), *[x == v for x, v in zip(inputs, witness)]),
          z.sat, "witness replay")
    print("HIA-FLOW", key, "unsat mismatch, total, bound; mutant", witness)
    return (f"theorem fixture_{key} : RegFrame.contract {len(inputs)} "
            f"[{','.join(case['words'])}] := RegFrame.sound (by decide +kernel)\n"
            f"#print axioms fixture_{key}\n")


def main():
    frame, dest = map(Path, sys.argv[1:])
    code = frame.read_bytes()
    need(hashlib.sha256(code).hexdigest() ==
         "6bd8af59d599c2c480c9d8f12f9d6335be817541ae6a8417f6f3d99619e419e2", "frame")
    raw = Path(__file__).with_name("bindings.json").read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         "3720648274fd8e121a46165c3dd6ba520fb97b08c1847b1570e37e3abdecbaf2", "binding")
    cases = json.loads(raw)["cases"]
    proofs = [prove(case) for case in cases]
    with dest.open("xb") as file:
        file.write(code + b"\nset_option maxHeartbeats 3000000\n" + "".join(proofs).encode())


if __name__ == "__main__":
    main()

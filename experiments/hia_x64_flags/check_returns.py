# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read ten fixed x86 instruction streams directly, then compare to Core."""
import hashlib
import json
import sys
from pathlib import Path

import z3 as z


def sha(data):
    return hashlib.sha256(data).hexdigest()


def low(v, n):
    return z.Extract(n - 1, 0, v)


def replace(v, x, offset, n):
    mask = (2**n - 1) << offset
    return (v & ~mask) | (z.ZeroExt(32 - n, x) << offset)


def body(code, params, win):
    # The bounded reader implements only encodings in the frozen leaves.
    # No implicit zero for an undefined byte/register or a missing flag.
    params_at = [1, 2, 8, 9] if win else [7, 6, 2, 1, 8, 9]
    volatile = {0, 1, 2, 8, 9, 10, 11} if win else {0, 1, 2, 6, 7, 8, 9, 10, 11}
    scratch = range(8, 28) if win else range(-24, -4)
    mem, reg = {}, {}
    reads, writes = set(), set()
    carry = zero = None

    def store(offset, value):
        for i in range(value.size() // 8):
            mem[offset + i] = z.Extract(8*i + 7, 8*i, value)

    def load(offset, width):
        arr = [mem[offset + i] for i in range(width // 8)]
        return arr[0] if width == 8 else z.Concat(*reversed(arr))

    def put(r, value, width=32):
        need(r in volatile and value.size() == width, "volatile register")
        reg[r] = value if width == 32 else replace(reg[r], value, 0, width)

    pc_in = z.BitVec("return_address", 64)
    store(0, pc_in)
    for i, x in enumerate(params):
        if i < len(params_at):
            put(params_at[i], x)
        else:
            need(win and 4 <= i < 6, "arguments")
            store(8*(i+1), x)

    pos = 0

    def take(n=1):
        nonlocal pos
        pos += n
        need(pos <= len(code), "truncated")
        return int.from_bytes(code[pos-n:pos], "little")

    while pos < len(code):
        op = take()
        if op == 0xc3:
            need(pos == len(code), "terminal RET")
            return reg[0], load(0, 64) != pc_in, sorted(reads), sorted(writes)
        if op == 0xb8:
            put(0, z.BitVecVal(take(4), 32))
            continue
        if op == 0xa8:
            zero, carry = (low(reg[0], 8) & take()) == 0, z.BoolVal(False)
            continue
        if op == 0xf7:
            need(take() == 0xd0, "NOT eax")
            put(0, ~reg[0])
            continue
        if op == 0xc1:
            need(take() == 0xe0, "SHL eax")
            k = take()
            need(0 < k < 32, "count")
            carry = z.Extract(32-k, 32-k, reg[0]) == 1
            put(0, reg[0] << k)
            zero = reg[0] == 0
            continue
        half = op == 0x66
        if half:
            op = take()
        rex = op if op in (0x41, 0x44) else 0
        if rex:
            need(not half, "unexpected REX")
            op = take()
        if op == 0x0f:
            op = 0x0f00 + take()
        modrm = take()
        if op in (0x0f92, 0x0f93, 0x0f94):
            need(not rex and not half, "SETcc prefix")
            high = op == 0x0f94
            need(modrm == (0xc4 if high else 0xc0), "SETcc AL/AH")
            pred = zero if high else carry
            need(pred is not None, "undefined SETcc flag")
            if op == 0x0f93:
                pred = z.Not(pred)
            bit = z.If(pred, z.BitVecVal(1, 8), z.BitVecVal(0, 8))
            put(0, replace(reg[0], bit, 8 if high else 0, 8))
            continue
        need(not half or op in (0xc7, 0x89, 0x83, 0x0f44, 0x0f45), "word form")
        width = 16 if half else (8 if op == 0x80 else 32)
        dst = (modrm >> 3 & 7) + (8 if rex & 4 else 0)
        src = (modrm & 7) + (8 if rex & 1 else 0)
        stack = modrm & 0xc7 == 0x44
        if stack:
            need(not rex & 1 and take() == 0x24, "stack SIB")
            offset = (take() + 128) % 256 - 128
            region = range(offset, offset + width // 8)
        else:
            need(modrm >> 6 == 3, "address form")

        if op in (0x89, 0xc7):
            if op == 0xc7:
                need(stack and dst == 0 and half, "word immediate")
                value = z.BitVecVal(take(2), 16)
            else:
                value = low(reg[dst], width)
            if stack:
                need(all(i in scratch for i in region), "stack write")
                writes.update(region)
                store(offset, value)
            else:
                put(src, value, width)
            continue
        if stack:
            reads.update(region)
            y = load(offset, width)
        else:
            y = low(reg[src], width)
        if op == 0x8b:
            put(dst, y)
            continue
        if op in (0x80, 0x83):
            need(stack and dst == 7 and take() == 1, "cmp immediate")
            carry, zero = z.ULT(y, 1), y == 1
            continue
        x = low(reg[dst], width)
        if op in (0x0f44, 0x0f45):
            need(zero is not None, "undefined Z")
            put(dst, z.If(zero if op == 0x0f44 else z.Not(zero), y, x), width)
            continue
        if op == 0x3b:
            carry, zero = z.ULT(x, y), x == y
            continue
        if op == 0x0faf:
            put(dst, x*y)
            # Require a new producer before another flag read.
            zero = carry = None
            continue
        if op == 0x03:
            result = x + y
            carry = z.ULT(result, x)
        elif op == 0x2b:
            result, carry = x - y, z.ULT(x, y)
        else:
            need(op in (0x0b, 0x23, 0x33), "logical operation")
            result = {0x0b: x | y, 0x23: x & y, 0x33: x ^ y}[op]
            carry = z.BoolVal(False)
        zero = result == 0
        put(dst, result)
    raise ValueError("missing RET")


def prove(raw, bound):
    need(sha(raw) == "3ce19e9fa27bd6d590d9fc64af825f5092aa13ab32ecfee2ffbc9a3a1563511a",
         "x64 bodies")
    need(sha(bound) == "3720648274fd8e121a46165c3dd6ba520fb97b08c1847b1570e37e3abdecbaf2",
         "Core")
    rows = json.loads(raw)["records"]
    cases = json.loads(bound)["cases"]
    need(len(rows) == 10 and len(cases) == 5, "manifest")
    controls = 0
    for index, case in enumerate(cases):
        inputs = [z.BitVec(p["name"], 32) for p in case["program"]["params"]]
        outputs, unfinished = returns(case["program"], inputs)
        check(unfinished, z.unsat, "unfinished path")
        check(z.Not(z.Or(*[g for g, _ in outputs])), z.unsat, "no return")
        if case["key"] == "loop":
            check(returns(case["program"], inputs, 33)[1], z.sat, "short bound")
        for win in (False, True):
            row = rows[2*index + int(win)]
            target = "x86_64-pc-windows-msvc" if win else "x86_64-unknown-linux-gnu"
            need(row["target"] == target and all(case[k] == row[k] for k in
                 ("key", "name", "source", "core", "plan")), "cross reference")
            code = bytes.fromhex(row["code"])
            need(len(code) == row["length"], "length")

            def mismatch(data):
                result, changed, reads, writes = body(data, inputs, win)
                need(reads == row["reads"] and writes == row["writes"], "footprint")
                return z.Or(changed, *[z.And(g, result != y) for g, y in outputs])

            check(mismatch(code), z.unsat, "return or address mismatch")
            mutant = bytearray(code)
            if case["key"] == "edit":
                mutant[mutant.index(0x03)] = 0x2b  # ADD to SUB
            else:
                mutant[mutant.rindex(b"\x0f\x45")+1] = 0x44  # CMOVNE to CMOVE
            different = mismatch(mutant)
            model = check(different, z.sat, "mutant")
            witness = [model.eval(x, model_completion=True).as_long() for x in inputs]
            check(z.And(different, *[x == v for x, v in zip(inputs, witness)]),
                  z.sat, "witness replay")
            # Negative checks never go to the linker or the processor.
            bad = [code[:-1], code[:-2] + bytes([code[-2] | 3, 0xc3])]  # no RET or write EBX
            if case["key"] == "logic":
                invalid = bytearray(code)
                invalid[code.index(b"\x89\x44\x24")+3] = 0  # outside scratch
                bad.append(invalid)
            for candidate in bad:
                try:
                    body(candidate, inputs, win)
                except ValueError as error:
                    need(str(error) in ("missing RET", "volatile register", "stack write"),
                         "control reason")
                    controls += 1
                else:
                    raise ValueError("shape control")
            print("HIA-X64-RETURN", target, case["name"], "unsat mismatch; mutant", witness)
    need(controls == 22, "shape controls")
    print("HIA-X64-PROOF", len(rows), "equivalent,", controls, "shape refusals")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    core = here.parent / "hia_flow_plans"
    if sha((core / "prove.py").read_bytes()) != (
            "8fe3579681ebd01a714e3e66628322548bb7c97612a555600aab47b3be6669e7"):
        raise ValueError("unexpected Core interpreter")
    sys.path.insert(0, str(core))
    from prove import need, check, returns

    prove((here / "results.json").read_bytes(),
          (here.parent / "hia_arm64_flags" / "bindings.json").read_bytes())

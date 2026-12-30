# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Symbolic readback of the typed emitter's pure acyclic ARM64 subset."""
from struct import iter_unpack
import z3 as z

from objects import inspect, require


def value(x):
    return z.BitVecVal(x, 64)


def signed(k, width):
    return k if k < 1 << (width-1) else k-(1 << width)


def model(obj, public, inputs):
    text, symbols = inspect(obj)
    require([name for name, r in symbols.items() if r[2]] == [public], "export")
    words = [w for w, in iter_unpack("<I", text)]
    first = symbols[public][0] // 4
    starts = {s // 4 for s, _, _ in symbols.values()}
    traces = []
    steps = peak = calls = 0
    initial = {i: val for i, val in enumerate(inputs)}
    initial[30] = -1
    # Each BL records the expected link register and caller stack boundary.
    work = [(first, 0, initial, {}, ((-1, 0),), z.BoolVal(True), None)]
    while work:
        pc, sp, reg, memory, stack, cond, flags = work.pop()
        while True:
            steps += 1
            require(steps <= 24000 and 0 <= pc < len(words), "instruction budget")
            ins = words[pc]
            hop = pc+1
            rd, rn = ins & 31, (ins >> 5) & 31
            if ins == 0xd14007ff:
                sp -= 4096
                peak = max(peak, -sp)
                require(peak <= 96*4096, "stack bound")
            elif ins & 0xffc003ff == 0x914003ff:
                count = (ins >> 10) & 4095
                require(count and sp + count*4096 == stack[-1][1], "balanced stack")
                sp += count*4096
                memory = {p: v for p, v in memory.items() if p >= sp}
            elif ins & 0xffc003e0 in (0xf90003e0, 0xf94003e0):
                addr = sp + 8*((ins >> 10) & 4095)
                require((rd == 30 or rd < 6) and sp <= addr < stack[-1][1], "local")
                if ins & (1 << 22):
                    reg[rd] = memory[addr]
                else:
                    memory[addr] = reg[rd]
            elif ins == 0xd65f03c0:
                link, base = stack[-1]
                require(sp == base and type(reg[30]) is int and reg[30] == link, "return")
                if link == -1:
                    require(len(stack) == 1 and z.is_bv(reg[0]), "root")
                    traces.append((cond, z.Extract(31, 0, reg[0])))
                    break
                hop, stack = link, stack[:-1]
            elif ins >> 26 in (5, 37):
                target = pc + signed(ins & 0x3ffffff, 26)
                if ins >> 26 == 37:
                    require(target in starts and len(stack) < 16, "call")
                    stack += ((pc+1, sp),)
                    calls += 1
                    reg[30] = pc+1
                hop = target
            elif ins & 0xff00001f == 0xb4000000:
                delta = signed((ins >> 5) & 524287, 19)
                test = reg[0] == 0
                require(len(work)+len(traces) < 127, "branch count")
                work.append((pc+delta, sp, reg.copy(), memory.copy(), stack, z.And(cond, test), flags))
                cond = z.And(cond, z.Not(test))
            elif ins & 0xff80001f in (0xd2800000, 0xf2800000):
                shift = 16*((ins >> 21) & 3)
                part = value(((ins >> 5) & 65535) << shift)
                reg[0] = part if ins >> 24 == 210 else ((reg[0] & value(~(65535 << shift))) | part)
            elif ins & 0xffff0000 == 0xd3400000:
                width = 1 + ((ins >> 10) & 63)
                require(width in (1, 8, 32) and rn == rd < 6, "zero extend")
                reg[rd] = reg[rd] & value((1 << width)-1)
            elif ins in (0xeb01001f, 0xf100001f):
                flags = reg[0], (reg[1] if ins == 0xeb01001f else value(0))
            elif ins & 0xffff0fff == 0x9a9f07e0:
                a, b = flags
                test = {0: a == b, 1: a != b, 2: z.UGE(a,b), 3: z.ULT(a,b),
                        8: z.UGT(a,b), 9: z.ULE(a,b)}[((ins >> 12) & 15) ^ 1]
                reg[0] = z.If(test, value(1), value(0))
            elif ins == 0x9a821020:
                a, b = flags
                reg[0] = z.If(a != b, reg[1], reg[2])
            elif ins == 0xaa2003e0:
                reg[0] = ~reg[0]
            else:
                a, b = reg[0], reg[1]
                reg[0] = {0x8b010000: a+b, 0xcb010000: a-b, 0x9b017c00: a*b,
                          0xca010000: a^b, 0x8a010000: a&b, 0xaa010000: a|b}[ins]
            pc = hop
    require(traces, "returns")
    return traces, dict(paths=len(traces), steps=steps, peak_stack=peak, calls=calls)

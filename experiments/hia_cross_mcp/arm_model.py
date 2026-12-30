# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed u32 flow functions only. Model actual AArch64 .text words."""
from struct import iter_unpack
import z3 as z


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def stop(visits, label, path):
    # A 33rd visit is permitted only when the accumulated guard is impossible.
    if visits.get(label, 0) < 32:
        return False
    solver = z.Solver()
    solver.set(timeout=5000)
    solver.add(path)
    need(solver.check() == z.unsat, "unresolved visit bound")
    return True


def cc(code, a, b):
    predicates = {0: a == b, 1: a != b, 2: z.UGE(a, b), 3: z.ULT(a, b),
                  8: z.UGT(a, b), 9: z.ULE(a, b)}
    return predicates[code]


def model(data, args):
    words = [x for x, in iter_unpack("<I", data)]
    need(words[0] == 0xd10903ff, "allocate 576 bytes")
    pending = [(1, dict(enumerate(args)), {}, z.BoolVal(True), {})]
    paths, covered = [], {0}
    while pending:
        pc, regs, frame, path, seen = pending.pop()
        while True:
            need(0 < pc < len(words), "flow range")
            if stop(seen, pc, path):
                break
            seen = dict(seen)
            seen[pc] = seen.get(pc, 0) + 1
            visited = {pc}
            ins, step = words[pc], 1
            if ins == 0x910903ff:
                need(words[pc+1] == 0xd65f03c0, "return")
                covered.update((pc, pc+1))
                paths.append((path, regs[0]))
                break
            if ins >> 26 == 5:  # Unconditional B, relative to current word.
                step = (ins & 0x1ffffff) - (ins & 0x2000000)
            elif ins & 0xff00001f == 0x34000009:  # CBZ W9
                off = (ins >> 5 & 0x3ffff) - (ins >> 5 & 0x40000)
                zero = regs[9] == 0
                pending.append((pc+off, regs.copy(), frame.copy(), z.And(path, zero), seen))
                path = z.And(path, z.Not(zero))
            elif ins & 0xffc003e0 in (0xb90003e0, 0xb94003e0):
                reg, offset = ins & 31, (ins >> 10 & 4095)*4
                need(offset < 576 and reg in (0, 1, 2, 3, 4, 5, 9, 10, 11), "stack slot")
                if ins >> 22 & 1:
                    regs[reg] = frame[offset]
                else:
                    frame[offset] = regs[reg]
            elif ins & 0xffe0001f == 0x52800009:
                hi = words[pc+1]
                need(hi & 0xffe0001f == 0x72a00009, "MOVZ and MOVK")
                regs[9] = z.BitVecVal((ins >> 5 & 65535) | ((hi >> 5 & 65535) << 16), 32)
                step = 2
            elif ins == 0x6b0a013f:
                follow = words[pc+1]
                need(follow & 0xffff0fff == 0x1a9f07e9, "CMP and CSET")
                test = cc((follow >> 12 & 15) ^ 1, regs[9], regs[10])
                regs[9] = z.If(test, z.BitVecVal(1, 32), z.BitVecVal(0, 32))
                step = 2
            elif ins == 0x7100013f:
                need(words[pc+1] == 0x1a8b1149, "CMP and CSEL")
                regs[9] = z.If(regs[9] != 0, regs[10], regs[11])
                step = 2
            elif ins == 0x2a2903e9:
                regs[9] = ~regs[9]
            elif ins == 0x52000129:
                regs[9] ^= 1
            else:
                a, b = regs[9], regs[10]
                ops = {0x0b0a0129: a+b, 0x4b0a0129: a-b, 0x1b0a7d29: a*b,
                       0x0a0a0129: a & b, 0x2a0a0129: a | b, 0x4a0a0129: a ^ b}
                need(ins in ops, "unexpected 0x%08x" % ins)
                regs[9] = ops[ins]
            if step == 2 and ins >> 26 != 5:
                visited.add(pc+1)
            covered.update(visited)
            pc += step
    need(covered == set(range(len(words))) and 1 <= len(paths) <= 32, "flow coverage")
    return paths

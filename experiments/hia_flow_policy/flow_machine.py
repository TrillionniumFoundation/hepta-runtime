# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Decode every byte, then evaluate all acyclic paths of the supported x86-64 emitter."""
import z3 as z
from machine import Cursor, low, require, sections, wrapper


def parse(code, frame_start):
    c = Cursor(code)
    c.pos = frame_start
    insns = {}
    while c.pos < len(code):
        pc = c.pos
        op, arg, n = c.take(1)[0], (), 1
        if op == 0xe9:
            rel = c.displacement()
            arg = ("jump", c.pos + rel)
        elif op == 0x89:
            c.expect("c0")
            arg = ("eax",)
        elif op == 0x48:
            second = c.take(1)[0]
            if second in (0xb8, 0xb9):
                arg = ("literal", second-0xb8, int.from_bytes(c.take(8), "little"))
            elif second in (0x8b, 0x89):
                mod, off = c.take(1)[0], c.displacement()
                if second == 0x8b and mod == 0x95 and off == -8:
                    c.expect("48898200000000 c9c3")
                    arg, n = ("return",), 4
                elif second == 0x89:
                    require(mod == 0x85, "non-local store")
                    arg = ("store", off)
                elif mod == 0x87:
                    arg = ("input", off)
                else:
                    require(mod in (0x85, 0x8d, 0x95), "indirect load")
                    arg = ("load", (mod >> 3) & 7, off)
            elif second == 0x39:
                c.expect("c8 0f")
                cc = c.take(1)[0]
                require(cc in (0x92, 0x93, 0x94, 0x95, 0x96, 0x97), "unsupported condition")
                c.expect("c0 0fb6c0")
                arg, n = ("compare", cc), 3
            elif second == 0x85:
                test = c.take(1)[0]
                if test == 0xc0:
                    c.expect("0f84")
                    rel = c.displacement()
                    arg, n = ("zero", c.pos + rel), 2
                else:
                    require(test == 0xd2, "unsupported TEST")
                    c.expect("480f45c1")
                    arg, n = ("select",), 2
            elif second == 0xf7:
                c.expect("d0")
                arg = ("not",)
            elif second == 0x83:
                digit = c.take(1)[0]
                require(digit in (0xe0, 0xf0), "unsupported immediate")
                c.expect("01")
                arg = ("and1" if digit == 0xe0 else "xor1",)
            elif second in (0x21, 0x09, 0x31):
                c.expect("c8")
                arg = ("binary", second, 64)
            else:
                raise ValueError("outside 64-bit subset")
        elif op in (0x01, 0x29, 0x21, 0x09, 0x31, 0x0f):
            c.expect("afc1" if op == 0x0f else "c8")
            arg = ("binary", op, 32)
        else:
            raise ValueError("outside instruction subset")
        insns[pc] = (c.pos, n, *arg)
        require(len(insns) <= 512, "instruction limit")
    return insns


def decode_flow(obj, symbol, words):
    text, entry = sections(obj, symbol)
    inputs, outer = wrapper(text, entry, 32, words)
    c = Cursor(text[:entry])
    frame = c.prologue()
    c.expect("488b0424 4889b5 f8ffffff")
    start = c.pos
    graph = parse(text[:entry], start)
    reached, visits, paths = set(), 0, 0

    def traverse(pc, stack, regs, seen, cost, depth):
        nonlocal visits, paths
        require(depth <= 12, "branch depth")
        while True:
            visits += 1
            require(visits <= 8192 and pc in graph and pc not in seen, "cycle, target or path budget")
            reached.add(pc)
            seen.add(pc)
            pc, n, tag, *args = graph[pc]
            cost += n

            def local(off):
                require(-frame <= off <= -16 and off % 8 == 0, "local slot")

            def reg(i):
                require(i in regs, "uninitialized register")
                return regs[i]

            if tag == "jump":
                pc, = args
            elif tag == "zero":
                # Nonzero falls through. Both arms must be valid even if one is infeasible.
                guard = reg(0) == 0
                yes, cy = traverse(args[0], stack.copy(), regs.copy(), seen.copy(), cost, depth+1)
                no, cn = traverse(pc, stack, regs, seen, cost, depth+1)
                return z.If(guard, yes, no), z.If(guard, cy, cn)
            elif tag == "return":
                paths += 1
                return low(reg(0), 32), z.IntVal(cost)
            elif tag == "literal":
                regs[args[0]] = z.BitVecVal(args[1], 64)
            elif tag == "store":
                local(args[0])
                stack[args[0]] = reg(0)
            elif tag == "load":
                i, off = args
                local(off)
                require(off in stack, "uninitialized local")
                regs[i] = stack[off]
            elif tag == "input":
                require(args[0] in inputs, "input outside vector")
                regs[0] = inputs[args[0]]
            elif tag == "eax":
                regs[0] = low(reg(0), 32)
            elif tag == "not":
                regs[0] = ~reg(0)
            elif tag == "and1":
                regs[0] = reg(0) & 1
            elif tag == "xor1":
                regs[0] = reg(0) ^ 1
            elif tag == "select":
                regs[0] = z.If(reg(2) != 0, reg(1), reg(0))
            elif tag == "compare":
                a, b = reg(0), reg(1)
                cond = {0x92:z.ULT(a,b), 0x93:z.UGE(a,b), 0x94:a==b,
                        0x95:a!=b, 0x96:z.ULE(a,b), 0x97:z.UGT(a,b)}[args[0]]
                regs[0] = z.If(cond, z.BitVecVal(1, 64), z.BitVecVal(0, 64))
            else:
                require(tag == "binary", "unknown tag")
                opc, bits = args
                a, b = reg(0), reg(1)
                out = {1:a+b, 0x29:a-b, 0x21:a&b, 9:a|b, 0x31:a^b, 15:a*b}[opc]
                regs[0] = low(out, 32) if bits == 32 else out

    # Fixed SysV wrapper (ten plus three per input), then five callee instructions.
    value, cost = traverse(start, {}, {}, set(), 15+3*len(words), 0)
    require(reached == set(graph), "unreachable bytes")
    return value, cost, dict(text_bytes=len(text), entry=entry, paths=paths,
                             stack_bytes=outer+frame+24, instructions=15+3*len(words)+sum(
                                 v[1] for v in graph.values()))

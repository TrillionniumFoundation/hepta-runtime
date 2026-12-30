# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read one x86-64 ELF export with internal, direct, straight-line u32 calls."""
import z3 as z
from machine import Cursor, low, require, sections, wrapper


def decode(obj,symbol,words):
    text, entry = sections(obj,symbol)
    require(1<=len(words)<=6 and all(w.size()==64 for w in words),"arguments")
    args, outer = wrapper(text,entry,32,words)
    code = text[:entry]
    visits = 0
    steps = 10+3*len(words)
    bounds = {}
    peak = 0

    def invoke(start,inputs,seen,depth):
        nonlocal steps,visits,peak
        visits += 1
        require(visits<=128 and len(seen)<8 and 0<=start<entry and start not in seen,"call graph")
        c = Cursor(code)
        c.pos = start
        frame = c.prologue()
        peak = max(peak,depth+frame+16)
        c.expect("488b0424 4889b5 f8ffffff")
        # Discard the stack probe value. Saved result pointer occupies [-8,0).
        steps += 5
        stack,regs = {},{}
        input_valid = True

        def local(off):
            require(-frame<=off<=-16 and off%8==0,"private slot")
            return off

        def read(r):
            require(r in regs,"undefined register")
            return regs[r]

        while True:
            steps += 1
            require(steps<=16384,"instruction limit")
            ins = c.take(1)[0]
            if ins==0x48:
                op = c.take(1)[0]
                if op in (0xb8,0xb9):
                    regs[op-0xb8] = z.BitVecVal(int.from_bytes(c.take(8),"little"),64)
                elif op in (0x89,0x8b):
                    mod,off = c.take(1)[0],c.displacement()
                    if op==0x89:
                        require(mod==0x85,"store")
                        stack[local(off)] = read(0)
                    elif mod==0x95 and off==-8:
                        c.expect("488982 00000000 c9c3")
                        steps += 3
                        require(bounds.setdefault(start,c.pos)==c.pos,"shared body extent")
                        return read(0)
                    elif mod==0x87:
                        require(input_valid and off in inputs,"input vector")
                        regs[0] = inputs[off]
                    else:
                        require(mod in (0x85,0x8d) and local(off) in stack,"undefined local")
                        regs[(mod>>3)&7] = stack[off]
                elif op==0x8d:
                    c.expect("bd")
                    base = local(c.displacement())
                    c.expect("488db5")
                    out = local(c.displacement())
                    require(base==-frame and out==base+512,"private call vectors")
                    c.expect("e8")
                    delta = c.displacement()
                    # The callee sees initialized 8-byte words at 16-byte intervals.
                    actual = {k-base:v for k,v in stack.items() if base<=k<out and (k-base)%16==0}
                    steps += 2
                    result = invoke(c.pos+delta,actual,seen|{start},depth+frame+16)
                    # The only write through the result pointer is one full 64-bit word.
                    stack[out] = result
                    regs.clear()
                    input_valid = False
                elif op in (0x21,0x09,0x31):
                    c.expect("c8")
                    a,b = read(0),read(1)
                    regs[0] = {0x21:a&b,0x09:a|b,0x31:a^b}[op]
                else:
                    raise ValueError("unsupported REX instruction")
            elif ins in (0x01,0x29,0x21,0x09,0x31,0x0f):
                c.expect("afc1" if ins==0x0f else "c8")
                a,b = read(0),read(1)
                regs[0] = low({1:a+b,0x29:a-b,0x21:a&b,9:a|b,0x31:a^b,15:a*b}[ins],32)
            elif ins==0x89:
                c.expect("c0")
                regs[0] = low(read(0),32)
            else:
                raise ValueError("outside direct-call leaf subset")

    result = low(invoke(0,args,set(),outer+8),32)
    end = 0
    for address,limit in sorted(bounds.items()):
        require(address==end,"unreached bytes or overlapping function")
        end = limit
    require(end==entry,"body coverage")
    return result,dict(text_bytes=len(text),functions=len(bounds),internal_calls=visits-1,
                       instructions=steps,stack_bytes=peak)

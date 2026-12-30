# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend hia_interprocedural_plan/read_calls to these fixed u8 and bool wrappers and one branch."""
import z3 as z
from machine import Cursor, low, require, sections

WIDTH = {"bool":1,"u8":8,"u32":32}
CAST = {"u8":"4825ff000000","bool":"4883e001","u32":"89c0"}


def decode(image,meta,words):
    text,entry = sections(image,meta["export"])
    cur = Cursor(text[entry:])
    root = cur.prologue()
    require(root==16*(4+len(words)) and len(words)<=2,"wrapper allocation")
    frame_args = {}
    for i,(reg,value,ty) in enumerate(zip(("4889f8","4889f0")[:len(words)],
                                          words,meta["input_types"],strict=True)):
        cur.expect(reg+CAST[ty]+"488985")
        require(cur.displacement()==16*i-root,"incoming slot")
        frame_args[16*i] = low(value,WIDTH[ty])
    cur.expect("488dbd")
    require(cur.displacement()==-root,"argv")
    cur.expect("488db5")
    require(cur.displacement()==-64,"result")
    cur.expect("e8")
    disp = cur.displacement()
    first = entry+cur.pos+disp
    cur.expect("488b85 c0ffffff "+CAST[meta["output_type"]]+" c9c3")
    require(entry+cur.pos==len(text),"whole wrapper")
    code = text[:entry]
    spans = {}
    calls = set()
    probes = set()
    peak = 0
    fuel = 1024

    def invoke(start,inputs,active,depth):
        nonlocal peak,fuel
        require(0<=start<entry and start not in active and len(active)<8,"acyclic")
        c = Cursor(code)
        c.pos = start
        frame = c.prologue()
        require(608<=frame<=1024,"state frame")
        peak = max(peak,depth+frame+16)
        # Stack probe does not contribute to output. RSI holds the caller's result slot.
        c.expect("488b0424 4889b5 f8ffffff")
        probes.add(start)
        def record(begin,end):
            require(end>begin and spans.setdefault(begin,end)==end,"instruction group")
        record(start,c.pos)

        def local(d):
            require(-frame<=d<=-16 and not d%8,"non-overlapping local slot")
            return d

        def path(pc,regs,stack,readable):
            nonlocal fuel
            c = Cursor(code)
            c.pos = pc
            def read(k):
                require(k in regs,"defined register")
                return regs[k]
            while True:
                fuel -= 1
                require(fuel>=0 and 0<=c.pos<entry,"bounded text")
                p = c.pos
                op = c.take(1)[0]
                if op==0x48:
                    sub = c.take(1)[0]
                    if sub in (0xb8,0xb9):
                        regs[sub-0xb8] = z.BitVecVal(int.from_bytes(c.take(8),"little"),64)
                    elif sub in (0x89,0x8b):
                        mode = c.take(1)[0]
                        off = c.displacement()
                        if sub==0x89:
                            require(mode==0x85,"stack destination")
                            stack[local(off)] = read(0)
                        elif mode==0x95 and off==-8:
                            c.expect("488982 00000000 c9c3")
                            record(p,c.pos)
                            return read(0)
                        elif mode==0x87:
                            require(readable and off in inputs,"input word")
                            regs[0] = inputs[off]
                        else:
                            require(mode in (0x85,0x8d,0x95) and local(off) in stack,"stack source")
                            regs[(mode>>3)&7] = stack[off]
                    elif sub==0x8d:
                        c.expect("bd")
                        base = local(c.displacement())
                        c.expect("488db5")
                        out = local(c.displacement())
                        require(base==-frame and out==base+512,"call slots")
                        c.expect("e8")
                        delta = c.displacement()
                        actual = {k-base:v for k,v in stack.items() if base<=k<out and (k-base)%16==0}
                        calls.add(p)
                        stack[out] = invoke(c.pos+delta,actual,active|{start},depth+frame+16)
                        regs.clear()
                        readable = False
                    elif sub in (0x01,0x29):
                        c.expect("c8 4825ff000000")
                        a,b = read(0),read(1)
                        regs[0] = low(a+b if sub==1 else a-b,8)
                    elif sub==0x39:
                        c.expect("c8 0f94c0 0fb6c0")
                        regs[0] = z.If(read(0)==read(1),z.BitVecVal(1,64),z.BitVecVal(0,64))
                    elif sub==0x85 and code[c.pos:c.pos+1]==b"\xd2":
                        c.expect("d2 480f45c1")
                        regs[0] = z.If(read(2)!=0,read(1),read(0))
                    elif sub==0x85:
                        c.expect("c0 0f84")
                        delta = c.displacement()
                        require(delta>0,"forward branch")
                        record(p,c.pos)
                        return z.If(read(0)==0,
                                    path(c.pos+delta,regs.copy(),stack.copy(),readable),
                                    path(c.pos,regs.copy(),stack.copy(),readable))
                    else:
                        raise ValueError("unsupported REX instruction")
                elif op in (0x01,0x29,0x21,0x0f):
                    c.expect("afc1" if op==15 else "c8")
                    a,b = read(0),read(1)
                    regs[0] = low({1:a+b,0x29:a-b,0x21:a&b,15:a*b}[op],32)
                elif op==0xe9:
                    delta = c.displacement()
                    require(delta>0,"forward jump")
                    record(p,c.pos)
                    c.pos += delta
                    continue
                else:
                    raise ValueError(("unsupported instruction",p,op))
                record(p,c.pos)
        return path(c.pos,{},{},True)

    result = low(invoke(first,frame_args,set(),8+root),WIDTH[meta["output_type"]])
    require(len(calls)==meta["calls"],"known call sites")
    reached = len(probes)
    if meta["export"]=="work":
        # calls.hepta additionally contains an unused private helper two(x).
        dead = invoke(85,{0:low(words[0],8)},set(),8+root)
        require(z.is_true(z.simplify(dead==low(words[0]+2,8))),"unused helper")
    cursor = 0
    for start,stop in sorted(spans.items()):
        require(start==cursor,"instruction coverage")
        cursor = stop
    require(cursor==entry,"entire private text")
    return result,dict(text=len(text),entry=entry,root=first,stack=peak,functions=len(probes),
                       reached=reached,call_sites=len(calls))

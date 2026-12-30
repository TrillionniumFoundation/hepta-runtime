# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read the actual x86-64 ELF and cover all bodies, including non-public, unused definitions."""
import z3 as z
from machine import Cursor, low, require, sections
from rules import equivalent


def outer(code,entry,width,words):
    c = Cursor(code[entry:])
    frame = c.prologue()
    require(frame==64+16*len(words),"outer frame")
    narrowing = "4825ff000000" if width==8 else "89c0"
    inputs = {}
    if words:
        c.expect("4889f8 "+narrowing+" 488985")
        require(c.displacement()==-frame,"outer argument")
        inputs[0] = low(words[0],width)
    if len(words)==2:
        c.expect("4889f0 4883e001 488985")
        require(c.displacement()==16-frame,"boolean argument")
        inputs[16] = words[1]&1
    c.expect("488dbd")
    require(c.displacement()==-frame,"vector start")
    c.expect("488db5 c0ffffff e8")
    displacement = c.displacement()
    target = entry+c.pos+displacement
    c.expect("488b85 c0ffffff "+narrowing+" c9c3")
    require(c.pos==len(c.data),"outer extent")
    return inputs,target


def parse(code):
    """Decode once, including direct CALL/JMP destinations relative to the next address."""
    c = Cursor(code)
    functions,graph = {},{}
    while c.pos<len(code):
        start = c.pos
        op = c.take(1)[0]
        if op==0x55:
            c.pos = start
            frame = c.prologue()
            c.expect("488b0424 4889b5 f8ffffff")
            functions[start] = (frame,c.pos)
            continue
        if op==0x48:
            sub = c.take(1)[0]
            if sub in (0xb8,0xb9):
                ir = ("literal",sub-0xb8,int.from_bytes(c.take(8),"little"))
            elif sub in (0x8b,0x89):
                mod,off = c.take(1)[0],c.displacement()
                if sub==0x89:
                    require(mod==0x85,"store form")
                    ir = ("store",off)
                elif mod==0x95 and off==-8:
                    c.expect("488982 00000000 c9c3")
                    ir = ("return",)
                elif mod==0x87:
                    ir = ("input",off)
                else:
                    require(mod in (0x85,0x8d,0x95),"local load")
                    ir = ("load",(mod>>3)&7,off)
            elif sub==0x8d:
                c.expect("bd")
                base = c.displacement()
                c.expect("488db5")
                out = c.displacement()
                c.expect("e8")
                dist = c.displacement()
                ir = ("call",base,out,c.pos+dist)
            elif sub in (1,0x29):
                c.expect("c8")
                ir = ("binary",sub,64)
            elif sub==0x25:
                c.expect("ff000000")
                ir = ("mask",)
            elif sub==0x85:
                test = c.take(1)[0]
                if test==0xc0:
                    c.expect("0f84")
                    delta = c.displacement()
                    ir = ("ifzero",c.pos+delta)
                else:
                    require(test==0xd2,"test")
                    c.expect("480f45c1")
                    ir = ("select",)
            else:
                raise ValueError("unsupported REX")
        elif op in (1,0x29):
            c.expect("c8")
            ir = ("binary",op,32)
        elif op==0x89:
            c.expect("c0")
            ir = ("u32",)
        elif op==0xe9:
            dist = c.displacement()
            ir = ("jump",c.pos+dist)
        else:
            raise ValueError("instruction")
        graph[start] = (c.pos,*ir)
    require(0 in functions and len(graph)<=1024,"function entry and budget")
    return functions,graph


def decode(obj,model):
    text,entry = sections(obj,model.symbol)
    actual,target = outer(text,entry,model.width,model.words)
    bodies,graph = parse(text[:entry])
    starts = sorted(bodies)
    limits = dict(zip(starts,starts[1:]+[entry],strict=True))
    reached,live = set(),set()
    visits = budget = 0

    def call(start,args,seen):
        nonlocal visits
        visits += 1
        require(visits<=128 and start in bodies and start not in seen and len(seen)<8,"acyclic target")
        live.add(start)
        frame,first = bodies[start]

        def local(off):
            require(-frame<=off<=-16 and off%8==0,"private slot")
            return off

        def walk(pc,regs,slots,valid,path,depth):
            nonlocal budget
            require(depth<=8,"branch depth")
            def read(r):
                require(r in regs,"undefined register")
                return regs[r]
            while True:
                budget += 1
                require(budget<=8192 and first<=pc<limits[start] and pc in graph and pc not in path,"path")
                path.add(pc)
                reached.add(pc)
                pc,kind,*operands = graph[pc]
                if kind=="return":
                    return read(0)
                if kind=="input":
                    off, = operands
                    require(valid and off in args,"vector argument")
                    regs[0] = args[off]
                elif kind=="store":
                    slots[local(operands[0])] = read(0)
                elif kind=="load":
                    r,off = operands
                    require(local(off) in slots,"undefined slot")
                    regs[r] = slots[off]
                elif kind=="literal":
                    regs[operands[0]] = z.BitVecVal(operands[1],64)
                elif kind=="call":
                    base,out,destination = operands
                    require(base==-frame and base in slots and local(out)==base+512,"call vectors")
                    slots[out] = call(destination,{0:slots[base]},seen|{start})
                    regs.clear()
                    valid = False
                elif kind=="binary":
                    op,bits = operands
                    value = read(0)+read(1) if op==1 else read(0)-read(1)
                    regs[0] = value if bits==64 else low(value,32)
                elif kind=="u32":
                    regs[0] = low(read(0),32)
                elif kind=="mask":
                    regs[0] = read(0)&255
                elif kind=="select":
                    regs[0] = z.If(read(2)!=0,read(1),read(0))
                elif kind=="jump":
                    pc, = operands
                else:
                    require(kind=="ifzero","guard")
                    zero = read(0)==0
                    left = walk(operands[0],regs.copy(),slots.copy(),valid,path.copy(),depth+1)
                    right = walk(pc,regs,slots,valid,path,depth+1)
                    return z.If(zero,left,right)
        return walk(first,{},{},True,set(),0)

    public = low(call(target,actual,set()),model.width)
    calls,dead = visits-1,len(bodies)-len(live)
    require(calls==model.calls,"calls over symbolic paths")
    # Independently re-check every function in declaration order, including unused helpers.
    for at,fn in zip(starts,model.functions,strict=True):
        name = fn["name"]
        require((name==model.symbol)==(at==target),"public entry binding")
        args = [z.BitVec("local"+str(i),64) for i in range(len(fn["params"]))]
        vector = {16*i:low(word,1 if fn["params"][i]["type"]=="bool" else model.width)
                  for i,word in enumerate(args)}
        value = call(at,vector,set())
        goal,_ = model.evaluate(name,args)
        equivalent(args,goal,value)
    require(reached==set(graph),"unvisited instruction")
    return public,dict(text_bytes=len(text),functions=len(bodies),unreached=dead,
                       public_index=starts.index(target),internal_calls=calls)

# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend hia_effect_bench/machine.py for indexed word accesses and forward disjoint copies."""
from collections import Counter
import os
import re
import subprocess

from plans import require

STACK = 1 << 30
BASES = (1 << 32,2 << 32,3 << 32)
MASK = (1 << 64)-1
BRANCH = {"call","je","jb","jbe","jae","jmp"}
ARITH = {"and","or","xor","imul","add","sub","shl","shr"}
SET = {"setbe","seta","setae","setb","sete","setne"}
OPS = BRANCH | ARITH | SET | {"not","movdqu","movs","cld","rep","mov","movabs","movzx","lea","cmp","test","push","leave","ret","ud2","cmovne"}


def decode(path):
    raw = path.read_bytes()
    out = subprocess.check_output(["objdump","-D","-z","-b","binary","-m","i386:x86-64",
                                   "--insn-width=16","-M","intel",str(path)],text=True,
                                   env={**os.environ,"LC_ALL":"C"},timeout=10)
    graph = {}
    cursor = 0
    for line in out.splitlines():
        if not re.match(r"^\s*[0-9a-f]+:\s",line):
            continue
        loc,opbytes,source = line.split("\t")
        code = bytes.fromhex(opbytes)
        pc = int(loc.strip()[:-1],16)
        require(pc==cursor and code and code==raw[pc:pc+len(code)],"disassembly gap")
        cursor += len(code)
        mnemonic,*tail = source.split(None,1)
        require(mnemonic in OPS,"outside the small x64 model")
        args = tuple(tail[0].strip().split(",")) if tail else ()
        if mnemonic in BRANCH:
            n = 1 if code[0] in (0x72,0x73,0x74,0x76,0xeb) else 4
            displacement = int.from_bytes(code[-n:],"little",signed=True)
            target, = (int(s,16) for s in args)
            require(cursor+displacement==target,"relative branch")
            args = (target,)
        graph[pc] = cursor,mnemonic,args
    require(cursor==len(raw),"trailing bytes")
    counts = Counter()
    for pc,(after,op,args) in graph.items():
        if op in BRANCH:
            require(args[0] in graph,"edge outside instruction graph")
            if op=="call":
                require(graph[args[0]][1:]==("push",("rbp",)),"call must enter prologue")
        if op not in ("ud2","jmp","ret"):
            require(after in graph,"fallthrough")
        counts[op]+=1
    summary = dict(instructions=len(graph),calls=counts["call"],branches=counts["jae"]+counts["jb"]+counts["je"]+counts["jbe"],
                   trap_sites=counts["ud2"],returns=counts["ret"])
    return graph,summary


def replay(graph,arguments):
    buffers = list(map(bytearray,arguments))
    regs = dict(rdi=BASES[0],rsi=len(buffers[0]),rdx=BASES[1],rcx=len(buffers[1]),r8=BASES[2],
                r9=len(buffers[2]),rsp=STACK,rbp=0)
    stack = {STACK:MASK}
    trace = []
    flags = None
    forward = False
    pc = steps = 0
    calls = []

    def slot(addr):
        require(regs["rsp"]<=addr<=STACK and addr%8==0,"stack extent")
        return addr

    def address(arg):
        match = re.fullmatch(r"(?:QWORD PTR )?\[(rbp|rsp|rdi|rdx)([-+]0x[0-9a-f]+)?\]",arg)
        require(match is not None,"stack address "+arg)
        reg,delta = match.groups()
        return slot(regs[reg]+int(delta or "0",0))

    def access(where,width,value=None):
        arg, = [i for i,base in enumerate(BASES) if 0<=where-base<=len(buffers[i])-width]
        index = where-BASES[arg]
        if value is not None:
            require(arg!=0,"read-only argument")
            buffers[arg][index:index+width] = (value&((1<<(8*width))-1)).to_bytes(width,"little")
        span = buffers[arg][index:index+width]
        trace.extend(("write" if value is not None else "read",arg,index+i,b) for i,b in enumerate(span))
        return int.from_bytes(span,"little")

    def memory(name,value=None):
        title,expr = name.split(" PTR ")
        require(expr in ("[rax]","[rax+rcx*1]"),"indexed address")
        return access(regs["rax"]+(0 if expr=="[rax]" else regs["rcx"]),{"BYTE":1,"QWORD":8}[title],value)

    def load(name):
        if name in regs:
            return regs[name]
        if name=="al":
            return regs["rax"]&255
        if name in ("eax","ecx"):
            return regs["r"+name[1:]]&0xffffffff
        if name.startswith("0x"):
            return int(name,16)
        if name=="cl":
            return regs["rcx"]&255
        if " PTR [rax" in name:
            return memory(name)
        if name=="QWORD PTR [rsp]":  # fixed stack probe, value discarded
            return stack.get(slot(regs["rsp"]),0)
        return stack[address(name)]

    def store(name,value):
        if name.startswith("QWORD PTR "):
            stack[address(name)] = value&MASK
        elif name=="eax":
            regs["rax"] = value&0xffffffff
        elif name=="al":
            regs["rax"] = regs["rax"]&~255 | value&255
        else:
            require(name in ("rax","rcx","rdx","rdi","rsi","rbp","rsp"),"register destination")
            regs[name] = value&MASK

    while steps<5_000_000:
        steps += 1
        pc,op,args = graph[pc]
        if op=="push" or op=="call":
            regs["rsp"]-=8
            stack[slot(regs["rsp"])] = regs["rbp"] if op=="push" else pc
            if op=="call":
                calls.append(pc)
                pc = args[0]
            else:
                require(args==("rbp",),"unexpected push")
        elif op=="leave":
            regs["rsp"] = regs["rbp"]
            regs["rbp"] = stack[slot(regs["rsp"])]
            regs["rsp"]+=8
        elif op=="ret":
            target = stack[slot(regs["rsp"])]
            regs["rsp"]+=8
            if not calls:
                require(target==MASK and regs["rsp"]==STACK+8 and regs["rbp"]==0,"ABI return")
                return regs["rax"],list(map(bytes,buffers)),trace,steps
            require(target==calls.pop(),"return mismatch")
            pc = target
        elif op=="ud2":
            return "ud2",list(map(bytes,buffers)),trace,steps
        elif op=="cld":
            forward = True
        elif op=="rep":
            require(forward and args==("movs BYTE PTR [rdi]","BYTE PTR [rsi]"),"fixed REP MOVSB only")
            src = regs["rsi"]-BASES[0]
            dst = regs["rdi"]-BASES[1]
            n = regs["rcx"]
            require(0<=src<=len(buffers[0])-n and 0<=dst<=len(buffers[1])-n,"copy extents")
            for j in range(n):
                value = buffers[0][src+j]
                buffers[1][dst+j] = value
                trace.extend([("read",0,src+j,value),("write",1,dst+j,value)])
            regs["rsi"] += n
            regs["rdi"] += n
            regs["rcx"] = 0
        elif op=="movs":
            require(forward,"forward string")
            x,y = args
            width = x.split(" ")[0]
            require(x==width+" PTR [rdi]" and y==width+" PTR [rsi]","string operands")
            n = {"BYTE":1,"WORD":2,"DWORD":4,"QWORD":8}[width]
            access(regs["rdi"],n,access(regs["rsi"],n))
            regs["rdi"]+=n
            regs["rsi"]+=n
        elif op=="movdqu":
            if args[0]=="xmm0":
                disp = {"XMMWORD PTR [rsi]":0,"XMMWORD PTR [rsi+0x10]":16}[args[1]]
                regs["xmm0"] = access(regs["rsi"]+disp,16)
            else:
                require(args[1]=="xmm0","SSE2 operand")
                disp = {"XMMWORD PTR [rdi]":0,"XMMWORD PTR [rdi+0x10]":16}[args[0]]
                access(regs["rdi"]+disp,16,regs["xmm0"])
        elif op=="not":
            store(args[0],~load(args[0]))
        elif op=="lea":
            store(args[0],address(args[1]))
        elif op in ("mov","movabs","movzx"):
            if " PTR [rax" in args[0]:
                require(args[1] in ("dl","rdx"),"memory source")
                memory(args[0],regs["rdx"])
            else:
                store(args[0],load(args[1]))
        elif op in ARITH:
            a,b = map(load,args)
            if op=="and":
                value = a&b
            elif op=="or":
                value = a|b
            elif op=="xor":
                value = a^b
            elif op=="add":
                value = a+b
            elif op=="sub":
                value = a-b
            elif op=="imul":
                value = a*b
            elif op=="shl":
                value = a<<(b&63)
            else:
                value = a>>(b&63)
            store(args[0],value)
            flags = None
        elif op in ("cmp","test"):
            a,b = map(load,args)
            flags = (a==b,a<b) if op=="cmp" else ((a&b)==0,False)
        elif op=="jmp":
            pc = args[0]
        else:
            require(flags is not None,"unmodeled flag dependency")
            zero,carry = flags
            if op in SET:
                yes = {"sete":zero,"setne":not zero,"seta":not zero and not carry,
                       "setbe":carry or zero,"setb":carry,"setae":not carry}[op]
                store(args[0],int(yes))
            elif op=="cmovne":
                if not zero:
                    store(args[0],load(args[1]))
            elif op in ("je","jb","jbe","jae"):
                if {"je":zero,"jb":carry,"jbe":zero or carry,"jae":not carry}[op]:
                    pc = args[0]
            else:
                raise ValueError("unknown instruction")
    raise ValueError("instruction limit")

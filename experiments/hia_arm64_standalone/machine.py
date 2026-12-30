# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded return semantics for a pure, direct-call A64 subset on five object profiles."""
from struct import iter_unpack,unpack_from
import z3 as z
import five
import objects
from objects import require as need


def decode(obj,index):
    off,n,syms = five.inspect(obj,index)
    code = obj[off:off+n]
    if index in (0,1):
        entries = objects.inspect(obj)[1]
        starts = [entries[key][0] for key,_ in syms]
    elif index in (2,3):
        table, = unpack_from("<I",obj,216)
        starts = [unpack_from("<Q",obj,table+16*i+8)[0] for i in range(len(syms))]
    else:
        table, = unpack_from("<I",obj,8)
        starts = [unpack_from("<I",obj,table+18*(i+2)+8)[0] for i in range(len(syms))]
    need(len(syms) == len(set(s for s,_ in syms)) == len(set(starts)) and 0 in starts,"names")
    need(all(p % 4 == 0 and 0 <= p < n for p in starts),"addresses")
    return tuple(w for w, in iter_unpack("<I",code)),dict(zip(syms,starts,strict=True))


def frame(index):
    # Decode these straight-line frame setup/restoration sequences atomically.
    # The accepted body cannot address either save slot or write x29, x30 or SP.
    if index == 0:
        return (0xd14007ff,0xf90003fe),(0xf94003fe,0x914007ff,0xd65f03c0),4096
    if index == 4:
        return (0xa9bf7bfd,0x910003fd,0xd14007ff,0xf90003ff),(0x910003bf,0xa8c17bfd,0xd65f03c0),4112
    return (0xd14007ff,0xa9007bfd,0x910003fd),(0xa9407bfd,0x914007ff,0xd65f03c0),4096


def extend(k,width):
    return k-(1<<width) if k >= 1<<(width-1) else k


def value(k):
    return z.BitVecVal(k,64)


def model(obj,index,export,inputs):
    words,entries = decode(obj,index)
    need([name for (name,public) in entries if public] == [export],"one export")
    start = entries[export,True]//4
    pro,epi,frame_bytes = frame(index)
    borders = sorted(p//4 for p in entries.values()) + [len(words)]
    last = dict(zip(borders[:-1],borders[1:],strict=True))
    for first,end in last.items():
        need(end-first > len(pro)+len(epi) and words[first:first+len(pro)] == pro,"frame")
    work = [(start+len(pro),((start,-1),),dict(enumerate(inputs)),{},None,z.BoolVal(True))]
    returns = []
    steps = calls = peak = paths = 0
    while work:
        pc,frames,reg,mem,flags,pred = work.pop()
        depth = len(frames)
        while True:
            first,link = frames[-1]
            need(first+len(pro) <= pc < last[first],"branch range")
            peak = max(peak,depth*frame_bytes)
            steps += 1
            need(steps <= 24000,"steps")
            ins = words[pc]
            nxt = pc+1
            if words[pc:pc+len(epi)] == epi:
                need(pc+len(epi) <= last[first],"epilogue")
                if depth == 1:
                    need(link == -1 and z.is_bv(reg[0]),"return")
                    returns.append((pred,z.Extract(31,0,reg[0])))
                    break
                mem = {k:v for k,v in mem.items() if k[0] < depth}
                frames,depth,nxt = frames[:-1],depth-1,link
            elif ins >> 26 in (5,37):
                target = pc+extend(ins & 0x3ffffff,26)
                if ins >> 26 == 37:
                    need(target in last and depth < 16 and all(target != f for f,_ in frames),"call")
                    frames += ((target,nxt),)
                    depth += 1
                    calls += 1
                    nxt = target+len(pro)
                else:
                    nxt = target
            elif ins & 0xff00001f == 0xb4000000:
                target = pc+extend((ins>>5)&524287,19)
                paths += 1
                need(paths < 128,"paths")
                zero = reg[0] == value(0)
                work.append((target,frames,reg.copy(),mem.copy(),flags,z.And(pred,zero)))
                pred = z.And(pred,z.Not(zero))
            elif ins & 0xffc003e0 in (0xf90003e0,0xf94003e0):
                addr,rd = ((ins>>10)&4095)*8,ins&31
                need(rd < 6 and 16 <= addr <= 4088,"private slot")
                if ins & (1<<22):
                    reg[rd] = mem[depth,addr]
                else:
                    mem[depth,addr] = reg[rd]
            elif ins & 0xff80001f in (0xd2800000,0xf2800000):
                shift = 16*((ins>>21)&3)
                part = value(((ins>>5)&65535)<<shift)
                reg[0] = part if ins>>24 == 210 else ((reg[0]&value(~(65535<<shift)))|part)
            elif ins & 0xffff0000 == 0xd3400000:
                rd = ins&31
                width = 1+((ins>>10)&63)
                need(width in (1,8,32) and ((ins>>5)&31) == rd < 6,"extension")
                reg[rd] &= value((1<<width)-1)
            elif ins in (0xeb01001f,0xf100001f):
                flags = reg[0],reg[1] if ins == 0xeb01001f else value(0)
            elif ins & 0xffff0fff == 0x9a9f07e0:
                a,b = flags
                condition = {0:a==b,1:a!=b,2:z.UGE(a,b),3:z.ULT(a,b),
                             8:z.UGT(a,b),9:z.ULE(a,b)}[((ins>>12)&15)^1]
                reg[0] = z.If(condition,value(1),value(0))
            elif ins == 0x9a821020:
                a,b = flags
                reg[0] = z.If(a!=b,reg[1],reg[2])
            elif ins == 0xaa2003e0:
                reg[0] = ~reg[0]
            else:
                a,b = reg[0],reg[1]
                reg[0] = {0x8b010000:a+b,0xcb010000:a-b,0x9b017c00:a*b,
                          0xca010000:a^b,0x8a010000:a&b,0xaa010000:a|b}[ins]
            pc = nxt
    need(returns,"paths")
    return returns,dict(paths=len(returns),peak_stack=peak,body_steps=steps,calls=calls)

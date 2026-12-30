# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent readback of the ordinary portable-flow AArch64 ELF, not HIAREG01."""
from struct import pack, unpack_from
import operator
import re

import z3 as z
from arm_read import require, sub_lemma


def inspect(obj, symbol):
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,62}", symbol) and 640 <= len(obj) <= 16384,
            "symbol or object length")
    table, = unpack_from("<Q", obj, 40)
    require(table + 7*64 == len(obj), "section extent")
    size, = unpack_from("<Q", obj, table + 96)
    require(20 <= size <= 8192 and size % 4 == 0, "code size")
    body = obj[64:64+size]
    public = b"\0$x\0" + symbol.encode("ascii") + b"\0"
    names = b"\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
    syms = (64 + size + 7) & -8
    strings = syms + 96
    nstart = strings + len(public)
    end = nstart + len(names)
    require(table == (end + 7) & -8, "section table")
    elf = bytearray(pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 1,183,1,0,0,table,0,
                         64,0,0,64,7,5))
    elf.extend(body)
    elf.extend(bytes(syms-len(elf)+24))
    elf.extend(pack("<IBBHQQ", 0,3,0,1,0,0))
    elf.extend(pack("<IBBHQQ", 1,0,0,1,0,0))
    elf.extend(pack("<IBBHQQ", 4,18,0,1,0,size))
    elf.extend(public + names + bytes(table-end) + bytes(64))

    def section(title, kind, flags, at, extent, link, info, align, stride):
        elf.extend(pack("<IIQQQQIIQQ", names.index(title+b"\0"), kind, flags, 0, at, extent,
                        link, info, align, stride))

    section(b".text",1,6,64,size,0,0,16,0)
    section(b".rela.text",4,0,syms,0,3,1,8,24)
    section(b".symtab",2,0,syms,96,4,3,8,24)
    section(b".strtab",3,0,strings,len(public),0,0,1,0)
    section(b".shstrtab",3,0,nstart,len(names),0,0,1,0)
    section(b".note.GNU-stack",1,0,end,0,0,0,1,0)
    require(elf == obj, "ELF contract")
    return body


# Exact W9,W9,W10 forms. Arithmetic in 32-bit bit-vectors wraps.
BINARY = {0x0b0a0129:operator.add, 0x4b0a0129:operator.sub, 0x1b0a7d29:operator.mul,
          0x0a0a0129:operator.and_, 0x2a0a0129:operator.or_, 0x4a0a0129:operator.xor}
# CSINC W9,WZR,WZR,inverse(cc) aliases CSET W9,cc.
CSET = {0x1a9f17e9:operator.eq, 0x1a9f07e9:operator.ne, 0x1a9f37e9:z.UGE,
        0x1a9f27e9:z.ULT, 0x1a9f97e9:z.UGT, 0x1a9f87e9:z.ULE}


def signed(imm, width):
    sign = 1 << (width-1)
    return (imm ^ sign) - sign


def decode(obj, symbol, words, profile):
    """No Core or plan argument. Explore both successors even on constant conditions."""
    body = inspect(obj, symbol)
    code = unpack_from(f"<{len(body)//4}I", body)
    require(1 <= len(words) <= 6 and all(x.size() == 64 for x in words), "ABI")
    require(code[0] == 0xd10903ff, "SUB SP,SP,#576")
    initial = {i:z.Extract(31,0,w) for i,w in enumerate(words)}
    visited = {0}
    budget = 65536
    paths = 0

    def walk(pc, regs, stack, seen, depth):
        nonlocal budget, paths
        require(depth <= 16, "path depth")

        def read(i):
            require(i in regs, "undefined register")
            return regs[i]

        def take():
            nonlocal pc, budget, steps
            budget -= 1
            require(budget >= 0 and 0 < pc < len(code) and pc not in seen, "path, loop or extent")
            visited.add(pc)
            seen.add(pc)
            pc += 1
            steps += 1
            return code[pc-1]

        steps = 0
        while True:
            ins = take()
            kind = ins & 0xffc003e0
            if kind in (0xb90003e0, 0xb94003e0):       # Wt, [SP, #imm12 * 4]
                slot, r = (ins >> 10) & 4095, ins & 31
                require(slot < 144, "outside frame")
                if kind == 0xb90003e0:
                    require(r <= 5 or r == 9, "store source")
                    stack[slot] = read(r)
                else:
                    require(r in (0,9,10,11) and slot in stack, "load register or undefined slot")
                    regs[r] = stack[slot]
                    if r == 0:
                        # A W0 load defines all of X0. Consume the exact ADD SP and RET
                        # here so no branch can skip the load or stack restoration.
                        require(take() == 0x910903ff and take() == 0xd65f03c0, "return sequence")
                        paths += 1
                        return z.ZeroExt(32,read(0)), z.IntVal(steps)
            elif ins & 0xffe0001f == 0x52800009:       # MOVZ W9,lo then MOVK W9,hi,LSL #16
                high = take()
                require(high & 0xffe0001f == 0x72a00009, "MOVK")
                regs[9] = z.BitVecVal(((ins >> 5) & 65535) | (((high >> 5) & 65535) << 16),32)
            elif ins in BINARY:
                regs[9] = BINARY[ins](read(9),read(10))
            elif ins == 0x2a2903e9:
                regs[9] = ~read(9)
            elif ins == 0x52000129:
                regs[9] = read(9) ^ 1
            elif ins == 0x6b0a013f:                    # CMP W9,W10
                cond = take()
                require(cond in CSET, "CSET condition")
                sub_lemma()
                regs[9] = z.If(CSET[cond](read(9),read(10)),z.BitVecVal(1,32),z.BitVecVal(0,32))
            elif ins == 0x7100013f:                    # CMP W9,#0
                require(take() == 0x1a8b1149, "CSEL NE")
                regs[9] = z.If(read(9) != 0,read(10),read(11))
            elif ins & 0xfc000000 == 0x14000000:
                pc += signed(ins & 0x3ffffff,26) - 1
            elif ins & 0xff00001f == 0x34000009:       # CBZ W9,imm19
                target = pc - 1 + signed((ins >> 5) & 0x7ffff,19)
                zero = read(9) == 0
                left, lc = walk(target,regs.copy(),stack.copy(),seen.copy(),depth+1)
                right, rc = walk(pc,regs,stack,seen,depth+1)
                return z.If(zero,left,right), steps + z.If(zero,lc,rc)
            else:
                raise ValueError("unexpected AArch64 instruction")

    value, steps = walk(1,initial,{},set(),0)
    require(len(visited) == len(code), "unreachable text")
    counts = []
    for weight, *xs in profile:
        values = [(w,z.BitVecVal(x,64)) for w,x in zip(words,xs,strict=True)]
        count = 1 + z.simplify(z.substitute(steps,*values)).as_long()  # include initial SUB
        require(5 <= count <= len(code), "instruction count")
        counts.append(count)
    weighted = sum(row[0]*count for row,count in zip(profile,counts,strict=True))
    return value, dict(text_bytes=len(body), instructions=len(code), frame_bytes=576, paths=paths,
                       profile_instructions=counts, weighted_instructions=weighted)

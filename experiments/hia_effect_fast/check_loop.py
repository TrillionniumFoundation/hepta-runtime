# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent readback of the exact compact x86 subset, including relative targets."""
from hashlib import sha256
import struct
import z3 as z


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def checked(condition):
    solver = z.Solver()
    solver.set(timeout=4000)
    solver.add(z.Not(condition))
    require(solver.check()==z.unsat,"non-equivalent or unproven equation")


class Cursor:
    def __init__(self,raw):
        self.raw,self.pos = raw,0

    def expect(self,s):
        pattern = bytes.fromhex(s)
        require(self.raw.startswith(pattern,self.pos),f"unexpected instruction at {self.pos}")
        self.pos += len(pattern)

    def immediate(self,n):
        require(self.pos+n<=len(self.raw),"short literal")
        value = int.from_bytes(self.raw[self.pos:self.pos+n],"little")
        self.pos += n
        return value

    def edge(self,op):
        self.expect(op)
        offset, = struct.unpack_from("<i",self.raw,self.pos)
        self.pos += 4
        return self.pos+offset


def step(reader,mode,expected_offset,factor):
    h,b = z.BitVecs("h b",32)
    if mode!="lowbyte":
        reader.expect("44 0f b6 57")  # movzx r10d,[rdi+disp8]
        require(reader.immediate(1)==expected_offset,"byte index")
    if reader.raw.startswith(b"\x69\xc0",reader.pos):
        reader.expect("69 c0")
        mul = reader.immediate(4)
        require(mul==factor,"multiply literal")
        product = h*mul
    else:
        reader.expect("41 89 c3 c1 e0")  # r11d=eax; shl eax,k
        k = reader.immediate(1)
        require(0<k<32 and (1<<k)+1==factor,"strength reduction")
        reader.expect("44 01 d8")
        product = (h<<k)+h
    byte = z.Extract(7,0,b)
    if mode=="lowbyte":
        reader.expect("32 47")
        require(reader.immediate(1)==expected_offset,"low byte index")
        actual = z.Concat(z.Extract(31,8,product),z.Extract(7,0,product)^byte)
    else:
        reader.expect("44 31 d0")
        actual = product^z.ZeroExt(24,byte)
    checked(actual==((h*factor)^z.ZeroExt(24,byte)))


def decode(code,mode,seed,factor):
    r = Cursor(code)
    r.expect("b8")
    require(r.immediate(4)==seed,"initial value")
    if mode!="mul":
        r.expect("48 83 fe 08")
        tail = r.edge("0f 82")  # jb, unsigned n < 8
        loop = r.pos
        for index in range(8):
            step(r,mode,index,factor)
        r.expect("48 83 c7 08 48 83 ee 08 48 83 fe 08")
        require(r.edge("0f 83")==loop and r.pos==tail,"eight-byte back edge")
    r.expect("48 85 f6")
    done = r.edge("0f 84")
    rest = r.pos
    step(r,mode,0,factor)
    r.expect("48 ff c7 48 ff ce")
    require(r.edge("0f 85")==rest and r.pos==done,"tail back edge")
    r.expect("48 85 c9")  # capacity
    first = r.edge("0f 84")
    r.expect("88 02 4d 85 c9")  # [rdx]=al; test r9,r9
    second = r.edge("0f 84")
    r.expect("41 88 00 c3")
    require(first==r.pos==second,"ordered failure edges")
    r.expect("0f 0b")
    require(r.pos==len(code),"trailing code")
    return dict(text_bytes=len(code),text_sha256=digest(code),checked_step_sites=1 if mode=="mul" else 9)


def induction():
    n,i = z.Ints("length index")
    for stride in (1,8):
        facts = z.And(n>=0,n<2**64,i>=0,i<=n,n-i>=stride)
        checked(z.Implies(facts,z.And(i+stride<=n,i+stride<2**64,n-i-stride>=0,
                                       n-i-stride<n-i)))
    # The two stores occur if and only if the corresponding ranges are live.
    c,w = z.BitVecs("capacity workspace",64)
    checked(z.And((c!=0)==z.ULT(0,c),z.And(c!=0,w!=0)==z.And(z.ULT(0,c),z.ULT(0,w))))

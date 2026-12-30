# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read back the actual optimized compiler leaves before measurement."""
from pathlib import Path
import sys
import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import Image,symbol
from corpus import ACTIVE,FOLLOW,LANG,digest,dump,variants,size,need
from fetch import derive


def evaluate(body,args):
    # Model the low 32 bits only. All address arithmetic is LEA into
    # a 32-bit destination and there are no memory dereferences.
    r = dict(zip(("di","si"),args))
    zero = None
    i = 0
    def match(s):
        nonlocal i
        x = bytes.fromhex(s)
        if body.startswith(x,i):
            i+=len(x)
            return True
        return False
    def imm(n):
        nonlocal i
        i+=n
        need(i<=len(body),"truncated")
        return int.from_bytes(body[i-n:i],"little",signed=True)

    while i<len(body):
        if match("c3"):
            need(i==len(body),"complete leaf")
            return r["ax"]
        if match("8d47"):
            r["ax"] = r["di"]+imm(1)
        elif match("8d4f"):
            r["cx"] = r["di"]+imm(1)
        elif match("8d1400"):
            r["dx"] = r["ax"]*2
        elif match("8d443f"):
            r["ax"] = r["di"]*2+imm(1)
        elif match("8d447f"):
            r["ax"] = r["di"]*3+imm(1)
        elif match("8d047f"):
            r["ax"] = r["di"]*3
        elif match("b8"):
            r["ax"] = z.BitVecVal(imm(4),32)
        elif match("0fb6c0"):
            r["ax"] &= 255
        elif match("400fb6c7"):
            r["ax"] = r["di"]&255
        elif match("f7d6"):
            r["si"] = ~r["si"]
        elif match("40f6d6"):
            r["si"] ^= 255
        elif match("83e601"):
            r["si"] &= 1
            zero = r["si"]==0
        elif match("4080e601"):
            r["si"] &= 0xffffff01
            zero = r["si"]&255==0
        elif match("40f6c601"):
            zero = r["si"]&1==0
        elif match("0f44c2"):
            need(z.is_bool(zero),"CMOVE")
            r["ax"] = z.If(zero,r["dx"],r["ax"])
        elif match("0f45c1"):
            need(z.is_bool(zero),"CMOVNE")
            r["ax"] = z.If(zero,r["ax"],r["cx"])
        elif match("c4e249f7c7"):
            r["ax"] = r["di"] << (r["si"] & 31)
        else:
            if match("ffc7"):
                r["di"] += 1
            elif match("01f7"):
                r["di"] += r["si"]
            elif match("83c7"):
                r["di"] += imm(1)
            elif match("81c7"):
                r["di"] += imm(4)
            elif match("83c0"):
                r["ax"] += imm(1)
            else:
                raise ValueError(("unreviewed peer encoding",body.hex(),i))
            zero = None
    raise ValueError("missing ret")


if __name__=="__main__":
    root = Path(sys.argv[1])
    seen = {}
    count = 0
    for lang in LANG:
        obj = Image(root/(lang+".o"),1)
        for key in ACTIVE:
            args = [z.BitVec(f"x{i}",32) for i in range(size(key))]
            for v in variants(key):
                if not v.startswith(lang+"_"):
                    continue
                name = symbol(key,v)
                body = obj.body(name)
                solver = z.SolverFor("QF_BV")
                solver.set(timeout=4000)
                solver.add(evaluate(body,args)!=derive(key,args))
                need(solver.check()==z.unsat,name)
                seen.setdefault(body.hex(),[]).append(name)
                count+=1
    need(count==(9 if FOLLOW else 69),"all compiler exports")
    dump(root/"peers.json",dict(proved=count,distinct=len(seen),leaves=seen))
    print(count,len(seen),digest((root/"peers.json").read_bytes()))

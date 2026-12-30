# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay bounded flow paths. Adapted from Hepta hia_win64_source/proof.py."""
from struct import unpack_from
import z3 as z
from arm_model import need, stop


def machine(data,args,win):
    # Only called after byte-exact independent assembly validation.
    frame=584 if win else 576
    need(data[:3]==b"\x48\x81\xec" and unpack_from("<I",data,3)[0]==frame,"sub rsp")
    abi=(1,2,8,9) if win else (7,6,2,1,8,9)
    regs=dict(zip(abi,args))
    incoming={frame+8+8*i:v for i,v in enumerate(args) if win and i>=4}
    # Every incoming parameter must be read from its exact Win64 carrier.
    memory=incoming.copy()
    pending=[(7,regs,memory,z.BoolVal(True),{})]
    returns=[]
    while pending:
        pc,r,stack,path,seen=pending.pop()
        while True:
            need(7 <= pc < len(data), "invalid control flow")
            if stop(seen, pc, path):
                break
            seen = dict(seen)
            seen[pc] = seen.get(pc, 0) + 1
            raw=data[pc:pc+10]
            op=raw[0]
            if raw.startswith(b"\x48\x81\xc4"):
                need(unpack_from("<I",raw,3)[0]==frame and raw[7]==195,"epilogue")
                returns.append((path,r[0]))
                break
            if op==0xe9:
                pc+=5+unpack_from("<i",raw,1)[0]
                continue
            if raw.startswith(b"\x85\xc0\x0f\x84"):
                target=pc+8+unpack_from("<i",raw,4)[0]
                pending.append((target,r.copy(),stack.copy(),z.And(path,r[0]==0),seen))
                path=z.And(path,r[0]!=0)
                pc+=8
                continue
            if op==0xb8:
                r[0]=z.BitVecVal(unpack_from("<I",raw,1)[0],32)
                pc+=5
                continue
            rex=int(op==0x44)
            if raw[rex] in (0x89,0x8b):
                mod=raw[rex+1]
                need(mod&0xc7==0x84 and raw[rex+2]==0x24,"stack form")
                reg=8*rex+((mod>>3)&7)
                disp=unpack_from("<i",raw,rex+3)[0]
                local=0<=disp<576 and disp%4==0
                if raw[rex]==0x89:
                    need(local and reg in r,"invalid store")
                    stack[disp]=r[reg]
                else:
                    need((local or disp in incoming) and disp in stack and reg<=2,"invalid load")
                    r[reg]=stack[disp]
                pc+=7+rex
                continue
            a=r[0]
            if raw.startswith(b"\xf7\xd0"):
                r[0]=~a
                pc+=2
                continue
            if raw.startswith(b"\x83\xf0\x01"):
                r[0]=a^1
                pc+=3
                continue
            b=r[1]
            if raw.startswith(b"\x85\xc0\x0f\x45\xd1\x89\xd0"):
                r[0]=r[2]=z.If(a!=0,b,r[2])
                pc+=7
            elif raw.startswith(b"\x39\xc8\x0f") and raw[4:8]==b"\xc0\x0f\xb6\xc0":
                cond={0x94:a==b,0x95:a!=b,0x92:z.ULT(a,b),0x96:z.ULE(a,b),
                      0x97:z.UGT(a,b),0x93:z.UGE(a,b)}[raw[3]]
                r[0]=z.If(cond,z.BitVecVal(1,32),z.BitVecVal(0,32))
                pc+=8
            elif raw.startswith(b"\x0f\xaf\xc1"):
                r[0]=a*b
                pc+=3
            else:
                need(raw[1]==0xc8 and op in (1,0x29,0x21,9,0x31),"unsupported binary")
                r[0]={1:a+b,0x29:a-b,0x21:a&b,9:a|b,0x31:a^b}[op]
                pc+=2
    need(returns,"missing return")
    return returns

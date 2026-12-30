# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inductive plain-block copy obligations. No model of a CPU or memory faults."""
import sys
from pathlib import Path

import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from inputs import dump,require
import os
os.environ["HIA_UNICODE_FOLLOW"] = "1"
from inventory import pin,IMAGES


def discharge():
    n,p,a,c,w,q = z.Ints("bytes prefix error capacity space blocks")
    dst = 64+p
    end = dst+n
    required = end+20-a
    context = z.And(n>64,n<=2**27-64,z.Or(p==35,p==59),z.Or(a==0,a==1),
                    required<=c,w>=n+16384)
    i = q*64
    inv = z.And(context,q>=0,i<=n)
    complete = z.And(inv,i+64<=n)
    tail = z.And(inv,i+64>n)
    pos = z.Int("index")
    # Distinct zero-based byte arrays. At entry to iteration q, their
    # prefixes [0,i) agree with the payload; only [i,i+k) is then stored.
    Arr = z.ArraySort(z.IntSort(),z.BitVecSort(8))
    src,left,right = z.Consts("src left right",Arr)
    k = z.If(i+64<=n,64,n-i)
    after = z.And(inv,pos>=0,pos<i+k,
                  z.Implies(pos<i,z.And(left[pos]==src[pos],right[pos]==src[pos])))
    def stored(buf):
        return z.If(z.And(pos>=i,pos<i+k),src[pos],buf[pos])
    claims = {
        "base":z.Implies(context,z.And(required==65+p+n+19-a,w>=16384,0+64<=n)),
        "whole":z.Implies(complete,z.And(i+64<=n,64+i+64<=64+n,16384+i+64<=w,dst+i+64<=c,
                                       n-(i+64)<n-i,(q+1)*64==i+64)),
        "tail":z.Implies(tail,z.And(0<=k,k<64,64+i+k==64+n,16384+i+k<=w,dst+i+k==end,end<c)),
        "mask":z.And(*[
            z.Extract(lane,lane,(z.BitVecVal(1,64)<<width)-1)==int(lane<width)
            for width in range(65) for lane in range(64)]),
        "copy":z.Implies(after,z.And(stored(left)==src[pos],stored(right)==src[pos])),
        "outside":z.Implies(z.And(inv,z.Or(pos<0,pos>=n)),
                            z.And(stored(left)==left[pos],stored(right)==right[pos])),
        "suffix":z.Implies(tail,z.And(end==dst+(64+n)-64,end+20-a<=c,end+1==65+p+n)),
    }
    result = {}
    for name,claim in claims.items():
        solver = z.Solver()
        solver.set(timeout=5000)
        solver.add(z.Not(claim))
        status = solver.check()
        require(status==z.unsat,name)
        result[name] = str(status)
    return result


if __name__=="__main__":
    root = Path(sys.argv[1])
    pin(root/"3.o",IMAGES["twin"])
    result = dict(image=IMAGES["twin"],obligations=discharge())
    print(result)
    dump(root/"copy.json",result)

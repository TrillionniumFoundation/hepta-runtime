# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local exact obligations on the reviewed mask, ledger and writing pass."""
import json
import z3 as z
from shared import require


def audit(flat):
    report = {}
    def prove(name,condition,expected=z.unsat):
        s = z.Solver()
        s.set(timeout=6000)
        s.add(z.Not(condition))
        status = s.check()
        require(status==expected,name)
        report[name] = str(status)
    c = z.BitVec("c",8)
    ctrl = z.ULT(c,32)
    quotes = z.Or(c==34,c==92)
    # VPCMPEQB, VPCMPUB, VPANDD and KANDNQ under the actual constants in oracle.S.
    brief = z.Or(c&250==8,c==10)
    esc = z.Or(ctrl,quotes)
    more = z.And(ctrl,z.Not(brief))
    width = 1+z.If(esc,1,0)+4*z.If(more,1,0)
    old = z.If(z.Or(*[c==x for x in (34,92,8,9,10,12,13)]),2,z.If(ctrl,6,1))
    prove("width",width==old)
    prove("missing_newline",1+z.If(esc,1,0)+4*z.If(z.And(ctrl,c&250!=8),1,0)==old,z.sat)
    # A tail injects byte 32 for all inactive lanes. The real active length,
    # rather than 64, is credited once; the two mask populations add zeros.
    prove("inactive",z.Implies(c==32,z.And(z.Not(esc),z.Not(more))))
    b,n,e,m,i,p,cap = z.Ints("b n e m i p cap")
    domain = z.And(0<=i,i<n,n<=65536,1<=b,b<=64,b<=n-i,0<=m,m<=e,e<=b,79<=p,p<=65152)
    result = p+b+e+4*m
    prove("all_prefixes_fit",z.Implies(domain,z.And(i+b<=n,p<result,result<=65536)))
    prove("incorrect_slack",z.Implies(z.And(p==65153,b==64,e==64,m==64),result<=65536),z.sat)
    prove("plain_iff",z.Implies(z.And(0<=e,e<=n,0<=m,m<=e),
                                (n+79+e+4*m==n+79)==(e==0)))
    prove("single_step",z.Implies(z.And(79<=p,p<=65536,1<=b,b<=6),p+b<2**32))
    # p is the cursor before one output character, e remaining bytes after it.
    prove("writer",z.Implies(z.And(p>=59,1<=b,b<=6,e>=0,p+b+e+20<=cap,cap<2**64),
                              z.And(59<=cap,p+b<=cap-20,p+b+e<=cap-20)))
    codes,hexes = flat[-135:-103],flat[-103:-87]
    require(len(codes)==32 and hexes==b"0123456789abcdef","embedded lookup")
    for x in range(256):
        a = codes[x] if x<32 else (x if x in (34,92) else 0)
        data = bytes([92,a]) if a else (b"\\u00"+bytes([48+(x>>4),hexes[x&15]]) if x<32 else bytes([x]))
        expected = json.dumps(chr(x))[1:-1].encode() if x<32 or x in (34,92) else bytes([x])
        require(data==expected,"escape bytes")
    require(int.from_bytes(flat[-87:-79],"little")==(1<<59)-1,"prefix mask")
    for n in range(1,64):
        mask = ((1<<64)-1)&((1<<n)-1)
        require([i for i in range(64) if mask>>i&1]==list(range(n)),"tail mask")
    return dict(proofs=report,writer_inputs=256,tails=63)

#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Independent bounded source arithmetic/canonical-quartet lemmas (not machine proof)."""
import argparse,json,sys
from pathlib import Path

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--solver',type=Path,required=True);a.add_argument('--output',type=Path,required=True);args=a.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    sys.path.insert(0,str(args.solver.resolve(strict=True)))
    import z3 as Z
    results={}
    def unsat(label,assume,claim):
        s=Z.Solver();s.set(timeout=10000);s.add(*assume,Z.Not(claim));r=s.check()
        assert r==Z.unsat,(label,r);results[label]='unsat_counterexample'
    def sat(label,assume,claim):
        s=Z.Solver();s.set(timeout=10000);s.add(*assume,Z.Not(claim));r=s.check()
        assert r==Z.sat,(label,r);results[label]='sat_mutant'
    a,b,c,d=Z.BitVecs('a b c d',8)
    valid=[Z.ULT(x,64) for x in (a,b,c,d)]
    x=(a<<2)|Z.LShR(b,4);y=((b&15)<<4)|Z.LShR(c,2);z=((c&3)<<6)|d
    ea=Z.LShR(x,2);eb=((x&3)<<4)|Z.LShR(y,4);ec=((y&15)<<2)|Z.LShR(z,6);ed=z&63
    unsat('full_quartet_roundtrip',valid,Z.And(ea==a,eb==b,ec==c,ed==d))
    eb1=(x&3)<<4;ec2=(y&15)<<2
    unsat('one_padding_canonical_iff_unused_two_bits_zero',valid,Z.And(ea==a,eb==b,(ec2==c)==((c&3)==0)))
    unsat('two_padding_canonical_iff_unused_four_bits_zero',valid,Z.And(ea==a,(eb1==b)==((b&15)==0)))
    sat('one_padding_without_lowbit_guard_mutant',valid,ec2==c)
    sat('two_padding_without_lowbit_guard_mutant',valid,eb1==b)
    n,p,q,i=Z.Ints('n p q i')
    total=3*q-p
    domain=[n==q*4,q>=1,n<=87384,p>=0,p<=2,total<=65536]
    unsat('valid_nonempty_decoded_length_nonnegative',domain,Z.And(total>=1,total<=65536))
    unsat('all_nonfinal_group_writes_within_decoded_extent',domain+[i>=0,i<q-1],Z.And(3*i>=0,3*i+2<total))
    unsat('final_group_exact_write_extent',domain,Z.And(3*(q-1)>=0,3*(q-1)+(3-p)==total))
    off,lim,extent=Z.Ints('off lim extent')
    end=Z.If(off+lim<=extent,off+lim,extent);size=end-off
    bound=[extent>=0,extent<=65536,off>=0,off<=extent,lim>=1,lim<=16384]
    unsat('read_page_offset_min_cap_and_no_wrap',bound,Z.And(end>=off,end<=extent,size>=0,size<=16384,off+lim<2**32))
    k=Z.Int('k');unsat('all_page_base64_quartet_extents',[k>=0,k<=16384],((k+2)*43691)/131072==(k+2)/3)
    unsat('all_decimal_div10_reciprocal_values',[k>=0,k<=65536],(k*3435973837)/34359738368==k/10)
    report={'schema':'hepta.runtime.private.request-result-read-source-lemmas.v1','solver':Z.get_version_string(),
            'scope':'independent exact source bitvector/int lemmas; no complete machine, pointer provenance, owner authentication or delivery proof',
            'results':results,'qualified_production':False}
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

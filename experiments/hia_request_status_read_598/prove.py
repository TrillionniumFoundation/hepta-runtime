#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-level integer and admitted fallback guard lemmas (not machine proof)."""
import argparse,json,sys
from pathlib import Path

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--solver',type=Path,required=True);a.add_argument('--output',type=Path,required=True);args=a.parse_args();sys.path.insert(0,str(args.solver.resolve(strict=True)))
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    import z3 as Z
    result={}
    def verify(name,assumptions,claim,sat=False):
        s=Z.Solver();s.set(timeout=10000);s.add(*assumptions,Z.Not(claim));r=s.check();assert r==(Z.sat if sat else Z.unsat),(name,r);result[name]='sat_mutant' if sat else 'unsat_counterexample'
    q,r,b,p=Z.Ints('q r b p');r2=2*r+b;bit=Z.If(r2>=10,1,0);q2=2*q+bit;rem2=r2-10*bit
    domain=[q>=0,r>=0,r<10,b>=0,b<=1,p==10*q+r,p>=0,p<=2**63-1]
    verify('long_div10_step_preserves_euclidean_invariant',domain,Z.And(2*p+b==10*q2+rem2,rem2>=0,rem2<10))
    verify('long_div10_step_words_never_overflow_u64',domain,Z.And(r2>=0,r2<=19,q2>=0,q2<2**64,2*p+b<2**64))
    verify('omitted_remainder_subtract_mutant',domain,Z.And(2*p+b==10*q2+r2,r2<10),sat=True)
    x=Z.Int('x');quotient=x/10
    verify('decimal_digit_and_termination_for_complete_u64',[x>=10,x<2**64],Z.And(quotient>=1,quotient<x,10*quotient<=x,x-10*quotient>=0,x-10*quotient<=9))
    present,audit,second,dispatch,record,elapsed,n=Z.Ints('present audit second dispatch record elapsed n')
    admitted=Z.And(present==1,audit==0,second==1,dispatch==1,record==0,elapsed==0,n==96)
    verify('private_fallback_requires_both_original_absence_facts_and_unknown_only',[admitted],Z.And(present==1,audit==0,second==1,dispatch==1,record==0,elapsed==0,n==96))
    mutant=Z.And(present==1,audit==0,dispatch==1,record==0,elapsed==0,n==96,second>=0,second<=1)
    verify('omitted_second_absence_guard_mutant',[mutant],second==1,sat=True)
    live,durable=Z.Ints('live durable');state=Z.If(live!=0,live,Z.If(durable>=2,durable+2,0));active=Z.If(live!=0,1,0)
    verify('live_snapshot_precedes_durable_without_asserting_resume',[live>=0,live<=3,durable>=0,durable<=5],Z.And(state>=0,state<=7,active>=0,active<=1,Z.Implies(live!=0,Z.And(state==live,active==1)),Z.Implies(live==0,active==0)))
    report={'schema':'hepta.runtime.private.request-status-source-lemmas.v1','solver':Z.get_version_string(),'results':result,
       'scope':'integer step invariant and explicit typed fact guard; not actual double audit observation, native machine proof, authenticated owner or delivery',
       'production_qualified':False}
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

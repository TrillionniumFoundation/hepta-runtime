#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source arithmetic/cursor lemmas only; original canonical serializer required."""
import argparse,json,sys
from pathlib import Path

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--solver',type=Path,required=True);a.add_argument('--output',type=Path,required=True);args=a.parse_args();sys.path.insert(0,str(args.solver.resolve(strict=True)))
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    import z3 as Z
    results={}
    def check(name,domain,claim,sat=False):
        s=Z.Solver();s.set(timeout=10000);s.add(*domain,Z.Not(claim));r=s.check();assert r==(Z.sat if sat else Z.unsat),(name,r);results[name]='sat_mutant' if sat else 'unsat_counterexample'
    limit=Z.Int('limit');check('result_halving_strictly_decreases_to_at_least_one',[limit>=2,limit<=32],Z.And(limit/2>=1,limit/2<limit))
    n,raw,esc,add,count=Z.Ints('n raw esc add count');comma=Z.If(count>0,1,0);trial=79+15+2+raw+comma+n+esc+add
    dom=[n>=2,n<=1048576,raw>=0,raw<=1048576,esc>=0,esc<=raw,add>=0,add<=n,count>=0,count<=31]
    check('list_trial_exact_counter_size_no_u32_wrap',dom,Z.And(trial>0,trial<2**32,raw+comma+n<2**32,esc+add<2**32))
    accept=Z.Or(count==0,trial<=97280)
    check('first_row_unconditionally_retained_until_final_cap',dom+[count==0],accept)
    check('later_rows_refuse_when_exact_trial_exceeds_budget',dom+[count>0,trial>97280],Z.Not(accept))
    check('omit_first_row_exception_mutant',dom+[count==0],trial<=97280,sat=True)
    # For bounded original canonical text, outer string length is UTF-8 byte
    # count plus one per quote/backslash. No raw control byte is admitted.
    check('result_trial_counter_no_u32_wrap',[n>=2,n<=1048576,add>=0,add<=n],Z.And(79+n+add>0,79+n+add<2**32))
    check('omitted_escape_count_mutant',[n>=2,n<=1048576,add>0,add<=n],79+n+add==79+n,sat=True)
    report={'schema':'hepta.runtime.private.search-page-budget-source-lemmas.v1','solver':Z.get_version_string(),'results':results,'scope':'bounded numeric identities on canonical original serialized JSON text; no parser, owner or complete machine proof','production_qualified':False}
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

"""Optional frozen pure-arithmetic fixtures; never a kernel/model/value-DP run.

This file is prepared only. It is not imported by run_adapter.py and requires
a separate explicit execution decision; prior 78-call qualification is untouched.
"""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from fractions import Fraction as F
from encode import nearest_even,weights
from measure import classify,interval
from common import S,need

def checks():
    results=[]
    def check(name,condition):
        need(condition,name);results.append({"name":name,"pass":True})
    check("nearest_even_positive_half",nearest_even(F(1,2))==0)
    check("nearest_even_positive_odd",nearest_even(F(3,2))==2)
    check("nearest_even_negative_half",nearest_even(F(-1,2))==0)
    check("nearest_even_negative_odd",nearest_even(F(-3,2))==-2)
    check("nearest_even_negative_even",nearest_even(F(-5,2))==-2)
    check("fixed_terminal_scale_extremes",nearest_even(F(S,4))==1<<30 and nearest_even(F(-S,4))==-(1<<30))
    check("single_edge_exact_mass",weights([F(1)])[0]==[S])
    check("zero_edge_retained",weights([F(0),F(1)])[0]==[0,S])
    check("equal_remainders_original_order",weights([F(1,3)]*3)[0]==[1431655766,1431655765,1431655765])
    check("exact_boundary_non_drop",classify(F(0),F(1),F(0))=="CERTIFIED_NON_DROP")
    check("upper_boundary_overlap_unresolved",classify(F(-1),F(0),F(0))=="UNRESOLVED")
    lo,hi=interval(0)
    check("cached_zero_not_native_zero_tolerance_certificate",lo<0<hi and classify(lo,hi,F(0))=="UNRESOLVED")
    return {"schema":"wsp-fit53-q32-adapter-pure-arithmetic-qualification-v1","checks":results,
            "native_calls":0,"graph_constructions":0,"value_DP_calls":0,"retained_inputs":0,
            "models":0,"checkpoint_decodes":0,"solvers":0,"builds":0}

if __name__=="__main__":
    import json
    print(json.dumps(checks(),sort_keys=True),flush=True)

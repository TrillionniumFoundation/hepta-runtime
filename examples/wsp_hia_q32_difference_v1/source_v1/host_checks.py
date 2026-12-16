# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Synthetic exact arithmetic checks and golden packets; zero native/model calls."""
from fractions import Fraction
import ast
from pathlib import Path
import contract as c
import fixtures
import reference as ref
from author_emulator import interpret

def run():
    records=[];golden={};controls=[]
    for path in sorted(Path(__file__).resolve().parent.rglob("*.py")):
        ast.parse(path.read_bytes(),filename=str(path))
    for case in fixtures.cases():
        if case.alias:
            continue
        status,output=interpret(case.graph,case.box,case.output_length)
        ref.need(status==case.expected_status,"fixed expected status: "+case.name)
        result=ref.verify_result(case.graph,case.box,status,output)
        golden[case.name]=(status,output)
        records.append({"name":case.name,"status":status,"output_sha256":c.sha(output),**result})
    ref.need(len(records)==102,"exact synthetic author calls, excluding two ABI aliases")
    digest="11"*32
    def check(name,condition):
        ref.need(condition,name);controls.append({"name":name,"pass":True})
    def reject(name,fn):
        try:
            fn()
        except (ValueError,TypeError,OverflowError,ZeroDivisionError):
            controls.append({"name":name,"pass":True});return
        raise AssertionError("expected exact input refusal: "+name)
    def cap(scores,target,tie="weak",margin=0,nodes=(0,1),mask=(True,True)):
        raw,_=c.compile_actions([(scores,target,mask)],nodes,digest,margin,tie)
        status,data=ref.decode(raw,c.make_box([-8]*3,[8]*3,8))
        ref.need(status==512,"compiled action graph admission")
        return data["edges"][0][3],data
    check("weak_equal_scores_allow_zero",cap((0,0),1)[0]==0)
    check("stable_first_later_target_requires_one_grid_step",cap((0,0),1,"stable_first")[0]==-1)
    check("stable_first_earlier_target_allows_equality",cap((0,0),0,"stable_first")[0]==0)
    check("strict_half_positive_gap",cap((0,Fraction(1,2*c.Q)),1,"stable_first")[0]==0)
    check("strict_half_negative_gap",cap((0,Fraction(-1,2*c.Q)),1,"stable_first")[0]==-1)
    check("strict_exact_positive_grid_gap",cap((0,Fraction(1,c.Q)),1,"stable_first")[0]==0)
    check("positive_half_grid_margin_rounds_outward",cap((0,0),1,margin=Fraction(1,2*c.Q))[0]==-1)
    _,same=cap((0,0),1,"stable_first",nodes=(0,0))
    check("fixed_same_node_strict_tie_is_negative_self_loop",not ref.oracle(same)["base_feasible"])
    check("negative_lower_rounds_up",c.grid_bound(Fraction(-3,2*c.Q),True)==-1)
    check("negative_upper_rounds_down",c.grid_bound(Fraction(-3,2*c.Q),False)==-2)
    raw,rows=c.compile_actions([((0,0),1,(True,True)),((0,0),1,(True,True))],
                               (0,1),digest,tie="stable_first")
    _,data=ref.decode(raw,c.make_box([-8]*3,[8]*3,8))
    check("parallel_min_tie_keeps_first_source",len(rows)==2 and len(data["edges"])==1 and data["edges"][0][4]==1)
    raw,_=c.compile_actions([((0,0,1000),1,(True,True,False))],(0,1,2),digest)
    _,data=ref.decode(raw,c.make_box([-8]*3,[8]*3,8))
    check("masked_competitor_not_constrained",len(data["edges"])==1)
    reject("illegal_target",lambda:c.compile_actions([((0,0),1,(True,False))],(0,1),digest))
    reject("no_implicit_binary64_to_rational",lambda:c.rational(0.1))
    reject("no_nan_literal",lambda:c.rational("NaN"))
    reject("no_infinity_literal",lambda:c.rational("Infinity"))
    reject("no_coefficient_clipping",lambda:c.grid_bound(257,False))
    reject("no_bool_word",lambda:c.pack([True]))
    reject("no_parallel_edge_override",lambda:c.make_graph([(0,1,0,1),(0,1,-1,2)],digest))
    reject("no_zero_authority",lambda:c.make_graph([],"00"*32))
    ref.need(len(controls)==20,"fixed exact tie/bound/source controls")
    # Independent certificate checker must reject each mutation of a valid packet.
    seed=next(x for x in fixtures.cases() if x.name=="source_id_full_u64")
    status,out=golden[seed.name]
    mutations=((0,1),(40,0),(72,0),(128,1),(160,1),(352,0),(384,1))
    mutation_checks=[]
    for at,mask in mutations:
        damaged=bytearray(out)
        if at in (40,72,352):
            damaged[at:at+8]=((int.from_bytes(damaged[at:at+8],"little")+1)&c.MAX_U64).to_bytes(8,"little")
        else:
            damaged[at]^=mask
        try:
            ref.verify_result(seed.graph,seed.box,status,bytes(damaged))
        except AssertionError:
            mutation_checks.append({"byte_offset":at,"pass":True})
        else:
            raise AssertionError("independent full-frame checker accepted mutation")
    ref.need(len(mutation_checks)==7,"fixed corruption controls")
    return {"schema":"wsp-hia-q32-difference-host-check-v1","status":"PASS_HOST_SEMANTICS_ONLY",
        "author_pseudo_calls":102,"exact_controls":controls,"corruption_controls":mutation_checks,
        "records":records,"native_calls":0,"model_calls":0,"DP_calls":0,
        "f64_forward_equivalence_claimed":False},golden

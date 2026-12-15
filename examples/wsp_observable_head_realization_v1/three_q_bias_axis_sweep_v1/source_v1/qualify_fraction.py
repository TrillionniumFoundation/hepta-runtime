"""Sixteen isolated exact-arithmetic boundary cases; no Hepta input, NumPy or solver."""
from fractions import Fraction as F
import json,sys,time
from binary64_grid import (value,floor_word,ceil_word,next_up,next_down,representative,MAX,SIGN)
from axis_sweep import Row,Class,Problem,sweep_axis,validate

def make_class(key,rows,A,safe,gains):
    values=tuple(None if g is None else F(g) for g in gains)
    roots=tuple(None if g is None else (("synthetic/known",64*g),) for g in values)
    return Class(key,tuple(r.uid for r in rows),A,tuple(a in safe for a in range(6)),values,roots)
def row(uid,tick,base,scores,legal,key):
    return Row(uid,tick,tuple(a in legal for a in range(6)),base,tuple(map(F,scores)),key)
def problem(rows,classes,radius=F(2),bias=0):
    return Problem(tuple(rows),tuple(classes),(bias,bias,bias),radius,{"scope":"synthetic_fraction_only"})
def run():
    out=[];begin=time.monotonic()
    def test(name,f):
        f();out.append({"name":name,"status":"PASS"})
    def eq(a,b):
        if a!=b:raise AssertionError((a,b))
    one=0x3ff0000000000000
    test("grid_exact_one",lambda:eq((floor_word(F(1)),ceil_word(F(1))),(one,one)))
    test("grid_halfway_one",lambda:eq((floor_word(F(1)+F(1,1<<53)),
                                      ceil_word(F(1)+F(1,1<<53))),(one,one+1)))
    test("grid_adjacent_open_empty",lambda:eq(
        representative(value(one),value(one+1),False,False,0),None))
    test("grid_negative_halfway",lambda:eq(
        (floor_word(-F(1)-F(1,1<<53)),ceil_word(-F(1)-F(1,1<<53))),
        (SIGN|(one+1),SIGN|one)))
    test("grid_signed_zero_preserved",lambda:eq(
        representative(-F(1),F(1),True,True,SIGN),SIGN))
    test("grid_half_subnormal",lambda:eq(
        (floor_word(F(1,1<<1075)),ceil_word(F(1,1<<1075)),
         floor_word(-F(1,1<<1075)),ceil_word(-F(1,1<<1075))),
        (0,1,SIGN|1,SIGN)))
    test("grid_extreme_no_infinite_word",lambda:eq(
        (ceil_word(value(MAX)+1),floor_word(-value(MAX)-1),next_up(MAX),
         next_down(MAX|SIGN)),(None,None,None,None)))
    test("grid_nonrepresentable_singleton",lambda:eq(
        representative(F(1)+F(1,1<<53),F(1)+F(1,1<<53),True,True,0),None))
    def isolated(beta):
        t=row("t",5,3,[0,0,-beta,0,0,0],{2,3},"C")
        n=row("n",4,1,[0,0,-beta,0,0,0],{1,2},None)
        c=make_class("C",[t],3,{2,3},[None,None,1,0,None,None])
        return sweep_axis(problem([t,n],[c]),2)
    def isolated_exact():
        r=isolated(F(1));eq(r["stored_binary64_reference_axis_max_gain_exact"],"1")
        eq(r["endpoint"]["bias_word_hex"],f"{one:016x}")
        eq(r["selected_region"]["kind"],"point")
    test("axis_isolated_first_tie_point_optimum",isolated_exact)
    def isolated_nongrid():
        r=isolated(F(1)+F(1,1<<53))
        eq(r["continuous_reference_axis_max_gain_exact"],"1")
        eq(r["stored_binary64_reference_axis_max_gain_exact"],"0")
    test("axis_isolated_unrepresentable_optimum",isolated_nongrid)
    def strict_negative():
        t=row("t",5,1,[0,0,0,-F(1,4),0,0],{1,3},"C")
        c=make_class("C",[t],1,{1,3},[None,0,None,1,None,None])
        r=sweep_axis(problem([t],[c],F(1,2)),1)
        boundary=SIGN|0x3fd0000000000000
        eq(r["endpoint"]["bias_word_hex"],f"{next_down(boundary):016x}")
        eq(r["stored_binary64_reference_axis_max_gain_exact"],"1")
    test("axis_strict_negative_boundary_next_word",strict_negative)
    def off_T_block():
        t=row("t",5,3,[0,-F(1,2),0,0,0,0],{1,3},"C")
        n=row("n",4,3,[0,-F(1,4),0,0,0,0],{1,3},None)
        c=make_class("C",[t],3,{1,3},[None,1,None,0,None,None])
        r=sweep_axis(problem([t,n],[c]),1)
        eq(r["stored_binary64_reference_axis_max_gain_exact"],"0")
        eq(r["outside_A_interval"]["upper_exact"],"1/4")
        eq(r["outside_A_interval"]["upper_closed"],False)
    test("axis_off_T_exact_open_limit",off_T_block)
    def zero_occupancy_unsafe():
        a=row("a",5,3,[0,-F(1,2),0,0,0,0],{1,3},"good")
        b=row("b",5,3,[0,-F(1,4),0,0,0,0],{1,3},"bad")
        c=make_class("good",[a],3,{1,3},[None,1,None,0,None,None])
        d=make_class("bad",[b],3,{3},[None,0,None,0,None,None])
        eq(sweep_axis(problem([a,b],[c,d]),1)["stored_binary64_reference_axis_max_gain_exact"],"0")
    test("axis_zero_gain_unsafe_row_still_blocks",zero_occupancy_unsafe)
    def C_uniform():
        a=row("a",5,3,[0,-F(1,4),0,0,0,0],{1,3},"C")
        b=row("b",5,3,[0,-F(1,2),0,0,0,0],{1,3},"C")
        c=make_class("C",[a,b],3,{1,3},[None,1,None,0,None,None])
        events=[];r=sweep_axis(problem([a,b],[c]),1,emit=events.append)
        eq(r["endpoint"]["bias_value_exact"],"1/2")
        if not any(e["nonuniform_C_classes"]==1 for e in events):raise AssertionError("mixed class not excluded")
    test("axis_common_C_not_assumed_from_H",C_uniform)
    def bad_base():
        a=row("a",4,1,[0,0,1,0,0,0],{1,2},None)
        try:validate(problem([a],[]))
        except ValueError as e:
            eq(str(e),"REFERENCE_BASELINE_ACTION_MISMATCH");return
        raise AssertionError("baseline mismatch accepted")
    test("axis_reference_baseline_mismatch_rejected",bad_base)
    def zero_gain():
        a=row("a",5,3,[0,-F(1,4),0,0,0,0],{1,3},"C")
        c=make_class("C",[a],3,{1,3},[None,0,None,0,None,None])
        r=sweep_axis(problem([a],[c]),1)
        eq(r["endpoint"]["bias_word_hex"],"0000000000000000")
        eq(r["strict_positive"],False)
    test("axis_zero_gain_retains_original_word",zero_gain)
    if len(out)!=16:raise AssertionError("fixed qualification count")
    return {"schema":"q-bias-axis-pure-qualification-v1","status":"PASS","checks":out,
        "check_count":16,"wall_seconds":time.monotonic()-begin,
        "Hepta_inputs_read":0,"model_or_forward_calls":0,"solver_calls":0,
        "DP_calls":0,"numpy_imports":0,"real_candidate_or_checkpoint_writes":0}
if __name__=="__main__":
    print(json.dumps(run(),sort_keys=True,indent=2))

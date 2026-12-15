"""Eight new small Fraction checks; no original Hepta records."""
from fractions import Fraction as F
from common import need
from law_mixture import grouped,Curve,analyze

def run(evidence):
    checks=[];cost={}
    def record(name,ok):
        ordinal=len(checks)+1
        evidence.save("checks/check_%02d.json"%ordinal,{"ordinal":ordinal,"name":name,"passed":bool(ok),"toy_arithmetic_counts":dict(cost)})
        need(ok,"qualification:"+name);checks.append({"name":name,"passed":True})
    dist=[["-2","1/4"],["3","3/4"]]
    d,m=grouped([dist for _ in range(16)],cost,lambda:None)
    record("equal16 mixture coalesces before exact risk",
        d=={F(-2):F(1,4),F(3):F(3,4)} and m=={
            "mean":"7/4","variance":"75/16","negative_probability":"1/4",
            "expected_shortfall_at_zero":"1/2","lower_CVaR_5_percent":"-2",
            "mixture_input_terms":32,"mixture_atoms":2})
    rejects=0
    for bad in ([["0","0"],["1","1"]],[["0","-1"],["1","2"]],
                [["0","1/2"],["0","1/2"]],[["0","1/2"]]):
        try:grouped([bad for _ in range(16)],cost,lambda:None)
        except ValueError:rejects+=1
    record("reject zero negative duplicate and incomplete root mass",rejects==4)
    partial={F(-2):F(1,100),F(3):F(99,100)}
    c=Curve(partial,partial,cost,lambda:None)
    record("split lower-tail boundary atom exactly at alpha1over20",
           c.cvar(F(1,2),cost,lambda:None)==2)
    flat={F(-1):F(1,20),F(2):F(19,20)}
    c=Curve(flat,flat,cost,lambda:None);ev,nflat=c.breaks("flat",cost,lambda:None)
    record("CDF identically alpha creates no infinite breakpoint family",
           ev==[] and nflat==1 and c.cvar(F(7,13),cost,lambda:None)==-1)
    a=Curve({F(0):F(1)},{F(2):F(1)},cost,lambda:None)
    ev,_=a.breaks("A",cost,lambda:None)
    record("zero endpoint support and exact quantile boundary",
           [r["lambda_exact"] for r in ev]==["19/20"]
           and a.cvar(F(0),cost,lambda:None)==0 and a.cvar(F(1),cost,lambda:None)==2
           and a.cvar(F(19,20),cost,lambda:None)==0
           and a.cvar(F(39,40),cost,lambda:None)==1)
    b=Curve({F(1):F(1)},{F(-10):F(1,40),F(16):F(39,40)},cost,lambda:None)
    summary,cert=analyze(a,b,(F(1),F(1)),(F(0),F(-1,4)),cost,lambda:None)
    cv=summary["CVaR_gain"]
    record("strictly positive endpoints do not prove the interior",
           cert["points"][0]["CVaR_gain_exact"]==cert["points"][-1]["CVaR_gain_exact"]=="1"
           and F(cv["minimum_signed_improvement_exact"])==F(-208,39)
           and cv["first_minimizer_lambda_exact"]=="38/39"
           and cv["non_worsening_all_lambda"] is False)
    record("complete rational breakpoint union and affine certificate",
           [r["lambda_exact"] for r in cert["points"]]==["0","19/20","38/39","1"]
           and len(cert["intervals"])==3
           and all(F(row["CVaR_gain_intercept_exact"])+F(row["CVaR_gain_slope_exact"])*F(edge)
                   ==F(point["CVaR_gain_exact"])
                for row,left,right in zip(cert["intervals"],cert["points"][:-1],cert["points"][1:],strict=True)
                for edge,point in ((row["left_lambda_exact"],left),(row["right_lambda_exact"],right))))
    shifted=Curve({F(1):F(1)},{F(3):F(1)},cost,lambda:None)
    good,cert2=analyze(a,shifted,(F(1),F(1)),(F(0),F(0)),cost,lambda:None)
    record("constant payoff shift and simultaneous CDF origins",
           good["CVaR_gain"]["minimum_signed_improvement_exact"]=="1"
           and good["CVaR_gain"]["strict_improvement_all_lambda"] is True
           and len(cert2["points"])==3 and len(cert2["points"][1]["CDF_crossing_origins"])==2
           and good["ES0_reduction"]["non_worsening_all_lambda"] is True
           and good["ES0_reduction"]["strict_improvement_all_lambda"] is False)
    need(len(checks)==8,"fixed eight checks")
    evidence.save("CHECKS.json",checks)
    evidence.save("TOY_COUNTEREXAMPLE.json",cert)
    return {"status":"PASS_FIXED_MIXTURE_MATRIX","counts":{"checks":8,"original_Hepta_inputs":0,
        "new_DP":0,"model":0,"solver":0,"native":0,"old_qualifications_repeated":0},
        "toy_arithmetic_counts":cost}

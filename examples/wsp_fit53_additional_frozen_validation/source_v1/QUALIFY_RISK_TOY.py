"""Optional once-only tiny qualification; no retained schedules, models or arrays."""
from fractions import Fraction as F
from pathlib import Path
import argparse
import risk,finite_value
from common import save

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--output",type=Path,required=True);args=ap.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    checks=[]
    def check(name,ok):
        checks.append({"name":name,"passed":bool(ok)})
        if not ok:raise AssertionError(name)
    x=risk.distribution_metrics([(F(-1),F(1,2)),(F(1),F(1,2))])
    check("symmetric_mean_variance",x["mean"]==0 and x["variance"]==1)
    check("strict_negative_zero_shortfall",x["negative_probability"]==F(1,2) and x["expected_shortfall_at_zero"]==F(1,2))
    check("lower_tail_half_mass",x["lower_CVaR_5_percent"]==-1)
    y=risk.distribution_metrics([(F(-2),F(1,100)),(F(1),F(99,100))])
    check("split_CVaR_boundary_atom",y["lower_CVaR_5_percent"]==F(2,5))
    z=risk.distribution_metrics([(F(-1),F(1,2)),(F(1),F(1,2))],F(1))
    check("incremental_shift_mean",z["mean"]==1 and z["negative_probability"]==0)
    class Matrix:
        def __init__(self,rows):self.rows=rows
        def __getitem__(self,item):
            if isinstance(item,tuple):return self.rows[item[0]][item[1]]
            return self.rows[item]
    states=[{"tick":0,"charges":.1},{"tick":1,"charges":.3},{"tick":1,"charges":.7}]
    posterior=[.5,.1,.8]
    terminal=Matrix([[0,0,0,0,1-2*p,2*p-1] for p in posterior])
    raw={"posterior":posterior,"terminal_rewards":terminal,
         "edges":[[[(.25,1,.3-.1),(.75,2,.7-.1)],[],[]],[[],[],[]],[[],[],[]]]}
    world={"states":states,"masks":[[1,1,0,0,1,1],[1,0,0,0,1,1],[1,0,0,0,1,1]],"raw":{"toy":raw}}
    actions=[1,4,5];values=finite_value.values(world,"toy",actions,"normalized")
    cost={"risk_distribution_passes":0,"risk_mixture_terms":0}
    report,metrics,cdf=risk.evaluate(world,"toy",actions,values,finite_value,cost)
    check("all_state_mean_fee_reward_corrections",report["all_state_mean_correction_identity_pass"])
    check("nonzero_stored_word_roundoff_not_suppressed",
          F(metrics[0]["expected_fee_roundoff_eta_exact"])!=0
          and F(metrics[0]["expected_terminal_reward_roundoff_correction_exact"])!=0)
    check("one_tiny_distribution_pass",cost["risk_distribution_passes"]==1 and sum((F(m) for _,m in cdf),F(0))==1)
    save(args.output/"RESULT.json",{"status":"PASS_EIGHT_TINY_ARITHMETIC_CHECKS","checks":checks,
        "retained_inputs":0,"new_schedule_generation":0,"model_calls":0,"solver_calls":0,"native_calls":0,
        "toy_original_value_passes":1,"toy_secondary_distribution_passes":1})
if __name__=="__main__":main()

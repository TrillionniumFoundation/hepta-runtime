"""Exact affine coordinate programs and fixed synthetic mechanism checks.
No optimizer, checkpoint, private data, environment rollout or LLM call.
"""
from dataclasses import dataclass
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import sys
import time

@dataclass(frozen=True)
class TwoLayer:
    first: tuple
    bias: tuple
    last: tuple
    last_bias: F

def need(ok, message):
    if not ok:
        raise AssertionError(message)

def relu(x):
    return max(F(0), x)

def hidden(net, x):
    return tuple(sum((w*v for w,v in zip(row,x,strict=True)), b)
                 for row,b in zip(net.first,net.bias,strict=True))

def predict(net, x):
    return sum((v*relu(a) for v,a in zip(net.last,hidden(net,x),strict=True)),
               net.last_bias)

def affine_program(net, scales, shifts, output_scale, output_shift):
    """For x'=D*x+e, return net' satisfying f'(x')=s*f(x)+k exactly.
    The same hidden activation can be used in each network; this function
    does not identify D,e,s,k from data and does not authorize deployment.
    """
    need(isinstance(scales,tuple) and isinstance(shifts,tuple), "immutable coordinates")
    need(len(scales)==len(shifts)>0, "coordinate width")
    for x in scales+shifts+(output_scale,output_shift):
        need(isinstance(x,F), "explicit rational contract required")
    need(all(x!=0 for x in scales), "invertible input coordinates")
    need(output_scale>0, "positive scalar output transformation")
    for row in net.first:
        need(len(row)==len(scales), "first layer width")
    new_first=tuple(tuple(w/d for w,d in zip(row,scales,strict=True))
                    for row in net.first)
    new_bias=tuple(b-sum((w*e for w,e in zip(row,shifts,strict=True)),F(0))
                   for b,row in zip(net.bias,new_first,strict=True))
    return TwoLayer(new_first,new_bias,tuple(output_scale*w for w in net.last),
                    output_scale*net.last_bias+output_shift)

def transform(x, scales, shifts):
    return tuple(d*v+e for d,v,e in zip(scales,x,shifts,strict=True))

def clip(x, lo, hi):
    return min(hi,max(lo,x))

def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def run_fixed_checks():
    parent=TwoLayer(((F(1),F(1)),(F(-1),F(1))),
                    (F(0),F(0)),(F(2),F(-1)),F(1,4))
    s,k=F(1,2),F(1,8)
    scales,shifts=(F(1),s),(F(0),k)
    child=affine_program(parent,scales,shifts,s,k)
    rows=[]
    for x in (F(-1),F(0),F(2)):
        for previous in (F(-2),F(0),F(1)):
            old=(x,previous)
            new=transform(old,scales,shifts)
            need(hidden(parent,old)==hidden(child,new),"preactivation conjugacy")
            observed=predict(child,new)
            expected=s*predict(parent,old)+k
            need(observed==expected,"affine output conjugacy")
            rows.append({"x":str(x),"previous":str(previous),
                         "mapped_previous":str(new[1]),"old_output":str(predict(parent,old)),
                         "new_output":str(observed),"expected":str(expected)})
    # Output-only scaling incorrectly leaves the previous-action coordinates unchanged.
    output_only=TwoLayer(parent.first,parent.bias,
                         tuple(s*w for w in parent.last),s*parent.last_bias+k)
    actual_previous=s*F(1)+k
    wrong=predict(output_only,(F(0),actual_previous))
    required=s*predict(parent,(F(0),F(1)))+k
    need(wrong==F(9,16) and required==F(3,4) and wrong!=required,
         "registered output-only feedback counterexample")
    # Closed-loop induction on a fixed exogenous observation sequence.
    old_previous=F(1);new_previous=s*old_previous+k
    loop=[]
    for x in (F(0),F(1),F(-1),F(2),F(0)):
        old_previous=predict(parent,(x,old_previous))
        new_previous=predict(child,(x,new_previous))
        need(new_previous==s*old_previous+k,"closed-loop conjugacy")
        loop.append({"x":str(x),"old_action":str(old_previous),
                     "new_action":str(new_previous)})
    ys=(F(-3),F(-1),F(-1,4),F(0),F(3,4),F(1),F(2))
    for y in ys:
        need(clip(s*y+k,s*F(-1)+k,s*F(1)+k)==s*clip(y,F(-1),F(1))+k,
             "transformed clipping bounds")
    original=(F(3,10),F(1,10))
    clipped=tuple(clip(v,F(-3,20),F(3,20)) for v in original)
    uniformly_scaled=tuple(s*v for v in original)
    cross_clip=original[0]*clipped[1]-original[1]*clipped[0]
    cross_scale=original[0]*uniformly_scaled[1]-original[1]*uniformly_scaled[0]
    need(cross_clip==F(3,200) and cross_scale==0,"clipping changes direction")
    # A change of clock s=a*t must transform every rate and the BSDE Z coordinate.
    a=F(4);sqrt_a=F(2);t=F(7,4)
    generator=((F(-3),F(3)),(F(5),F(-5)))
    scaled_generator=tuple(tuple(q/a for q in row) for row in generator)
    need(tuple(tuple(q*t for q in row) for row in generator)==
         tuple(tuple(q*(a*t) for q in row) for row in scaled_generator),"generator clock")
    mu,sigma,hazard,cost,velocity=F(3,4),F(3,4),F(11,8),F(5,6),F(-3,8)
    need((mu/a)*(a*t)==mu*t,"drift clock")
    need((sigma/sqrt_a)**2*(a*t)==sigma**2*t,"variance clock")
    need((hazard/a)*(a*t)==hazard*t,"reset hazard clock")
    need((cost/a)*(a*t)==cost*t,"cost clock")
    need((velocity/a)*(a*t)==velocity*t,"parameter velocity clock")
    u,znew=F(3,4),F(-1,3)
    driver=lambda v,z:F(1,2)*v+F(3,4)*z*z
    new_driver=lambda v,z:driver(v,sqrt_a*z)/a
    need(new_driver(u,znew)*(a*t)==driver(u,sqrt_a*znew)*t,"BSDE driver clock")
    need(znew*znew*(a*t)==(sqrt_a*znew)**2*t,"martingale variation clock")
    return {"status":"PASS","fixed_mechanism_groups":6,
            "preactivation_and_output_pairs":rows,
            "feedback_counterexample":{"output_only":str(wrong),"required":str(required)},
            "fixed_closed_loop_steps":loop,"clipping_identity_points":len(ys),
            "direction_counterexample":{"cross_after_clipping":str(cross_clip),
                                        "cross_after_uniform_scaling":str(cross_scale)},
            "time_coordinate_contract":{"clock_scale":str(a),"time":str(t),
                    "driver_old":str(driver(u,sqrt_a*znew)),
                    "driver_new":str(new_driver(u,znew)),
                    "generator_products_equal":True,
                    "drift_variance_reset_cost_velocity_and_driver_equal":True},
            "actual_checkpoint_reads":0,"actual_environment_rollouts":0,
            "solver_calls":0,"backpropagation_calls":0,"llm_calls":0,
            "scope":"exact synthetic affine-program mechanism, not the paper benchmark or a model-quality result"}

def main():
    out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=False)
    source=Path(__file__).read_bytes()
    attempt={"schema":"wsp-affine-clock-fixed-attempt-v1",
             "source_sha256":hashlib.sha256(source).hexdigest(),
             "maximum_attempts":1,"fixed_mechanism_groups":6,
             "checkpoint_reads":0,"solver_calls":0,"no_automatic_retry":True}
    (out/"ATTEMPT.json").write_bytes(canonical(attempt))
    started=time.monotonic()
    try:
        result=run_fixed_checks()
        result["source_sha256"]=attempt["source_sha256"]
        result["wall_seconds"]=time.monotonic()-started
        (out/"RESULT.json").write_bytes(canonical(result))
        print(json.dumps({"status":result["status"],"groups":6,
                          "result_sha256":hashlib.sha256((out/"RESULT.json").read_bytes()).hexdigest(),
                          "wall_seconds":result["wall_seconds"]},sort_keys=True))
    except BaseException as e:
        (out/"FAILURE.json").write_bytes(canonical({"status":"FAIL","type":type(e).__name__,
                                                   "message":str(e),"no_automatic_retry":True}))
        raise

if __name__=="__main__":
    main()

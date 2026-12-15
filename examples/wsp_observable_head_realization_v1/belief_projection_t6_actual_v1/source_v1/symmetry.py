"""Algebraic Call/Put and posterior-conflict diagnostics; excluded from policy inputs."""
from fractions import Fraction as F
from terminal_substitution import exact,stored
from projection import need

def strict_reflection_survival(mass,coordinates,threshold=0):
    """Exact set-partition identity, including mass at strict-threshold atoms."""
    need(len(mass)==len(coordinates)>0 and len(mass)<=4096,"bounded finite measure")
    p=[stored(x) for x in mass];u=[stored(x) for x in coordinates];k=stored(threshold)
    need(all(x>=0 for x in p) and sum(p,F(0))>0,"positive finite measure")
    total=sum(p,F(0))
    original=sum((x for x,z in zip(p,u,strict=True) if z>-k),F(0))
    boundary=sum((x for x,z in zip(p,u,strict=True) if z==-k),F(0))
    reflected=sum((x for x,z in zip(p,u,strict=True) if -z>k),F(0))
    need(reflected==total-original-boundary,"strict reflection partition")
    return {"total_mass_exact":str(total),"threshold_exact":str(k),
      "S_original_at_minus_threshold_exact":str(original),
      "atom_at_minus_threshold_exact":str(boundary),
      "S_reflected_at_threshold_exact":str(reflected),
      "naive_complement_defect_exact":str(reflected-(total-original)),
      "normalized_reflected_probability_exact":str(reflected/total),
      "normalization_not_assumed":True,
      "network_or_dynamics_equivariance_proved":False}
def two_law_identifiability(q0,q1):
    """Diagnostic only. Evaluator posteriors must never enter projection or routing."""
    a,b=exact(q0),exact(q1);need(0<=a<=1 and 0<=b<=1,"two fixed-law posterior probabilities")
    lo,hi=min(a,b),max(a,b);middle=(lo+hi)/2
    # For expected Bernoulli Brier, irreducible variance differs by law.
    robust_brier_p=min(max(F(1,2),lo),hi)
    expected_brier=max(robust_brier_p**2+q*(1-2*robust_brier_p) for q in (lo,hi))
    worst0=1-2*hi;worst1=2*lo-1
    action=0
    if worst0>0:action=4
    elif worst1>0:action=5
    return {"simultaneous_exact_calibration_possible":a==b,
      "posterior_gap_exact":str(hi-lo),
      "soft_target_squared_error_minimax_p_exact":str(middle),
      "soft_target_squared_error_minimax_value_exact":str((hi-lo)**2/4),
      "expected_Bernoulli_Brier_minimax_p_exact":str(robust_brier_p),
      "expected_Bernoulli_Brier_minimax_value_exact":str(expected_brier),
      "robust_terminal_STOP_value_exact":"0","robust_SUBMIT0_value_exact":str(worst0),
      "robust_SUBMIT1_value_exact":str(worst1),"diagnostic_robust_terminal_action":action,
      "opposite_strict_optimal_directions":lo<F(1,2)<hi,
      "scope":"Analytical obstruction and diagnostic bound, not a deployable oracle-valued policy."}

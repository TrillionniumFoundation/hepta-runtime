"""Static draft: real-arithmetic ACT0 representative, not an executable event.

No framework import occurs here. A future separately released driver must bind
the original CPU graph and obtain S0/Sprime from that same graph. This module
has not been numerically run in this preparation.
"""
def solve_representative(np, W_A, bias, P, S0, Sprime, counts,
                         threshold_factor=128.0):
    """Return factor-width4 F64 correction and finite-numeric diagnostics.

    Mathematical feasibility is V*dS = V*dS*Xprime_plus*Xprime.
    The stronger dS = dS*Xprime_plus*Xprime is only sufficient.
    No exact feasibility or F32 restoration is inferred from numeric rank.
    """
    if W_A.shape!=(256,772) or bias.shape!=(256,):
        raise ValueError("ACT0_SHAPE")
    if P.shape!=(768,40) or S0.shape!=(4,40) or Sprime.shape!=(4,40):
        raise ValueError("ANCHOR_SHAPE")
    if any(not bool(np.isfinite(x).all()) for x in (W_A,bias,P,S0,Sprime)):
        raise ValueError("FINITE_INPUT")
    if any(x.dtype!=np.dtype("float64") for x in (W_A,bias,P,S0,Sprime)):
        raise ValueError("F64_LIFT_REQUIRED")
    X0=np.vstack([P,S0]);Xp=np.vstack([P,Sprime]);dS=Sprime-S0
    # A later driver must independently bind all forty seven-option masks.
    if not bool(np.equal(dS[3],0.0).all()):
        raise ValueError("FIXED_K_STATISTIC_CHANGED")
    counts["ACT0_SVD_started"]+=1
    u,s,vt=np.linalg.svd(Xp,full_matrices=False)
    counts["ACT0_SVD_completed"]+=1
    cutoff=float(threshold_factor*2.0**-52*max(Xp.shape)*(float(s[0]) if len(s) else 0.0))
    rank=int(np.sum(s>cutoff))
    if rank:
        inverse=(vt[:rank].T/s[:rank])@u[:,:rank].T
    else:
        inverse=np.zeros((40,772),dtype=np.float64)
    V=W_A[:,768:]
    # Keep this exact factor convention; no arbitrary dense F32 delta is implied.
    left=-V.copy()
    right=dS@inverse
    delta=left@right
    target=V@dS
    row_projector=inverse@Xp
    residual=target-target@row_projector
    stronger_residual=dS-dS@row_projector
    baseline_real=W_A@X0+bias[:,None]
    changed_real=(W_A+delta)@Xp+bias[:,None]
    def sq(x):
        return float(np.sum(x*x,dtype=np.float64))
    result={
        "numeric_rank":rank,"rank_is_thresholded_F64_not_exact_algebraic":True,
        "singular_values":s.tolist(),"threshold":cutoff,"threshold_factor":threshold_factor,
        "retained_condition_ratio":float(s[0]/s[rank-1]) if rank else None,
        "weak_condition_residual_Frobenius":sq(residual)**0.5,
        "stronger_sufficient_condition_residual_Frobenius":sq(stronger_residual)**0.5,
        "explicit_real_preactivation_difference_Frobenius":sq(changed_real-baseline_real)**0.5,
        "formula_vs_explicit_Frobenius":sq(changed_real-baseline_real-residual)**0.5,
        "increment_Frobenius":sq(delta)**0.5,
        "increment_relative_to_original_ACT0":(sq(delta)/sq(W_A))**0.5 if sq(W_A) else None,
        "rank_upper_bound_of_real_factor_product":4,
        "fixed_fourth_statistic_zero_verified":True,
        "rank_upper_bound_from_zero_fourth_right_factor_row":3,
        "right_fourth_row_exact_zero_in_computed_F64":bool(np.equal(right[3],0.0).all()),
        "factorization":"left=-V; right=(Sprime-S0)@Xprime_pseudoinverse",
        "target":"lifted stored F32 W_A/bias/X words in real arithmetic",
        "actual_Torch_F32_pre_activation_interpolated":False,
        "F32_numerical_restoration_verified":False,
        "production_or_quality_admission":False,
    }
    arrays={"X0":X0,"Xprime":Xp,"delta_statistics":dS,"left":left,"right":right,
            "weak_residual":residual,"stronger_sufficient_residual":stronger_residual,
            "baseline_real":baseline_real,"changed_real":changed_real}
    if any(not bool(np.isfinite(x).all()) for x in arrays.values()):
        raise ValueError("NONFINITE_OUTPUT")
    return result,arrays


"""F64 train-mean geometry only; NumPy is injected by the bound worker."""
def mm(np, a, b, counts, scope):
    key = scope + "_matrix_products"
    counts[key + "_started"] = counts.get(key + "_started", 0) + 1
    out = np.matmul(a, b)
    counts[key + "_completed"] = counts.get(key + "_completed", 0) + 1
    return out

def sq(np, x):
    return float(np.sum(np.asarray(x, dtype=np.float64) ** 2, dtype=np.float64))

def polynomial(np, baseline, direction):
    return {"constant": sq(np, baseline),
            "alpha": 2.0 * float(np.sum(baseline * direction, dtype=np.float64)),
            "alpha2": sq(np, direction)}

def analyze(np, C, mu, T, W0, parent, state_E, counts, scope,
            threshold_factor, reference_smax):
    """One SVD. No alpha selection, model graph, labels, or candidate artifact."""
    d, k = C.shape
    m = T.shape[0]
    if k < 2 or mu.shape != (d,) or T.shape != (m, k):
        raise ValueError("GEOMETRY_SHAPE")
    if W0.shape != (m, d) or parent.shape != (m, d) or state_E.shape[0] != d:
        raise ValueError("CENTER_OR_STATE_SHAPE")
    if any(not bool(np.isfinite(x).all()) for x in (C, mu, T, W0, parent, state_E)):
        raise ValueError("NONFINITE_INPUT")
    if not (threshold_factor > 0 and reference_smax >= 0):
        raise ValueError("THRESHOLD_CONTRACT")
    mu_scale = float(np.max(np.abs(mu))) if mu.size else 0.0
    if mu_scale == 0.0:
        u_mu = np.zeros_like(mu)
        R = C.copy()
    else:
        scaled = mu / mu_scale
        u_mu = scaled / sq(np, scaled) ** 0.5
        R = C - mm(np, u_mu[:, None],
                   mm(np, u_mu[None, :], C, counts, scope), counts, scope)
    key = scope + "_SVD"
    counts[key + "_started"] += 1
    u, s, vt = np.linalg.svd(R, full_matrices=False)
    counts[key + "_completed"] += 1
    smax = float(s[0]) if len(s) else 0.0
    cutoff = float(threshold_factor * 2.0**-52 * max(R.shape) *
                   max(smax, reference_smax))
    rank = int(np.sum(s > cutoff))
    if rank > k - 1:
        raise ValueError("CENTERED_STRUCTURAL_RANK_EXCESS")
    ur, sr, vr = u[:, :rank].copy(), s[:rank], vt[:rank].copy()
    for j in range(rank):
        pivot = int(np.argmax(np.abs(ur[:, j])))
        if ur[pivot, j] < 0:
            ur[:, j] *= -1
            vr[j] *= -1
    if rank:
        rplus = mm(np, vr.T / sr, ur.T, counts, scope)
        left = -mm(np, T, vr.T, counts, scope) / sr
    else:
        rplus = np.zeros((k, d), dtype=np.float64)
        left = np.zeros((m, 0), dtype=np.float64)
    right = ur.T
    delta = mm(np, left, right, counts, scope)
    target_change = mm(np, delta, C, counts, scope)
    residual = T + target_change
    residual_formula = T - mm(np, mm(np, T, rplus, counts, scope), R, counts, scope)
    mean_residual = mm(np, delta, mu[:, None], counts, scope)
    state_before = mm(np, W0, state_E, counts, scope)
    state_change = mm(np, delta, state_E, counts, scope)
    budget_poly = polynomial(np, W0 - parent, delta)
    state_poly = polynomial(np, state_before, state_change)
    target_poly = polynomial(np, T, target_change)
    parent_sq, target_sq = sq(np, parent), sq(np, T)
    output = {
        "representation": "F64 geometry, not original unmerged F32 execution",
        "spectra_R": {"shape": list(R.shape), "singular_values": s.tolist(),
            "threshold": cutoff, "threshold_factor": threshold_factor,
            "reference_smax_C_from_previous_event": reference_smax,
            "retained_rank": rank, "rank_cap": k - 1,
            "rank_is_thresholded_F64_not_exact_algebraic": True},
        "C_squared_Frobenius": sq(np, C),
        "R_squared_Frobenius": sq(np, R),
        "mu_squared_norm": sq(np, mu),
        "zero_mean_constraint": mu_scale == 0.0,
        "C_column_sum_norm": sq(np, np.sum(C, axis=1)) ** 0.5,
        "R_against_normalized_mean_norm": sq(np, mm(np, u_mu[None, :], R, counts, scope)) ** 0.5,
        "target_squared_Frobenius": target_sq,
        "increment_squared_Frobenius": budget_poly["alpha2"],
        "increment_Frobenius": budget_poly["alpha2"] ** 0.5,
        "increment_relative_to_parent_Frobenius": (budget_poly["alpha2"]/parent_sq)**0.5 if parent_sq else None,
        "residual_squared_Frobenius": sq(np, residual),
        "residual_relative_to_original_target": (sq(np, residual)/target_sq)**0.5 if target_sq else None,
        "residual_formula_squared_Frobenius": sq(np, residual_formula),
        "formula_vs_explicit_residual_Frobenius": sq(np, residual-residual_formula)**0.5,
        "mean_protection_residual_Frobenius": sq(np, mean_residual)**0.5,
        "mean_protection_max_absolute": float(np.max(np.abs(mean_residual))) if mean_residual.size else 0.0,
        "parent_squared_Frobenius": parent_sq,
        "parent_center_squared_norm_polynomial": budget_poly,
        "option_contrast_energy_polynomial": target_poly,
        "within_option_state_energy_polynomial": state_poly,
        "within_option_state_columns": state_E.shape[1],
        "within_option_state_change_relative_to_original": (state_poly["alpha2"]/state_poly["constant"])**0.5 if state_poly["constant"] else None,
        "state_vs_option_metric_is_preactivation_geometry_not_predictive_information": True,
        "factorization_rank_upper_bound": rank,
        "factorization": "D = direction_left @ direction_right",
        "selected_alpha": None, "radius_selected": False,
        "hard_ACT_PRICE_X_constraint_applied": False,
        "exact_real_feasibility_proof_claimed": False,
        "candidate_checkpoint_created": False,
        "model_or_ACT0_compensation_executed": False,
        "production_admission": False,
    }
    arrays = {"R": R, "R_pseudoinverse": rplus, "direction_left": left,
              "direction_right": right, "residual": residual,
              "residual_formula": residual_formula, "mean_residual": mean_residual,
              "state_preactivation_before": state_before,
              "state_preactivation_unit_change": state_change}
    if any(not bool(np.isfinite(x).all()) for x in arrays.values()):
        raise ValueError("NONFINITE_OUTPUT")
    return output, arrays

def qualify(np, counts, threshold_factor):
    """Four predeclared coordinate facts, one SVD each; no random input."""
    eye = np.eye(3, dtype=np.float64)
    e0, e1 = eye[:, 0], eye[:, 1]
    cases = [
        ("mean_orthogonal_reachable", np.column_stack([e1, -e1]), e0, 0.0, 1.0),
        ("fully_mean_protected", np.column_stack([e0, -e0]), e0, 2.0, 0.0),
        ("zero_mean_constraint", np.column_stack([e1, -e1]), np.zeros(3), 0.0, 1.0),
        ("mean_induced_unreachable_component", np.column_stack([e0+e1, -e0+e1, -2*e1]), e0, 2.0, 1.0),
    ]
    records = []
    for name, C, mu, residual_sq, norm_sq in cases:
        out, _ = analyze(np, C, mu, C.copy(), eye, eye,
                         np.zeros((3, 0)), counts, "synthetic",
                         threshold_factor, 3.0)
        if abs(out["residual_squared_Frobenius"]-residual_sq)>1e-10:
            raise ValueError("SYNTHETIC_RESIDUAL:"+name)
        if abs(out["increment_squared_Frobenius"]-norm_sq)>1e-10:
            raise ValueError("SYNTHETIC_MINIMUM_NORM:"+name)
        if out["mean_protection_residual_Frobenius"]>1e-10:
            raise ValueError("SYNTHETIC_MEAN_PROTECTION:"+name)
        records.append({"case":name,"expected_residual_squared":residual_sq,
                        "expected_minimum_increment_squared":norm_sq,
                        "absolute_fact_tolerance":1e-10,"passed":True})
        counts["synthetic_cases_completed"] += 1
    return records


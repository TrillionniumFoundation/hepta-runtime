"""F64 geometry only; numpy is injected by the separately bound worker."""
def mm(np,a,b,counts,scope):
    key=scope+"_matrix_products"
    counts[key+"_started"]=counts.get(key+"_started",0)+1
    out=np.matmul(a,b)
    counts[key+"_completed"]=counts.get(key+"_completed",0)+1
    return out

def sq(np,x):
    return float(np.sum(np.asarray(x,dtype=np.float64)**2,dtype=np.float64))

def svd(np,x,counts,scope,name,threshold_factor,reference_smax=0.0,rank_cap=None):
    key=scope+"_SVD"
    counts[key+"_started"]=counts.get(key+"_started",0)+1
    u,s,vt=np.linalg.svd(x,full_matrices=False)
    counts[key+"_completed"]=counts.get(key+"_completed",0)+1
    smax=float(s[0]) if len(s) else 0.0
    threshold=float(threshold_factor*2.0**-52*max(x.shape)*max(smax,reference_smax))
    rank=int(np.sum(s>threshold))
    if rank_cap is not None and rank>rank_cap:
        raise ValueError("STRUCTURAL_CENTERED_RANK_EXCESS:"+name)
    ur=u[:,:rank];sr=s[:rank];vr=vt[:rank]
    inverse=mm(np,vr.T/sr,ur.T,counts,scope) if rank else np.zeros((x.shape[1],x.shape[0]),dtype=np.float64)
    diagnostics={"shape":list(x.shape),"singular_values":s.tolist(),"rank":rank,
                 "threshold":threshold,"threshold_factor":threshold_factor,
                 "reference_smax":reference_smax,"rank_cap":rank_cap,
                 "rank_is_thresholded_F64_not_exact_algebraic":True}
    return {"u":ur,"s":sr,"v":vr,"inverse":inverse,"diagnostics":diagnostics}

def analyze(np,W,K,A,C,parent,counts,scope,threshold_factor=128.0):
    """Two fixed geometry families, no selected alpha and no model predictions."""
    d=W.shape[1];m=W.shape[0]
    if W.shape!=(m,d) or A.shape[0]!=d or C.shape[0]!=d or K.shape[0]!=m or parent.shape!=W.shape:
        raise ValueError("GEOMETRY_SHAPE")
    if C.shape[1]<2 or any(not bool(np.isfinite(x).all()) for x in (W,K,A,C,parent)):
        raise ValueError("GEOMETRY_INPUT_FINITE")
    sa=svd(np,A,counts,scope,"protection_A",threshold_factor)
    sc=svd(np,C,counts,scope,"option_C",threshold_factor,rank_cap=C.shape[1]-1)
    protected_component=mm(np,sa["u"],mm(np,sa["u"].T,C,counts,scope),counts,scope)
    R=C-protected_component
    cmax=sc["diagnostics"]["singular_values"][0] if sc["diagnostics"]["singular_values"] else 0.0
    sr=svd(np,R,counts,scope,"protected_option_R",threshold_factor,reference_smax=cmax,rank_cap=C.shape[1]-1)
    sk=svd(np,K,counts,scope,"fixed_output_K",threshold_factor)
    T=mm(np,W,C,counts,scope)
    projection_right=mm(np,sr["inverse"],R,counts,scope)
    reachable_output=mm(np,K,mm(np,sk["inverse"],T,counts,scope),counts,scope)
    delta_lora_A=-mm(np,mm(np,sk["inverse"],T,counts,scope),sr["inverse"],counts,scope)
    restricted_delta=mm(np,K,delta_lora_A,counts,scope)
    if len(sr["s"]):
        full_left=-mm(np,T,sr["v"].T,counts,scope)/sr["s"]
        restricted_left=-mm(np,reachable_output,sr["v"].T,counts,scope)/sr["s"]
    else:
        full_left=np.zeros((m,0),dtype=np.float64)
        restricted_left=np.zeros((m,0),dtype=np.float64)
    full_delta=mm(np,full_left,sr["u"].T,counts,scope)
    restricted_from_small=mm(np,restricted_left,sr["u"].T,counts,scope)
    residual_formula_A=T-mm(np,reachable_output,projection_right,counts,scope)
    residual_formula_B=T-mm(np,T,projection_right,counts,scope)
    output_unreachable=T-reachable_output
    input_unreachable_in_reachable_output=reachable_output-mm(np,reachable_output,projection_right,counts,scope)
    E0=W-parent
    output={"representation":"F64 lift of source F32 words; not original unmerged F32 execution",
            "spectra":{k:v["diagnostics"] for k,v in [("A",sa),("C",sc),("R",sr),("K",sk)]},
            "input_geometry":{"C_squared_Frobenius":sq(np,C),"R_squared_Frobenius":sq(np,R),
                              "C_column_sum_norm":sq(np,np.sum(C,axis=1))**.5,
                              "R_against_retained_A_basis_norm":sq(np,mm(np,sa["u"].T,R,counts,scope))**.5,
                              "retained_R_basis_against_retained_A_basis_norm":sq(np,mm(np,sa["u"].T,sr["u"],counts,scope))**.5},
            "current":{"W_squared_Frobenius":sq(np,W),"parent_squared_Frobenius":sq(np,parent),
                       "current_minus_parent_squared":sq(np,E0),"WC_squared_Frobenius":sq(np,T)},
            "families":{},"all_results_are_geometry_not_quality":True,
            "exact_real_feasibility_or_machine_proof_claimed":False}
    for name,delta,formula in [("A_fixed_B_original_rows",restricted_delta,residual_formula_A),("B_full_W1_research_only",full_delta,residual_formula_B)]:
        actual_residual=T+mm(np,delta,C,counts,scope)
        protect_residual=mm(np,delta,A,counts,scope)
        a=sq(np,delta);b=2.0*float(np.sum(E0*delta,dtype=np.float64));c=sq(np,E0)
        values={"increment_squared_Frobenius":a,
                "increment_Frobenius":a**.5,
                "increment_relative_to_parent_Frobenius":(a/sq(np,parent))**.5 if sq(np,parent)>0 else None,
                "target_residual_squared_Frobenius":sq(np,actual_residual),
                "target_residual_relative_to_original_WC":(sq(np,actual_residual)/sq(np,T))**.5 if sq(np,T)>0 else None,
                "target_residual_formula_squared_Frobenius":sq(np,formula),
                "formula_vs_explicit_residual_Frobenius":sq(np,actual_residual-formula)**.5,
                "protection_residual_Frobenius":sq(np,protect_residual)**.5,
                "protection_max_absolute":float(np.max(np.abs(protect_residual))) if protect_residual.size else 0.0,
                "ACT_PRICE_X_protection_residual_Frobenius":sq(np,protect_residual[:,:-1])**.5,
                "ACT_PRICE_X_protection_max_absolute":float(np.max(np.abs(protect_residual[:,:-1]))) if protect_residual[:,:-1].size else 0.0,
                "mu_bar_protection_residual_Frobenius":sq(np,protect_residual[:,-1])**.5,
                "parent_center_squared_norm_polynomial":{"alpha2":a,"alpha":b,"constant":c,
                    "meaning":"||W_current_ideal-W_parent_stored + alpha*direction||_F^2; not native F32 admission"},
                "selected_alpha":None,"candidate_artifact_created":False,"quality_evaluated":False}
        output["families"][name]=values
    output["families"]["A_fixed_B_original_rows"].update({
        "LoRA_A_increment_Frobenius":sq(np,delta_lora_A)**.5,
        "fixed_B_unchanged":True,"fixed_scale":1.0,
        "LoRA_A_coefficient_dimension_in_retained_input_basis":K.shape[1]*len(sr["s"]),
        "effective_coefficient_dimension":len(sk["s"])*len(sr["s"]),
        "relative_to_base_total_rank_at_most_two_in_ideal_real_factor_model":True,
        "small_factor_vs_explicit_direction_Frobenius":sq(np,restricted_from_small-restricted_delta)**.5,
        "irreducible_output_component_squared":sq(np,output_unreachable),
        "irreducible_input_component_squared":sq(np,input_unreachable_in_reachable_output),
        "Pythagorean_residual_squared_error":sq(np,residual_formula_A)-sq(np,output_unreachable)-sq(np,input_unreachable_in_reachable_output)})
    output["families"]["B_full_W1_research_only"].update({
        "direction_rank_upper_bound_from_retained_factorization":len(sr["s"]),
        "coefficient_dimension_in_retained_input_basis":m*len(sr["s"]),
        "production_profile_compatible":False,"old_native_parameter_mask_or_admission_inherited":False})
    arrays={"C":C,"R":R,"WC":T,"K":K,"U_R":sr["u"],"full_W1_direction_left":full_left,
            "restricted_direction_left":restricted_left,"fixed_B_LoRA_A_direction":delta_lora_A,
            "residual_A":residual_formula_A,"residual_B":residual_formula_B}
    if any(not bool(np.isfinite(x).all()) for x in arrays.values()):raise ValueError("NONFINITE_GEOMETRY")
    return output,arrays

def qualify(np,counts,threshold_factor):
    """Four fixed exact-coordinate synthetic facts; no randomized input."""
    records=[]
    for case in ("reachable","output_inaccessible","protected_input","rank_deficient_fixed_B"):
        W=np.eye(4,dtype=np.float64);parent=W.copy()
        A=np.eye(4,dtype=np.float64)[:,[0]]
        # Last protection column is the mu_bar slot in actual geometry.
        axis={"reachable":1,"output_inaccessible":2,"protected_input":0,"rank_deficient_fixed_B":1}[case]
        v=np.eye(4,dtype=np.float64)[:,axis];C=np.column_stack([v,-v])
        K=np.eye(4,dtype=np.float64)[:,[1]]
        if case=="rank_deficient_fixed_B":K=np.column_stack([K[:,0],K[:,0]])
        out,arrays=analyze(np,W,K,A,C,parent,counts,"synthetic",threshold_factor)
        ra=out["families"]["A_fixed_B_original_rows"]["target_residual_squared_Frobenius"]
        rb=out["families"]["B_full_W1_research_only"]["target_residual_squared_Frobenius"]
        expected={"reachable":(0.,0.),"output_inaccessible":(2.,0.),"protected_input":(2.,2.),"rank_deficient_fixed_B":(0.,0.)}[case]
        if abs(ra-expected[0])>1e-10 or abs(rb-expected[1])>1e-10:raise ValueError("SYNTHETIC_RESIDUAL_FACT:"+case)
        for family in ("A_fixed_B_original_rows","B_full_W1_research_only"):
            if out["families"][family]["protection_residual_Frobenius"]>1e-10:raise ValueError("SYNTHETIC_PROTECTION:"+case+":"+family)
        if case=="rank_deficient_fixed_B":
            wanted=np.zeros((2,4),dtype=np.float64);wanted[:,1]=-.5
            if float(np.max(np.abs(arrays["fixed_B_LoRA_A_direction"]-wanted)))>1e-10:raise ValueError("SYNTHETIC_MINIMUM_A_NORM")
        records.append({"case":case,"expected_A_residual_squared":expected[0],"expected_B_residual_squared":expected[1],"passed":True})
        counts["synthetic_cases_completed"]=counts.get("synthetic_cases_completed",0)+1
    return records

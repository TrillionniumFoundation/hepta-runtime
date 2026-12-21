"""Thresholded F64 option/state separability; no model or label objective."""
def mm(np,a,b,counts,scope):
    k=scope+"_matrix_products"
    counts[k+"_started"]=counts.get(k+"_started",0)+1
    out=np.matmul(a,b)
    counts[k+"_completed"]=counts.get(k+"_completed",0)+1
    return out

def sq(np,x):
    return float(np.sum(np.asarray(x,dtype=np.float64)**2,dtype=np.float64))

def polynomial(np,a,d):
    return {"constant":sq(np,a),"alpha":2.0*float(np.sum(a*d,dtype=np.float64)),
            "alpha2":sq(np,d)}

def svd(np,x,counts,scope,which):
    for k in (scope+"_SVD",scope+"_"+which+"_SVD"):
        counts[k+"_started"]=counts.get(k+"_started",0)+1
    out=np.linalg.svd(x,full_matrices=False)
    for k in (scope+"_SVD",scope+"_"+which+"_SVD"):
        counts[k+"_completed"]=counts.get(k+"_completed",0)+1
    return out

def canonicalize(np,u,v=None):
    u=u.copy();v=None if v is None else v.copy()
    for j in range(u.shape[1]):
        pivot=int(np.argmax(np.abs(u[:,j])))
        if u[pivot,j]<0:
            u[:,j]*=-1
            if v is not None:v[j]*=-1
    return u,v

def analyze(np,C,mu,T,W0,parent,E,counts,scope,threshold_factor,reference_smax_C,A_rank_cap):
    d,k=C.shape;m=T.shape[0]
    if k<2 or mu.shape!=(d,) or T.shape!=(m,k) or E.shape[0]!=d:
        raise ValueError("GEOMETRY_SHAPE")
    if W0.shape!=(m,d) or parent.shape!=(m,d):
        raise ValueError("WEIGHT_SHAPE")
    if any(not bool(np.isfinite(x).all()) for x in (C,mu,T,W0,parent,E)):
        raise ValueError("NONFINITE_INPUT")
    if not(threshold_factor>0 and reference_smax_C>=0 and 0<=A_rank_cap<=min(d,E.shape[1]+1)):
        raise ValueError("THRESHOLD_OR_RANK_CAP")
    A=np.column_stack((mu,E))
    ua,sa,_=svd(np,A,counts,scope,"A")
    amax=float(sa[0]) if len(sa) else 0.0
    tauA=float(threshold_factor*2.0**-52*max(A.shape)*amax)
    rankA=int(np.sum(sa>tauA))
    if rankA>A_rank_cap:
        raise ValueError("CENTERED_STATE_STRUCTURAL_RANK_EXCESS")
    ua,_=canonicalize(np,ua[:,:rankA])
    R=C-mm(np,ua,mm(np,ua.T,C,counts,scope),counts,scope) if rankA else C.copy()
    ur,sr,vr=svd(np,R,counts,scope,"R")
    rmax=float(sr[0]) if len(sr) else 0.0
    tauR=float(threshold_factor*2.0**-52*max(R.shape)*max(rmax,reference_smax_C))
    rankR=int(np.sum(sr>tauR))
    if rankR>k-1:
        raise ValueError("CENTERED_OPTION_STRUCTURAL_RANK_EXCESS")
    ur,vr=canonicalize(np,ur[:,:rankR],vr[:rankR])
    if rankR:
        rplus=mm(np,vr.T/sr[:rankR],ur.T,counts,scope)
        left=-mm(np,T,vr.T,counts,scope)/sr[:rankR]
    else:
        rplus=np.zeros((k,d),dtype=np.float64)
        left=np.zeros((m,0),dtype=np.float64)
    right=ur.T
    D=mm(np,left,right,counts,scope)
    dc=mm(np,D,C,counts,scope)
    residual=T+dc
    formula=T-mm(np,mm(np,T,rplus,counts,scope),R,counts,scope)
    dmu=mm(np,D,mu[:,None],counts,scope)
    state_before=mm(np,W0,E,counts,scope)
    state_change=mm(np,D,E,counts,scope)
    if rankA:
        unretained_A=A-mm(np,ua,mm(np,ua.T,A,counts,scope),counts,scope)
        R_against_A=mm(np,ua.T,R,counts,scope)
        A_orth_error=mm(np,ua.T,ua,counts,scope)-np.eye(rankA,dtype=np.float64)
    else:
        unretained_A=A.copy()
        R_against_A=np.zeros((0,k))
        A_orth_error=np.zeros((0,0))
    budget=polynomial(np,W0-parent,D)
    state=polynomial(np,state_before,state_change)
    option=polynomial(np,T,dc)
    parent_sq,target_sq=sq(np,parent),sq(np,T)
    result={
        "representation":"Thresholded F64 geometry; no original F32 model execution.",
        "target_constraints":"D mu=0 and D E=0 in the exact-real problem.",
        "thresholded_A_protection_is_not_full_A_exact_proof":True,
        "A_spectrum":{"shape":list(A.shape),"singular_values":sa.tolist(),"threshold":tauA,
                      "retained_rank":rankA,"structural_rank_cap":A_rank_cap},
        "R_spectrum":{"shape":list(R.shape),"singular_values":sr.tolist(),"threshold":tauR,
                      "retained_rank":rankR,"structural_rank_cap":k-1,
                      "fixed_reference_smax_C":reference_smax_C},
        "rank_is_thresholded_not_exact_algebraic":True,
        "C_column_sum_norm":sq(np,np.sum(C,axis=1))**0.5,
        "A_squared_Frobenius":sq(np,A),"E_squared_Frobenius":sq(np,E),
        "R_squared_Frobenius":sq(np,R),"target_squared_Frobenius":target_sq,
        "unretained_A_residual_Frobenius":sq(np,unretained_A)**0.5,
        "R_against_retained_A_basis_Frobenius":sq(np,R_against_A)**0.5,
        "retained_A_orthogonality_residual_Frobenius":sq(np,A_orth_error)**0.5,
        "increment_Frobenius":budget["alpha2"]**0.5,
        "increment_squared_Frobenius":budget["alpha2"],
        "increment_relative_to_parent":(budget["alpha2"]/parent_sq)**0.5 if parent_sq else None,
        "parent_squared_Frobenius":parent_sq,
        "target_residual_squared_Frobenius":sq(np,residual),
        "target_residual_relative":(sq(np,residual)/target_sq)**0.5 if target_sq else None,
        "target_formula_residual_squared_Frobenius":sq(np,formula),
        "formula_vs_explicit_residual_Frobenius":sq(np,residual-formula)**0.5,
        "mean_protection_residual_Frobenius":sq(np,dmu)**0.5,
        "mean_protection_max_absolute":float(np.max(np.abs(dmu))) if dmu.size else 0.0,
        "state_protection_residual_Frobenius":sq(np,state_change)**0.5,
        "state_protection_max_absolute":float(np.max(np.abs(state_change))) if state_change.size else 0.0,
        "full_A_protection_residual_Frobenius":(sq(np,dmu)+sq(np,state_change))**0.5,
        "within_state_change_relative_to_original":(state["alpha2"]/state["constant"])**0.5 if state["constant"] else None,
        "parent_center_squared_norm_polynomial":budget,
        "option_contrast_energy_polynomial":option,
        "within_option_state_energy_polynomial":state,
        "factorization_rank_upper_bound":rankR,
        "candidate_or_alpha_or_radius_selected":False,
        "exact_real_feasibility_proof_claimed":False,
        "predictive_information_or_quality_claimed":False,
        "ACT_protection_or_compensation_claimed":False,
    }
    factors={"A_retained_basis":ua,"A_singular_values":sa,"R_singular_values":sr,
             "R":R,"R_pseudoinverse":rplus,"direction_left":left,"direction_right":right,
             "residual":residual,"residual_formula":formula,"mean_residual":dmu}
    states={"E":E,"state_preactivation_before":state_before,
            "state_preactivation_unit_change":state_change}
    if any(not bool(np.isfinite(x).all()) for x in list(factors.values())+list(states.values())):
        raise ValueError("NONFINITE_OUTPUT")
    return result,factors,states

def qualify(np,counts,threshold_factor):
    eye=np.eye(4,dtype=np.float64)
    e0,e1,e2=eye[:,0],eye[:,1],eye[:,2]
    c2=np.column_stack((e1,-e1))
    s1=np.column_stack((e1,-e1));s2=np.column_stack((e2,-e2))
    partial=np.column_stack((e1+e2,-e1+e2,-2*e2))
    wzero=eye.copy();wzero[1,1]=0.0
    cases=[
        ("separate_state_reachable",c2,e0,s2,eye,c2.copy(),0.0,1.0,1),
        ("state_option_overlap_unreachable",c2,e0,s1,eye,c2.copy(),2.0,0.0,0),
        ("partial_state_overlap",partial,e0,s1,eye,partial.copy(),2.0,1.0,1),
        ("overlap_but_zero_target",c2,e0,s1,wzero,np.zeros_like(c2),0.0,0.0,0),
    ]
    records=[]
    for name,C,mu,E,W,T,residual_sq,norm_sq,rankR in cases:
        got,_,_=analyze(np,C,mu,T,W,W,E,counts,"synthetic",threshold_factor,3.0,2)
        if got["A_spectrum"]["retained_rank"]!=2 or got["R_spectrum"]["retained_rank"]!=rankR:
            raise ValueError("SYNTHETIC_RANK:"+name)
        if abs(got["target_residual_squared_Frobenius"]-residual_sq)>1e-10:
            raise ValueError("SYNTHETIC_RESIDUAL:"+name)
        if abs(got["increment_squared_Frobenius"]-norm_sq)>1e-10:
            raise ValueError("SYNTHETIC_MINIMUM_NORM:"+name)
        if got["full_A_protection_residual_Frobenius"]>1e-10:
            raise ValueError("SYNTHETIC_STATE_OR_MEAN_PROTECTION:"+name)
        records.append({"case":name,"expected_rank_A":2,"expected_rank_R":rankR,
                        "expected_residual_squared":residual_sq,
                        "expected_minimum_increment_squared":norm_sq,
                        "absolute_fact_tolerance":1e-10,"passed":True})
        counts["synthetic_cases_completed"]+=1
    return records




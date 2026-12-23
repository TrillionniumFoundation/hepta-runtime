#!/usr/bin/env python3
"""Pinned-source audit and independent NumPy CCF math validation.
NOT upstream Torch execution, model evaluation, or evidence of NDU improvement.
"""
from __future__ import annotations
import ast, hashlib, importlib.util, json, math, os, platform, resource, sys, time
from pathlib import Path
os.environ.setdefault("OPENBLAS_NUM_THREADS","1")
os.environ.setdefault("OMP_NUM_THREADS","1")
import numpy as np
ROOT=Path(__file__).resolve().parent
CHECKS=[]
CALLS=0
SEED=20261222
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def mx(x): return float(np.max(np.abs(x))) if np.size(x) else 0.0
def err(x,y): return mx(x-y)/max(1.0,mx(x),mx(y))
def check(name,ok,**data):
    row={"name":name,"passed":bool(ok),**data}; CHECKS.append(row)
    if not ok: raise AssertionError(json.dumps(row,sort_keys=True))
def moment(x):
    s=x.T@x
    return s/np.trace(s)
def ccf(a,c,g,mu=1.0,eps_rel=.1):
    """Admissible-input formula. Extra finite guards here are ours, not upstream."""
    global CALLS
    CALLS+=1
    a,c,g=map(np.asarray,(a,c,g))
    if a.ndim!=2: raise ValueError("A must be [r,d]")
    d=a.shape[1]
    if d==0 or c.shape!=(d,d) or g.shape!=(d,d): raise ValueError("shape mismatch")
    if not math.isfinite(mu) or mu<0: raise ValueError("finite mu>=0 required")
    if not math.isfinite(eps_rel) or eps_rel<=0: raise ValueError("positive finite ridge required")
    if not all(np.all(np.isfinite(x)) for x in (a,c,g)): raise ValueError("finite inputs required")
    a64,c64,g64=(x.astype(np.float64) for x in (a,c,g))
    tr=float(np.trace(c64)); eps=eps_rel*(tr if tr>0 else 1.0)/d
    ct=c64+eps*np.eye(d)
    if mu==0: return a.copy(),eps,"identity_clone"
    rhs=ct@a64.T; m=ct+mu*g64; m=.5*(m+m.T)
    try:
        l=np.linalg.cholesky(m)
        out=np.linalg.solve(l.T,np.linalg.solve(l,rhs))
        solver="numpy_cholesky_two_solves"
    except np.linalg.LinAlgError:
        out=np.linalg.solve(m,rhs); solver="numpy_lu_fallback"
    return out.T.astype(a.dtype),eps,solver
def obj(w,a,ct,g,mu):
    v=w-a
    return float(np.sum((v@ct)*v)+mu*np.sum((w@g)*w))
def audit_source():
    identity=json.loads((ROOT/"UPSTREAM_SOURCE_IDENTITY.json").read_text())
    check("pinned_commit",identity["commit"]=="ee379b9b6b6df4d8bc97606008e8b8ae14998131",
          commit=identity["commit"])
    for f in identity["files"]:
        actual=sha(ROOT/"upstream"/f["path"])
        check("upstream_unchanged/"+f["path"],actual==f["sha256"],sha256=actual)
    p=ROOT/"upstream/ccf_lora/core.py"; source=p.read_text()
    node=next(x for x in ast.parse(source).body if isinstance(x,ast.FunctionDef) and x.name=="compute_ccf_filter")
    block=ast.get_source_segment(source,node)
    required=["rhs = sc_reg @ a64.transpose(0, 1)","torch.cholesky_solve(rhs, chol)",
              "return lora_a.detach().clone()","mat = 0.5 * (mat + mat.transpose(0, 1))",
              "eps_rel * (tr_sc if tr_sc > 0.0 else 1.0) / float(d)"]
    check("official_operator_static_direction",all(s in block for s in required),
          first_line=node.lineno,last_line=node.end_lineno,method="source review only; no Torch import")
    return identity
def run_math():
    rng=np.random.default_rng(SEED)
    c=np.array([[.8,.15],[.15,.2]])
    g=np.array([[.2,-.12],[-.12,.8]])
    a=np.array([[.7,-1.3],[2.,.25]])
    mu=4.; af,eps,solver=ccf(a,c,g,mu)
    ct=c+eps*np.eye(2); m=ct+mu*g; inv=np.linalg.inv(m)
    direct=a@ct@inv; wrong=a@inv@ct
    l=np.linalg.cholesky(m)
    wrong_tri=np.linalg.solve(l,np.linalg.solve(l.T,ct@a.T)).T
    check("correct_cholesky_direction",err(af,direct)<2e-14,relative_error=err(af,direct),
          tolerance=2e-14,commutator=mx(ct@g-g@ct),min_eigenvalue=float(np.linalg.eigvalsh(m).min()))
    check("wrong_matrix_order_negative_control",mx(af-wrong)>1e-3,max_abs_error=mx(af-wrong))
    check("wrong_triangular_order_negative_control",mx(af-wrong_tri)>1e-3,max_abs_error=mx(af-wrong_tri))
    check("stationarity",mx(af@m-a@ct)<2e-14,max_abs_residual=mx(af@m-a@ct),tolerance=2e-14)
    deltas=[]; errors=[]; fstar=obj(af,a,ct,g,mu)
    for _ in range(64):
        v=rng.normal(size=a.shape)*.03
        actual=obj(af+v,a,ct,g,mu)-fstar
        deltas.append(actual); errors.append(abs(actual-float(np.sum((v@m)*v))))
    check("quadratic_completion_64",min(deltas)>0 and max(errors)<1e-13,
          min_objective_increase=min(deltas),max_completion_error=max(errors),
          note="numerical examples; strict convexity follows conditionally from SPD M")
    cases=[]
    for dtype in (np.float16,np.float32,np.float64):
        ai=np.array([[0.,-0.],[.7,-1.3]],dtype=dtype)
        out,_,_=ccf(ai,c,g,0.)
        cases.append({"dtype":str(ai.dtype),"byte_identity":ai.tobytes()==out.tobytes(),
                      "shares_memory":bool(np.shares_memory(ai,out))})
    check("mu_zero_copy_bit_identity",all(x["byte_identity"] and not x["shares_memory"] for x in cases),cases=cases)
    out,_,_=ccf(a,c,np.zeros_like(g),16.)
    check("zero_general_moment",err(a,out)<2e-14,relative_error=err(a,out))
    out,eps,_=ccf(a,np.zeros_like(c),g)
    check("zero_domain_trace_low_level",eps==.05 and np.all(np.isfinite(out)),eps=eps,
          note="upstream collector rejects zero-trace statistics; this is low-level fallback only")
    cr=np.diag([1.,0.]); gr=np.array([[.5,.5],[.5,.5]])
    out,_,solver=ccf(a,cr,gr)
    check("rank_deficient_moments",solver=="numpy_cholesky_two_solves" and np.all(np.isfinite(out)),solver=solver)
    d,r,mout=7,2,4
    xc,xg=rng.normal(size=(19,d)),rng.normal(size=(23,d))
    xc[:,0]*=5; xg[:,3]*=4
    c,g=moment(xc),moment(xg)
    a,b=rng.normal(size=(r,d)),rng.normal(size=(mout,r))
    a0,b0=a.copy(),b.copy()
    af,eps,_=ccf(a,c,g,2.); ct=c+eps*np.eye(d); mat=ct+2*g
    full=np.linalg.solve(mat,ct@(b@a).T).T
    check("full_layer_solution_and_B_untouched",err(b@af,full)<2e-14
          and b.tobytes()==b0.tobytes() and a.tobytes()==a0.tobytes(),
          relative_error=err(b@af,full),output_rank=int(np.linalg.matrix_rank(b@af)),maximum_rank=r)
    gauge=np.array([[2.,.7],[.2,.6]])
    ga,_,_=ccf(gauge@a,c,g,2.)
    compare=b@np.linalg.inv(gauge)@ga
    check("LoRA_internal_basis",err(compare,b@af)<2e-14,relative_error=err(compare,b@af),
          condition_number=float(np.linalg.cond(gauge)))
    q,_=np.linalg.qr(rng.normal(size=(d,d)))
    qa,_,_=ccf(a@q.T,q@c@q.T,q@g@q.T,2.)
    check("orthogonal_input_basis",err(qa@q,af)<3e-14,relative_error=err(qa@q,af),tolerance=3e-14)
    t=np.diag([3.,.2,1.5,.7,2.,.6,1.]); t[0,1]=.8
    ti=np.linalg.inv(t); cn,gn,an=t@c@t.T,t@g@t.T,a@ti
    naive,epsn,_=ccf(an,cn,gn,2.)
    check("nonorthogonal_isotropic_ridge_negative_control",err(naive@t,af)>1e-4,
          relative_error=err(naive@t,af),original_eps=eps,new_eps=epsn,
          note="fixed isotropic ridge rule is not equivariant under arbitrary input bases")
    ctn=cn+eps*(t@t.T); mn=ctn+2*gn
    corrected=np.linalg.solve(mn.T,(an@ctn).T).T
    check("nonorthogonal_congruence_metric",err(corrected@t,af)<5e-14,relative_error=err(corrected@t,af),
          note="congruence of fixed moments and ridge; separately renormalizing traces changes the objective")
    mus=[0.,.25,1.,4.,16.]; risks=[]
    for u in mus:
        w,_,_=ccf(a,c,g,u); risks.append(float(np.sum((w@g)*w)))
    check("surrogate_general_energy_monotone",all(x>y for x,y in zip(risks,risks[1:])),mu=mus,energy=risks,
          note="not downstream safety, trading return, NDU, or CVaR")
    ce=np.diag([.99,.01]); ge=np.array([[.5,.499],[.499,.5]])
    gate,_,_=ccf(np.eye(2),ce,ge,4.)
    norm=float(np.linalg.norm(gate,2)); slack=np.linalg.eigvalsh(ge-gate@ge@gate.T)
    check("Euclidean_amplification_negative_control",norm>1.01,operator_norm=norm,
          eigenvalues=np.linalg.eigvals(gate).tolist())
    check("general_covariance_metric_contraction",float(slack.min())>-1e-14,
          slack_eigenvalues=slack.tolist(),tolerance=1e-14)
    cast=[]
    for dtype in (np.float16,np.float32,np.float64):
        ai=a.astype(dtype); low,_,_=ccf(ai,c,g,2.); high,_,_=ccf(ai.astype(np.float64),c,g,2.)
        cast.append({"dtype":str(np.dtype(dtype)),"preserved":low.dtype==ai.dtype,
                     "relative_cast_error":err(low.astype(np.float64),high)})
    check("output_dtype",all(x["preserved"] for x in cast),cases=cast)
    other=rng.normal(size=(19,d)); other[:,5]*=7
    ao,_,_=ccf(a,moment(other),g,2.)
    check("same_dimension_distinct_activation_sites",err(ao,af)>1e-3,relative_difference=err(ao,af),
          note="dimension equality alone does not authorize covariance sharing")
    ap,bp=rng.normal(size=(r,d)),rng.normal(size=(mout,r))
    ac,bc=rng.normal(size=(r,d)),rng.normal(size=(mout,r))
    parent,current=bp@ap,bc@ac; delta=current-parent
    ja,jb=np.concatenate([ac,ap],axis=0),np.concatenate([bc,-bp],axis=1)
    jf,_,_=ccf(ja,c,g,2.); gate,_,_=ccf(np.eye(d),c,g,2.)
    pr=parent+jb@jf; br=current@gate
    check("parent_delta_combined_factors",err(jb@jf,delta@gate)<3e-14,relative_error=err(jb@jf,delta@gate),
          original_rank=r,combined_factor_rank=2*r,actual_delta_rank=int(np.linalg.matrix_rank(delta)))
    check("base_vs_parent_reference_negative_control",err(pr,br)>1e-3
          and err(pr-br,parent@(np.eye(d)-gate))<3e-14,
          relative_difference=err(pr,br),identity_residual=err(pr-br,parent@(np.eye(d)-gate)))
    invalid=[("wrong_A_rank",np.zeros(2),np.eye(2),np.eye(2),1.,.1),
             ("wrong_covariance_shape",np.zeros((1,3)),np.eye(2),np.eye(2),1.,.1),
             ("negative_mu",np.zeros((1,2)),np.eye(2),np.eye(2),-1.,.1),
             ("NaN_mu",np.zeros((1,2)),np.eye(2),np.eye(2),math.nan,.1),
             ("zero_ridge",np.zeros((1,2)),np.eye(2),np.eye(2),1.,0.)]
    rejected=[]
    for name,ai,ci,gi,u,e in invalid:
        try: ccf(ai,ci,gi,u,e)
        except ValueError: rejected.append(name)
    check("our_wrapper_input_guards",len(rejected)==len(invalid),rejected=rejected,
          attribution="independent wrapper only; no claim upstream rejects every case")
def main():
    output=ROOT/"NUMPY_CORE_VALIDATION_RESULT.json"
    if output.exists(): raise FileExistsError("create-only output")
    wall,cpu=time.perf_counter(),time.process_time()
    identity=audit_source(); run_math()
    result={"schema":"hepta.ccf.core-math-validation.v1","status":"passed",
            "upstream_repository":identity["repository"],"upstream_commit":identity["commit"],
            "official_torch_path_executed":False,"official_pytest_executed":False,
            "reason":"Existing inspected ROG/local Python has no Torch/pytest. No package or model installed.",
            "implementation":"independent NumPy transcription plus official source audit",
            "seed":SEED,"rng":"NumPy default_rng PCG64",
            "validation_source_sha256":sha(__file__),"upstream_identity_sha256":sha(ROOT/"UPSTREAM_SOURCE_IDENTITY.json"),
            "model_forwards":0,"gradient_updates":0,"cloud_science_submissions":0,"production_parameter_writes":0,
            "operator_calls_including_guard_negatives":CALLS,"check_count":len(CHECKS),"checks":CHECKS,
            "cpu_seconds":time.process_time()-cpu,"wall_seconds":time.perf_counter()-wall,
            "max_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "environment":{"python":sys.version,"numpy":np.__version__,"platform":platform.platform(),
                           "torch_available":importlib.util.find_spec("torch") is not None,
                           "pytest_available":importlib.util.find_spec("pytest") is not None,
                           "blas_threads_requested":os.environ.get("OPENBLAS_NUM_THREADS")},
            "claim_boundary":["Not official Torch or upstream pytest execution.",
                              "Not paper LLM/Pocket4/adapter quality reproduction.",
                              "No real checkpoint weights or activation covariances used.",
                              "Numerical residuals are not exact proofs of all F64 behavior.",
                              "A fixed quadratic optimum does not imply end-to-end policy improvement."]}
    with output.open("x") as f: json.dump(result,f,indent=2,sort_keys=True,allow_nan=False); f.write("\n")
    print(json.dumps({k:result[k] for k in ("status","check_count","operator_calls_including_guard_negatives",
          "cpu_seconds","wall_seconds","max_rss_kib","validation_source_sha256","official_torch_path_executed")},sort_keys=True))
    print(json.dumps({"result_sha256":sha(output)},sort_keys=True))
if __name__=="__main__": main()

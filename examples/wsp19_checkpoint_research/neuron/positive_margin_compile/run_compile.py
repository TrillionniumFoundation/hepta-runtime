"""Prospectively strengthen only old editable Q comparisons; no new test use."""
from pathlib import Path
from fractions import Fraction as F
import datetime,gzip,hashlib,importlib.util,json,os,sys,time,traceback
for name in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):os.environ[name]='1'
import numpy as np
from scipy.optimize import minimize,LinearConstraint
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
sys.path.insert(0,str(ROOT/'guard_weight_compile'))
spec=importlib.util.spec_from_file_location('original_guard_compile',ROOT/'guard_weight_compile/run_compile.py')
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
def sha(x):return hashlib.sha256(x).hexdigest()
def save(name,obj):
    data=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with (HERE/name).open('xb') as f:f.write(data)
    return sha(data)
def main():
    wall,cpu=time.perf_counter(),time.process_time()
    pb=(HERE/'PROTOCOL_FROZEN.json').read_bytes();p=json.loads(pb)
    save('RUN_STARTED.json',dict(protocol_sha256=sha(pb),source_sha256=sha(Path(__file__).read_bytes()),utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),no_new_holdout_scores_observed=True))
    if sha((ROOT/'guard_weight_compile/run_compile.py').read_bytes())!=p['original_compile_sha256']:raise ValueError('compiler drift')
    baseline_path=c.audit.SOURCE/'inputs/fit_53_A.json.gz'
    data=gzip.decompress(baseline_path.read_bytes())
    if sha(data)!=p['baseline_raw_sha256']:raise ValueError('baseline drift')
    base=json.loads(data);ctx=c.audit.p.load_context(c.audit.SOURCE/'vendor/frozen_joint');Actor=c.actual_policy_class(ctx)
    previous=json.loads((ROOT/'robust_law_followup/RESULTS.json').read_text())
    schedules=json.loads((ROOT/'fresh_law_audit/FRESH_SCHEDULES.json').read_text());by_id={x['public']['id']:x['public'] for x in schedules}
    worlds=[c.prepare_world(ctx,Actor,base,by_id[w['world_id']],w) for w in previous['worlds']]
    if sum(len(w['states']) for w in worlds)!=1004:raise ValueError('old support drift')
    margin=F(p['margin']);cap=F(p['cap_frobenius'])
    A,b,strict,meta,terms,fixed=c.constraints(worlds,ctx.head(base)[:3],margin)
    original_b=b.copy();b=b-(~strict.astype(bool))*float(margin)
    save('CONSTRAINT_SUMMARY.json',dict(rows=len(A),old_strict=int(strict.sum()),strengthened_old_weak=int((~strict.astype(bool)).sum()),fixed_terminal_comparisons=fixed,A_sha256=sha(A.tobytes()),old_b_sha256=sha(original_b.tobytes()),new_b_sha256=sha(b.tobytes()),minimum_declared_editable_margin=float(margin)))
    opt=dict(primal_feasibility_tolerance=1e-9,dual_feasibility_tolerance=1e-9,time_limit=45,maxiter=100000)
    lpA=np.vstack([np.c_[A,np.zeros(len(A))],np.c_[np.eye(147),-np.ones(147)],np.c_[-np.eye(147),-np.ones(147)]])
    lpb=np.r_[b,np.zeros(294)]
    lp,receipt=c.run_lp(np.r_[np.zeros(147),1.],lpA,lpb,[(None,None)]*147+[(0,None)],opt)
    save('LP_SOLVER.json',receipt)
    if not lp.success:raise RuntimeError('fixed strengthened LP infeasible or solver failure; no relaxation')
    c.HERE=HERE
    inspected_lp=c.inspect_candidate('positive_margin_lp',lp.x[:147],base,ctx,Actor,worlds,A,b,cap)
    qstart=time.process_time()
    def callback(_d):
        if time.process_time()-qstart>45:raise TimeoutError('fixed QP budget')
    qp=minimize(lambda d:.5*float(d@d),lp.x[:147],jac=lambda d:d,constraints=[LinearConstraint(A,-np.inf,b)],method='SLSQP',callback=callback,options=dict(maxiter=400,ftol=1e-12,disp=False))
    save('QP_SOLVER.json',dict(success=bool(qp.success),status=int(qp.status),message=str(qp.message),iterations=int(qp.nit),objective=float(qp.fun)))
    if not qp.success or not np.isfinite(qp.x).all():raise RuntimeError('fixed strengthened QP failed; no fallback')
    candidate=c.inspect_candidate('positive_margin_qp',qp.x,base,ctx,Actor,worlds,A,b,cap)
    model=json.loads(gzip.decompress((HERE/'private/positive_margin_qp_checkpoint.json.gz').read_bytes()));actor=Actor(model)
    margins=[]
    for w in worlds:
        for state,mask,target in zip(w['states'],w['masks'],w['target']):
            scores=np.asarray(actor.predict(w['public'],state)['q']);target=int(target)
            for competitor in map(int,np.flatnonzero(mask)):
                if competitor!=target and (target not in c.audit.TERMINAL or competitor not in c.audit.TERMINAL):margins.append(float(scores[target]-scores[competitor]))
    actual_min=min(margins)
    accepted=candidate['accepted_as_capped_compile'] and actual_min>=float(margin)/2
    save('RESULTS.json',dict(status='completed_without_retuning',protocol_sha256=sha(pb),candidate=candidate,lp_candidate=inspected_lp,actual_editable_margin_min=actual_min,minimum_required_actual_margin=float(margin)/2,editable_comparisons=len(margins),accepted_on_old1004=bool(accepted),scope=p['scope'],no_new_holdout_scores_observed_before_seal=True,total_cpu_seconds=time.process_time()-cpu,total_wall_seconds=time.perf_counter()-wall))
    save('CANDIDATE_SEALED.json',dict(candidate_sha256=candidate['serialized_checkpoint_sha256'],accepted_on_old1004=bool(accepted),utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),no_new_holdout_scores_observed=True,original_four_arm_experiment_unchanged=True))
if __name__=='__main__':
    try:main()
    except BaseException:
        with (HERE/'FAILURE.txt').open('x') as f:f.write(traceback.format_exc())
        raise

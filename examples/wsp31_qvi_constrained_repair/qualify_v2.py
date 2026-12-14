"""Four fixed tiny solves to qualify v2 readback and original-RHS certificates.

No QVI input/feature/checkpoint import, forward, or model optimization occurs.
The historical v1 qualification is retained rather than rerun or replaced.
"""
import argparse
import datetime
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import time
import traceback
import numpy as np
from scipy.sparse import csc_matrix, hstack, vstack
from highs_adapter_v2 import solve, assert_profile
import highs_adapter_v2 as adapter
from certificates_v2 import qp_bound, lp_upper, primal, record
from repair_problem import upward

HERE=Path(__file__).resolve().parent
GAP=F(1,2**30)
TOL=2e-6


def fraction(item):
    return F(int(item['numerator']),int(item['denominator']))


def main(out):
    if out.exists():raise FileExistsError(out)
    seal_bytes=(HERE/'QUALIFICATION_V2_SOURCE_SEALED.json').read_bytes()
    seal=json.loads(seal_bytes)
    for name,digest in seal['sources'].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('Qualification source differs: '+name)
    profile=assert_profile(); records=[]; calls=0; run_start=adapter.RUN_CALLS; start=time.perf_counter()
    def invoke(*args,**kwargs):
        nonlocal calls
        calls+=1
        if calls>4:raise RuntimeError('Fixed tiny solve budget exceeded')
        r=solve(*args,**kwargs)
        assert (r['optimal_status'] and r['model_readback']['passed'] and r['info_valid']
                and r['value_valid'] and r['dual_valid'] and r['returned_vector_shapes_valid']
                and r['returned_vectors_finite']),r
        return r
    failure=None
    try:
        a=csc_matrix((0,1))
        r=invoke([-2.],a,[],[-np.inf],[np.inf],identity_hessian=True)
        cert=qp_bound(a,[],[-2.],[-np.inf],[np.inf],r['row_dual'],r['col_dual'],r['col_value'])
        assert abs(r['col_value'][0]-2.)<=TOL and abs(r['objective']+2.)<=TOL
        assert cert['gap_is_suboptimality_upper_bound'] and 0<=fraction(cert['gap'])<=GAP
        records.append(dict(name='free_bound_identity_hessian_readback',solver=r,certificate=cert,passed=True))

        q=F(1,3); qup=upward(q); a=csc_matrix([[1.]])
        assert F(qup)>q
        r=invoke([0.],a,[qup],[-np.inf],[np.inf],identity_hessian=True)
        cert=qp_bound(a,[q],[0.],[-np.inf],[np.inf],r['row_dual'],r['col_dual'],r['col_value'])
        assert cert['gap_is_suboptimality_upper_bound'] and 0<=fraction(cert['gap'])<=GAP
        assert fraction(cert['lower_bound'])<=q*q/2
        # Compare a deliberately wrong rounded-problem bound without using it
        # as the original-problem certificate.
        mu=F(qup); wrong=mu*F(qup)-mu*mu/2; valid=mu*q-mu*mu/2
        assert wrong>q*q/2 and valid<=q*q/2 and wrong>valid
        records.append(dict(name='original_nonrepresentable_rhs_dual_bound',solver=r,certificate=cert,
                            original_rhs=record(q),solver_upward_rhs=record(F(qup)),
                            rounded_problem_bound_is_not_original_bound=True,passed=True))

        tau=F(1,2**20); threshold=F(1,4)+tau
        a=np.zeros((1,90));a[0,0]=1.;a=csc_matrix(a)
        lo=-np.ones(90);hi=np.ones(90);hi[1]=-.125
        expected=np.zeros(90);expected[0]=float(threshold);expected[1]=-.125
        r=invoke(np.zeros(90),a,[float(threshold)],lo,hi,identity_hessian=True)
        cert=qp_bound(a,[threshold],np.zeros(90),lo,hi,r['row_dual'],r['col_dual'],r['col_value'])
        assert np.max(abs(np.asarray(r['col_value'])-expected))<=TOL
        assert cert['gap_is_suboptimality_upper_bound'] and 0<=fraction(cert['gap'])<=GAP
        assert r['model_readback']['hessian_dimension']==90 and r['row_dual'][0]>0 and r['col_dual'][1]<0
        records.append(dict(name='physical_90_identity_and_bound_duals_readback',solver=r,certificate=cert,passed=True))

        cr=-a;target=csc_matrix(np.repeat(a.toarray(),9,axis=0));m=[F(-1,2)]*9
        matrix=vstack([hstack([cr,csc_matrix((1,1))]),
                       hstack([target,csc_matrix(-np.ones((9,1)))])],format='csc')
        exact_lower=[F(0)]+[-x for x in m]
        lower=[float(x) for x in exact_lower];lo=np.r_[-np.ones(90),-np.inf];hi=np.r_[np.ones(90),np.inf]
        r=invoke(np.r_[np.zeros(90),-1.],matrix,lower,lo,hi)
        cert=lp_upper(cr,target,m,r['row_dual']);pc=primal(matrix,exact_lower,r['col_value'],lo,hi)
        assert cert['valid'] and fraction(cert['upper_bound'])==F(-1,2)
        assert pc['exact_feasible'] and r['col_value'][-1]==-.5
        records.append(dict(name='negative_signed_t_and_csc_option_readback',solver=r,certificate=cert,primal=pc,passed=True))

        def refuses(name,fn):
            try:fn()
            except (ValueError,TypeError):records.append(dict(name=name,passed=True,solver_calls=0));return
            raise AssertionError('Did not refuse '+name)
        refuses('float_rhs_rejected',lambda:primal(csc_matrix([[1.]]),[.25],[1.],[-1.],[1.]))
        refuses('truncated_column_bound_rejected',lambda:primal(csc_matrix([[1.]]),[F(0)],[1.],[],[1.]))
        refuses('truncated_dual_rejected',lambda:qp_bound(csc_matrix([[1.]]),[F(0)],[0.],[-1.],[1.],[],[0.]))
        refuses('invalid_infinite_bound_rejected',lambda:primal(csc_matrix([[1.]]),[F(0)],[1.],[np.inf],[np.inf]))
        # These malformed inputs are rejected before h.run, consuming no solve.
        refuses('rank_two_objective_rejected',lambda:solve([[0.]],csc_matrix([[1.]]),[0.],[-1.],[1.]))
        refuses('wrong_infinite_bound_orientation_rejected',lambda:solve([0.],csc_matrix([[1.]]),[0.],[np.inf],[np.inf]))
        assert calls==4 and len(records)==10
    except BaseException as error:
        failure=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
    result=dict(schema='wsp31-v2-four-solve-qualification-v1',status='PASS' if failure is None else 'FAIL',
                scope='synthetic readback and exact-bound qualification only',
                timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                actual_qvi_model_loads=0,actual_qvi_forwards=0,actual_qvi_optimizations=0,
                qualification_solver_calls=adapter.RUN_CALLS-run_start,adapter_invocations=calls,maximum_solver_calls=4,nonsolver_checks_completed=sum('solver' not in x for x in records),
                source_seal_sha256=hashlib.sha256(seal_bytes).hexdigest(),profile=profile,
                exact_gap_tolerance=str(GAP),coordinate_tolerance=TOL,records=records,
                wall_seconds=time.perf_counter()-start,failure=failure)
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('x') as f:json.dump(result,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
    print(json.dumps({k:result[k] for k in ['status','qualification_solver_calls','actual_qvi_forwards','failure']}))
    return 0 if failure is None else 2


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    raise SystemExit(main(p.parse_args().out))

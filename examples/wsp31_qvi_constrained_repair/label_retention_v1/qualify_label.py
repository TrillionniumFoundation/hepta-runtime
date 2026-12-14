"""Finite synthetic qualification only: exactly 2 tiny LP + 2 tiny QP calls."""
from pathlib import Path
import argparse
from fractions import Fraction as F
import hashlib
import json
import os
import signal
import tempfile
import time
import traceback
from bindings import HERE,UPSTREAM,activate_upstream,require,sha,read_bound


def verify_seal(digest):
    body=(HERE/'QUALIFICATION_SOURCE_SEALED.json').read_bytes()
    require(sha(body)==digest,'Qualification seal differs')
    seal=json.loads(body)
    for root,key in ((HERE,'source_sha256'),(UPSTREAM,'upstream_sha256')):
        for name,value in seal[key].items():
            p=root/name
            require(p.is_file() and not p.is_symlink() and sha(p.read_bytes())==value,
                    'Sealed qualification source differs: '+name)
    plan=(HERE/'QUALIFICATION_PLAN.json').read_bytes()
    require(sha(plan)==seal['plan_sha256'],'Qualification plan differs')
    plan=json.loads(plan)
    require(plan['maximum_highs_run_calls']==4 and plan['lp_calls']==2 and plan['qp_calls']==2,
            'Qualification budget changed')
    require(plan['actual_checkpoint_loads']==0 and plan['actual_oracle_calls']==0,
            'Actual fixtures are forbidden in qualification')
    return seal


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--seal-sha256',required=True);ap.add_argument('--output',required=True)
    args=ap.parse_args();os.umask(0o077);seal=verify_seal(args.seal_sha256)
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    activate_upstream()
    import numpy as np
    from scipy.sparse import csc_matrix
    import highs_adapter_v2 as adapter
    import label_certificates as cert
    from label_problem import assemble,exact_firstmax_retained,downward,upward
    from quality_gate import machine_gate,CandidateBudget
    from full_forward import scores
    start=time.perf_counter();checks=[];solvers=[];failure=None
    def check(name,ok,detail=None):
        checks.append(dict(name=name,passed=bool(ok),detail=detail))
        require(ok,'Synthetic qualification failed: '+name)
    def fraction(record):return F(int(record['numerator']),int(record['denominator']))
    def run(**kw):
        require(adapter.RUN_CALLS<4,'Synthetic solver budget exceeded')
        result=adapter.solve(**kw);solvers.append(result);return result
    def deadline(signum,frame):raise TimeoutError('150-second synthetic qualification deadline')
    signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,150)
    try:
        require(adapter.RUN_CALLS==0,'Adapter already used')
        profile=adapter.assert_profile()
        require(len(os.sched_getaffinity(0))==1,'Synthetic qualification requires one bound CPU')
        require(all(os.environ.get(k)=='1' for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS')),
                'Thread limits must precede imports')
        # LP 1: retained lower -1/2 is essential to the upper certificate.
        c=csc_matrix([[1.]]);a=csc_matrix([[-1.]])
        lp=run(c=[0.,-1.],matrix=csc_matrix([[1.,0.],[-1.,-1.]]),row_lower=[-.5,.25],
               col_lower=[-1.,-np.inf],col_upper=[1.,np.inf])
        upper=cert.lp_upper(c,a,[F(-1,4)],[F(-1,2)],lp['row_dual'])
        check('offset_lp_upper',upper['valid'] and fraction(upper['upper_bound'])==F(1,4),upper)
        check('offset_lp_primal',cert.primal(csc_matrix([[1.,0.],[-1.,-1.]]),[F(-1,2),F(1,4)],
            lp['col_value'],[-1.,-np.inf],[1.,np.inf])['exact_feasible'])
        # LP 2: an optimal signed t may be negative; no t>=0 assumption.
        lp2=run(c=[0.,-1.],matrix=csc_matrix([[1.,0.],[1.,-1.]]),row_lower=[0.,2.],
                col_lower=[-1.,-np.inf],col_upper=[1.,np.inf])
        upper2=cert.lp_upper(c,c,[F(-2)],[F(0)],lp2['row_dual'])
        check('negative_signed_lp',upper2['valid'] and fraction(upper2['upper_bound'])==F(-1)
              and lp2['col_value'][1]<0,upper2)
        # QP 1: exact feasible serialized dyadic point and conditional gap.
        qp=run(c=[0.],matrix=c,row_lower=[.5],col_lower=[-1.],col_upper=[1.],identity_hessian=True)
        actual=cert.serialized_delta([.25],[.25+qp['col_value'][0]])
        bound=cert.qp_bound(c,[F(1,2)],[0.],[-1.],[1.],qp['row_dual'],qp['col_dual'],actual)
        gap=fraction(bound['gap'])
        check('dyadic_qp_serialized_gap',actual==[F(1,2)] and bound['primal']['exact_feasible']
              and bound['gap_is_suboptimality_upper_bound'] and 0<=gap<=F(1,2**30),bound)
        # QP 2: solve an upward-rounded third, but certify the original 1/3.
        third=F(1,3);rounded=upward(third)
        qp2=run(c=[0.],matrix=c,row_lower=[rounded],col_lower=[-1.],col_upper=[1.],identity_hessian=True)
        original=cert.qp_bound(c,[third],[0.],[-1.],[1.],qp2['row_dual'],qp2['col_dual'],qp2['col_value'])
        check('third_qp_original_rhs',fraction(original['lower_bound'])<=F(1,18),original)
        adversarial=cert.qp_bound(c,[third],[0.],[-1.],[1.],[float(third)],[0.])
        wrong=cert.qp_bound(c,[F(rounded)],[0.],[-1.],[1.],[float(third)],[0.])
        check('rounded_rhs_counterexample',fraction(adversarial['lower_bound'])<=F(1,18)
              and fraction(wrong['lower_bound'])>F(1,18))
        # Physical assembly: a weak exact tie can lose first-argmax.
        theta=np.zeros(90);theta[81]=1.
        problem=assemble(np.zeros((1,8)),[1],np.zeros(8),0,theta)
        d=[F(0)]*90;d[81]=F(-1)
        tie=exact_firstmax_retained(problem,d,[1])
        check('physical_closed_tie',all(x==F(-1) for x in problem['protection_original_lower'])
              and not tie['passed'] and tie['lower_index_zero_ties']==1 and problem['lp']['matrix'].shape==(18,91),tie)
        check('serialized_delta_not_solver_delta',cert.serialized_delta([1.],[1.+.1])!=[F(.1)])
        check('directed_rhs_rounding',F(downward(third))<=third<=F(upward(third)))
        # The same candidate passes primary while secondary Brier rejects.
        def item(prob,labels,ids):
            z=np.log(np.asarray([p+[1e-6]*7 for p in prob],dtype=float))
            return dict(features=np.zeros((len(z),8)),logits=z,labels=np.asarray(labels),
                        row_ids=np.asarray(ids),**scores(z,np.asarray(labels)))
        old={'fit':item([[.6,.2,.2],[.9,.05,.05]],[0,1],[0,1]),
             'development':item([[.6,.2,.2]],[0],[2])}
        new={'fit':item([[.61,.38,.01],[.1,.85,.05]],[0,1],[0,1]),
             'development':item([[.6,.2,.2]],[0],[2])}
        gates=machine_gate(old,new,{'target':1})
        check('layered_same_candidate_gates',gates['old_gates_pass'] and gates['primary_pass']
              and not gates['strict_new_gates_pass'] and not gates['protected_per_row_brier_secondary_pass'],gates)
        budget=CandidateBudget();refused=False
        try:budget.begin('trained_raw','baseline')
        except ValueError:refused=True
        check('baseline_forward_refused',refused and budget.attempted==0 and budget.evaluations==[])
        with tempfile.TemporaryDirectory(prefix='wsp31-label-qualification-') as temporary:
            p=Path(temporary)/'tiny.txt';p.write_bytes(b'altered');refused=False
            try:read_bound(temporary,dict(name='tiny.txt',bytes=7,sha256='0'*64))
            except ValueError:refused=True
            check('private_identity_before_deserialization',refused)
        check('actual_solver_count_exactly_four',adapter.RUN_CALLS==4)
    except BaseException as error:
        failure=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    result=dict(schema='wsp31-label-synthetic-qualification-v1',source_seal_sha256=args.seal_sha256,
        passed=failure is None and all(x['passed'] for x in checks),checks=checks,failure=failure,
        actual_highs_run_calls=adapter.RUN_CALLS,solver_receipts=solvers,
        wall_seconds=time.perf_counter()-start,actual_checkpoint_loads=0,actual_oracle_calls=0,
        actual_training_data_rows=0,backpropagation_calls=0,test_rows=0,native_calls=0)
    body=(json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
    with (output/'QUALIFICATION.json').open('xb') as f:f.write(body)
    print(json.dumps(dict(passed=result['passed'],checks=len(checks),actual_highs_run_calls=adapter.RUN_CALLS,
                         qualification_sha256=sha(body),bytes=len(body),failure=failure),sort_keys=True))
    return 0 if result['passed'] else 1


if __name__=='__main__':raise SystemExit(main())

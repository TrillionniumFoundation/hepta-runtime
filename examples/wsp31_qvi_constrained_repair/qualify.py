"""Fixed synthetic qualification. No QVI import, inputs, forward, or scoring."""
import argparse
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import time
import struct
import numpy as np
from scipy.sparse import csc_matrix, hstack, vstack
from highs_adapter import solve, assert_profile
from certificates import qp_bound, lp_upper, primal, serialized_delta
from repair_problem import assemble, encode_candidate

ROOT=Path(__file__).resolve().parent
TOL=2e-6
GAP=F(1,10**11)


def main(out):
    if out.exists(): raise FileExistsError(out)
    seal=json.loads((ROOT/'QUALIFICATION_SOURCE_SEALED.json').read_text())
    for name,digest in seal['sources'].items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,name
    profile=assert_profile(); records=[]
    def qp(name,c,a,q,lo,hi,expected,obj):
        a=csc_matrix(np.asarray(a,dtype=float).reshape((-1,len(c))))
        r=solve(c,a,q,lo,hi,identity_hessian=True)
        assert r['optimal_status'],(name,r)
        assert np.max(np.abs(np.asarray(r['col_value'])-expected))<=TOL,name
        assert abs(r['objective']-obj)<=TOL,name
        cert=qp_bound(a,q,c,lo,hi,r['row_dual'],r['col_dual'],r['col_value'])
        gap=F(int(cert['gap']['numerator']),int(cert['gap']['denominator']))
        assert cert['primal']['exact_feasible'] and 0<=gap<=GAP,(name,cert)
        records.append(dict(name=name,solver=r,certificate=cert,passed=True))
        return r
    qp('unconstrained_factor_half',[-2.],[],[],[-np.inf],[np.inf],[2.],-2.)
    r=qp('lower_row_dual_sign',[0.],[[1.]],[2.],[-np.inf],[np.inf],[2.],2.)
    assert abs(r['row_dual'][0]-2.)<=TOL
    r=qp('upper_column_dual_sign',[0.],[],[],[-np.inf],[-2.],[-2.],2.)
    assert abs(r['col_dual'][0]+2.)<=TOL
    qp('two_dimensional_minimum',[0.,0.],[[1.,1.]],[1.],[-1.,-1.],[1.,1.],[.5,.5],.25)
    tau=F(1,2**20); t=.25+float(tau)
    a=np.zeros((1,90)); a[0,0]=1.
    qp('physical_90_word_identity',np.zeros(90),a,[t],-np.ones(90),np.ones(90),
       np.r_[t,np.zeros(89)],t*t/2)
    # Signed free t must allow a negative best attainable margin.
    for name,sign,margin,optimum in [('negative_signed_t',-1.,-.5,-.5),
                                   ('positive_reachability',1.,-.25,.75)]:
        cr=csc_matrix(a*sign); target=csc_matrix(np.repeat(a,9,axis=0))
        matrix=vstack([hstack([cr,csc_matrix((1,1))]),
                       hstack([target,csc_matrix(-np.ones((9,1)))])],format='csc')
        bounds=np.r_[0.,np.repeat(-margin,9)]
        lo=np.r_[-np.ones(90),-np.inf]; hi=np.r_[np.ones(90),np.inf]
        r=solve(np.r_[np.zeros(90),-1.],matrix,bounds,lo,hi)
        assert r['optimal_status'] and abs(r['col_value'][-1]-optimum)<1e-12
        pc=primal(matrix,bounds,r['col_value'],lo,hi)
        cert=lp_upper(cr,target,[F(margin)]*9,r['row_dual'])
        upper=F(int(cert['upper_bound']['numerator']),int(cert['upper_bound']['denominator']))
        assert pc['exact_feasible'] and cert['valid'] and upper==F(optimum)
        records.append(dict(name=name,solver=r,primal=pc,certificate=cert,passed=True))
    r=solve([0.],csc_matrix([[1.]]),[2.],[-1.],[1.],identity_hessian=True)
    assert r['model_status']=='HighsModelStatus.kInfeasible'
    records.append(dict(name='numeric_infeasible_is_not_exact_certificate',solver=r,
                        exact_infeasibility_claim=False,passed=True))
    d=serialized_delta([2.**54],[1.])[0]
    assert d==F(1)-F(2.**54) and d!=F(float(1.-2.**54))
    records.append(dict(name='word_difference_before_rounding',passed=True,solver_calls=0))
    toy=assemble([[2.,0.,0.,0.,0.,0.,0.,0.]],[3],[2.,0.,0.,0.,0.,0.,0.,0.],3,np.zeros(90))
    first=toy['protection'].getrow(0).toarray().ravel()
    assert first[3]==2. and first[0]==-2. and first[83]==1. and first[80]==-1.
    assert np.count_nonzero(first)==4 and toy['lp']['col_lower'][-1]==-np.inf
    assert toy['lp']['matrix'].shape==(18,91) and toy['qp']['matrix'].shape==(18,90)
    records.append(dict(name='physical_feature_major_class_order',passed=True,solver_calls=0))
    old=bytes(806)+struct.pack('<90d',-0.,*([0.]*89))
    encoded,actual=encode_candidate(old,np.zeros(90))
    assert encoded==old and all(v==0 for v in actual)
    records.append(dict(name='zero_update_preserves_negative_zero_and_prefix',passed=True,solver_calls=0))
    receipt=dict(status='PASS',scope='synthetic API/certificate qualification only',
                 actual_qvi_model_loads=0,actual_qvi_forwards=0,actual_qvi_optimizations=0,
                 qualification_solver_calls=8,profile=profile,
                 source_seal_sha256=hashlib.sha256((ROOT/'QUALIFICATION_SOURCE_SEALED.json').read_bytes()).hexdigest(),
                 cases=records,coordinate_tolerance=TOL,exact_gap_tolerance=str(GAP),
                 timestamp_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('x') as f: json.dump(receipt,f,indent=2,allow_nan=False); f.write('\n')
    print(json.dumps({k:receipt[k] for k in ('status','qualification_solver_calls','actual_qvi_forwards')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--out',type=Path,required=True)
    main(p.parse_args().out)

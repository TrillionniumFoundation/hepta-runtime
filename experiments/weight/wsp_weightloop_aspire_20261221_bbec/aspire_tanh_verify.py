"""Independent algebra verification for ASPIRE absorption and fixed-width tanh.

This implements the paper's affine projection equations, not official ASPIRE
code, and verifies an independently derived tanh gate compilation.
"""
import json
from pathlib import Path
import numpy as np

def forward(model,x):
    return np.tanh(x@model['in_w'].T+model['in_b'])@model['out_w'].T+model['out_b']

def copy_model(model):
    return {k:v.copy() for k,v in model.items()}

def absorb(model,x,removed):
    """Least-squares evacuation with free output bias, no architecture change."""
    edited=copy_model(model)
    a=np.tanh(x@model['in_w'].T+model['in_b'])
    mu=a.mean(axis=0);ac=a-mu
    r=np.asarray(removed,dtype=int)
    s=np.setdiff1d(np.arange(a.shape[1]),r)
    wr=model['out_w'][:,r]
    # Stable least squares is the pseudoinverse realization of Eq. (2).
    transfer=np.linalg.lstsq(ac[:,s],ac[:,r]@wr.T,rcond=1e-12)[0].T
    edited['out_w'][:,s]+=transfer
    edited['out_w'][:,r]=0.
    edited['out_b']+=wr@mu[r]-transfer@mu[s]
    g=ac.T@ac/len(ac)
    schur=g[np.ix_(r,r)]-g[np.ix_(r,s)]@np.linalg.pinv(g[np.ix_(s,s)],rcond=1e-12)@g[np.ix_(s,r)]
    predicted=float(np.trace(wr@schur@wr.T))
    measured=float(np.mean(np.sum((forward(edited,x)-forward(model,x))**2,axis=1)))
    return edited,{'predicted_squared_l2_per_sample':predicted,'measured_squared_l2_per_sample':measured,
                  'retained':s.tolist(),'removed':r.tolist(),'bias_free':True}

def write_tanh_gate(evacuated,slot,normal,offset,sharpness,amplitude):
    """Compile amplitude*(1+tanh(k*(a.x+c)))/2 with unchanged operators/shapes."""
    if np.any(evacuated['out_w'][:,slot]!=0):
        raise ValueError('The selected output column must already be evacuated')
    m=copy_model(evacuated)
    m['in_w'][slot]=sharpness*np.asarray(normal)
    m['in_b'][slot]=sharpness*offset
    m['out_w'][:,slot]=np.asarray(amplitude)/2
    m['out_b']+=np.asarray(amplitude)/2
    return m

def main():
    rng=np.random.default_rng(6147)
    x=rng.normal(size=(512,4));test=rng.normal(size=(512,4))
    model={'in_w':rng.normal(size=(48,4)),'in_b':rng.normal(size=48),
           'out_w':rng.normal(size=(3,48)),'out_b':rng.normal(size=3)}
    model['in_w'][47]=model['in_w'][0];model['in_b'][47]=model['in_b'][0]
    saved=copy_model(model)
    evacuated,diagnostic=absorb(model,x,[47])
    exact_test=float(np.max(np.abs(forward(evacuated,test)-forward(model,test))))
    assert exact_test<1e-10
    normal=np.array([1.,0.,0.,0.]);offset=0.;k=3.;v=np.array([.4,-.2,.1])
    written=write_tanh_gate(evacuated,47,normal,offset,k,v)
    actual=forward(written,test)-forward(evacuated,test)
    expected=((1+np.tanh(k*(test@normal+offset)))/2)[:,None]*v
    gate_error=float(np.max(np.abs(actual-expected)))
    assert gate_error<1e-11
    assert all(model[key].shape==written[key].shape for key in model)
    protected=test[:,0]<=-1.
    leakage=float(np.max(np.linalg.norm(actual[protected],axis=1)))
    leakage_bound=float(np.linalg.norm(v)*np.exp(-2*k))
    assert leakage<=leakage_bound+1e-12
    phi_c=((1+np.tanh(k*test[protected,0]))/2)[:,None]
    phi_t=((1+np.tanh(k*test[test[:,0]>=1.,0]))/2)[:,None]
    rank_c=int(np.linalg.matrix_rank(phi_c,tol=1e-12))
    rank_all=int(np.linalg.matrix_rank(np.vstack([phi_c,phi_t]),tol=1e-12))
    assert rank_c==1 and rank_all-rank_c==0
    restored=copy_model(saved)
    assert all(np.array_equal(restored[key],model[key]) for key in model)

    # Nonredundant case: projection cost, with no claim of exact preservation.
    generic=copy_model(model)
    generic['in_w'][47]=rng.normal(size=4);generic['in_b'][47]=rng.normal()
    projected,generic_report=absorb(generic,x,[47])
    cost_error=abs(generic_report['measured_squared_l2_per_sample']-generic_report['predicted_squared_l2_per_sample'])
    assert cost_error<1e-9

    # Coverage counterexample: an unobserved feature makes calibration zero
    # error compatible with large held-out output drift.
    shift={'in_w':np.zeros((48,2)),'in_b':np.zeros(48),'out_w':np.zeros((1,48)),'out_b':np.zeros(1)}
    shift['in_w'][:47,0]=np.linspace(.1,2.,47);shift['in_w'][47,1]=1.;shift['out_w'][0,47]=1.
    cal=rng.normal(size=(512,2));cal[:,1]=0.
    unseen=rng.normal(size=(512,2))
    shift_edit,shift_diagnostic=absorb(shift,cal,[47])
    shift_test=float(np.mean((forward(shift_edit,unseen)-forward(shift,unseen))**2))
    assert shift_diagnostic['measured_squared_l2_per_sample']==0 and shift_test>.1

    result={
        'scope':'independent algebra and fixed-width tanh compilation verification; no Hepta checkpoint, no ASPIRE full benchmark claim',
        'source':'https://arxiv.org/html/2612.29914v1',
        'source_equations':['2','3','11','17'],
        'tanh_extension':'independent derivation',
        'base_shapes':{key:list(value.shape) for key,value in model.items()},
        'duplicate_absorption':diagnostic,
        'duplicate_absorption_test_max_error':exact_test,
        'tanh_gate_compilation_max_error':gate_error,
        'protected_output_l2_max':leakage,
        'protected_output_l2_bound':leakage_bound,
        'protected_gate_rank':rank_c,
        'exact_capacity_one_finite_tanh_gate':rank_all-rank_c,
        'rank_tolerance':1e-12,
        'generic_absorption':generic_report,
        'schur_empirical_cost_absolute_difference':cost_error,
        'coverage_counterexample':{'calibration_mse':shift_diagnostic['measured_squared_l2_per_sample'],'unseen_mse':shift_test},
        'restore_all_arrays_exact':True,
        'checks_passed':9,
    }
    p=Path(__file__).with_name('aspire_tanh_verification.json');p.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('duplicate_absorption','generic_absorption')},indent=2))

if __name__=='__main__':main()

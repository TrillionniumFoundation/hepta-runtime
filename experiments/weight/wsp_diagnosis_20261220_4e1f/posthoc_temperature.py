#!/usr/bin/env python3
"""One-dimensional retrospective calibration-only diagnostic. Never deploys."""
import argparse, hashlib, json, math, time
from pathlib import Path
import numpy as np
import action_head_diagnostic as diag

def summarize(margin,labels,beta):
    z=margin*beta;p=1/(1+np.exp(-np.clip(z,-700,700)))
    ood=np.abs(z)>10;act=(p>=5/6)&~ood
    return {'temperature_CE':float(np.mean(np.logaddexp(0,z)-labels*z)),
            'binary_Brier_sum2':float(np.mean(2*(p-labels)**2)),
            'act_count':int(act.sum()),'ood_count':int(ood.sum()),
            'nominal_cost':float(np.mean(np.where(act,3*(1-labels),.5))),
            'min_p_ACT':float(p.min()),'max_p_ACT':float(p.max())}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--inputs',required=True);ap.add_argument('--output',required=True);a=ap.parse_args()
    packed=Path(a.inputs).read_bytes();d,H,L,W,P,b,raw,hd,t,off=diag.load(packed)
    ids=np.array([i for i,r in enumerate(d['rows']) if r['kind']=='ACT'])
    labels=np.array([d['rows'][i]['parent_correct'] for i in ids],float)
    logits=diag.fwd(H,W,b,np.zeros((1,64),np.float32),np.zeros((2,1),np.float32))[ids]
    margin=logits[:,0].astype(float)-logits[:,1].astype(float)
    start=time.perf_counter();calls=0
    def gradient(beta):
        nonlocal calls
        calls+=1;p=1/(1+np.exp(-np.clip(margin*beta,-700,700)))
        return float(np.mean(margin*(p-labels)))
    g0=gradient(0.)
    if g0>=0:
        beta=0.;iterations=0;boundary=True
    else:
        low=0.;high=1/diag.T;iterations=0
        while gradient(high)<0:
            high*=2;iterations+=1
            if iterations>60:raise ValueError('no finite bracket')
        for _ in range(100):
            middle=(low+high)/2
            if gradient(middle)<0:low=middle
            else:high=middle
            iterations+=1
        beta=(low+high)/2;boundary=False
    elapsed=time.perf_counter()-start
    result={'schema':'wsp.posthoc.temperature-only.v1','status':'POSTHOC_RETROSPECTIVE_FIT_ONLY',
       'input_sha256':hashlib.sha256(packed).hexdigest(),'rows':len(ids),'previously_exposed_labels':True,
       'fixed_logit_scope':'actual parent ACT output-head on current frozen hidden features; not a fresh full-parent model run',
       'fixed_logits_f32_sha256':hashlib.sha256(logits.astype('<f4').tobytes()).hexdigest(),
       'fit':'convex mean binary CE over beta=1/T >= 0; one scalar, one deterministic solve',
       'original_temperature':diag.T,'fitted_inverse_temperature':beta,
       'fitted_temperature':None if beta==0 else 1/beta,'temperature_infinite':beta==0,
       'boundary_optimum':boundary,'derivative_at_zero':g0,
       'derivative_at_optimum':gradient(beta),'iterations':iterations,'derivative_evaluations':calls,
       'fit_elapsed_seconds':elapsed,'parent_original_calibration':summarize(margin,labels,1/diag.T),
       'parent_refitted_calibration':summarize(margin,labels,beta),
       'captured_current_original_calibration':summarize((L[ids,0]-L[ids,1]).astype(float),labels,1/diag.T),
       'ACT_threshold_unchanged':5/6,'OOD_abs_scaled_margin_unchanged':10.,
       'wrong_ACT_cost':3.,'ESCALATE_cost':.5,'weight_bytes_changed':0,'new_model_forwards':0,
       'fresh_holdout_rows':0,'calibrator_published_or_deployed':False,
       'label_group_margin_means':{'correct':float(margin[labels==1].mean()),'wrong':float(margin[labels==0].mean())}}
    Path(a.output).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()

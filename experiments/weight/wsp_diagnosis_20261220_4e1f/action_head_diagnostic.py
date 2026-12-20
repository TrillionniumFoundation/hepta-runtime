#!/usr/bin/env python3
"""Retrospective ACT-head repairability using real, already exposed fixed72 data.

Requires NumPy. No model services, new observations, trading or live mutations.
Per-layer feasible sets in this diagnostic do not assert complete admission.
"""
import os
os.environ.setdefault('OPENBLAS_NUM_THREADS','1')
os.environ.setdefault('OMP_NUM_THREADS','1')
os.environ.setdefault('MKL_NUM_THREADS','1')
import argparse, base64, gzip, hashlib, json, math, struct, time
from pathlib import Path
import numpy as np

INPUT_SHA='36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2'
T=2688.9150390625
GATE_SOURCE='TrillionniumFoundation/hepta-private-ci@a0555bae/qualification/wsp_current_checkpoint_study_20261218_6016/POCKET4_ACT64_DIRECT_EDIT_ZH.md'

def sha(b): return hashlib.sha256(b).hexdigest()

def parse_safetensors(raw):
    n=struct.unpack('<Q',raw[:8])[0]; h=json.loads(raw[8:8+n]); t={}
    for k,v in h.items():
        if k=='__metadata__': continue
        assert v['dtype']=='F32'
        lo,hi=v['data_offsets']
        t[k]=np.frombuffer(raw[8+n+lo:8+n+hi],'<f4').reshape(v['shape']).copy()
    return h,t,8+n

def patch(raw,h,off,changes):
    new=bytearray(raw); reverse=[]
    for k,a in changes.items():
        v=h[k];lo,hi=v['data_offsets'];a=np.asarray(a,dtype='<f4')
        assert list(a.shape)==v['shape'] and a.nbytes==hi-lo
        reverse.append((off+lo,off+hi,bytes(new[off+lo:off+hi])))
        new[off+lo:off+hi]=a.tobytes()
    candidate=bytes(new)
    for lo,hi,b in reverse:new[lo:hi]=b
    assert bytes(new)==raw
    return candidate,bytes(new)

def load(packed):
    assert sha(packed)==INPUT_SHA
    d=json.loads(gzip.decompress(packed));assert d['new_labels']==d['new_model_forwards']==0
    def a(k,s):
        x=np.frombuffer(base64.b64decode(d[k]),'<f4').reshape(s).copy()
        assert np.isfinite(x).all()
        return x
    H=a('hidden_f32le_b64',(72,256));L=a('logits_f32le_b64',(72,2))
    W=a('base_head_f32le_b64',(2,256));P=a('parent_head_f32le_b64',(2,256));b=a('head_bias_f32le_b64',(2,))
    assert np.array_equal(W,P)
    for i,r in enumerate(d['source_record_hashes']):
        assert sha(H[i:i+1].tobytes())==r['hidden_sha256']
        assert sha(L[i:i+1].tobytes())==r['logits_sha256']
    raw=base64.b64decode(d['latest_adapter_safetensors_b64']);assert sha(raw)==d['latest_adapter_sha256']
    hd,t,o=parse_safetensors(raw)
    return d,H,L,W,P,b,raw,hd,t,o

def fwd(H,W,b,A,B):
    # Explicit two F32 linears then add. GPU bit identity is not presumed.
    return np.asarray(np.asarray(H@W.T+b,np.float32)+np.asarray(np.asarray(H[:,:64]@A.T,np.float32)@B.T,np.float32),np.float32)

def effective(W,A,B):
    z=W.copy();z[:,:64]=np.asarray(z[:,:64]+np.asarray(B@A,np.float32),np.float32);return z

def measure(L,y,idx):
    m=L[idx,0].astype(float)-L[idx,1].astype(float);s=m/T;yy=y[idx].astype(float)
    p=1/(1+np.exp(-np.clip(s,-700,700)));ood=np.abs(s)>10
    act=(p>=5/6)&~ood;c=np.where(act,3*(1-yy),.5)
    return {'rows':len(idx),'ACT_positive_labels':int(yy.sum()),'temperature_CE':float(np.mean(np.logaddexp(0,s)-yy*s)),
            'raw_CE':float(np.mean(np.logaddexp(0,m)-yy*m)),'binary_Brier_sum2':float(np.mean(2*(p-yy)**2)),
            'nominal_cost':float(c.mean()),'act_count':int(act.sum()),'ood_count':int(ood.sum()),
            'raw_argmax_correct_count':int(((m>=0)==yy).sum()),'min_p_ACT':float(p.min()),'max_p_ACT':float(p.max())}

def direct(A,b,r):
    """Zero-gradient SVD trust-region least squares with scalar dual bisection."""
    start=time.perf_counter();U,s,V=np.linalg.svd(A,full_matrices=False);ub=U.T@b
    good=s>np.finfo(float).eps*max(A.shape)*s[0]
    uc=V[good].T@(ub[good]/s[good]);lam=0.;iters=0
    def sol(l):return V.T@((s*ub)/(s*s+l))
    if np.linalg.norm(uc)<=r:x=uc
    else:
        hi=max(float(np.linalg.norm(A.T@b)/max(r,1e-30)),1.)
        while np.linalg.norm(sol(hi))>r:hi*=2;iters+=1
        lo=0.
        for _ in range(90):
            mid=(lo+hi)/2
            if np.linalg.norm(sol(mid))>r:lo=mid
            else:hi=mid
            iters+=1
        lam=hi;x=sol(lam)
    return x,{'method':'SVD_TRUST_REGION_LEAST_SQUARES','gradient_evaluations':0,'optimizer_updates':0,'svd_calls':1,
              'dual_bisection_iterations':iters,'dual_multiplier':lam,'stationarity_norm':float(np.linalg.norm(A.T@(A@x-b)+lam*x)),
              'unconstrained_solution_norm':float(np.linalg.norm(uc)),'elapsed_seconds':time.perf_counter()-start}

def pgd(A,b,y,r,initial,n,loss):
    start=time.perf_counter();x=initial.copy();s=np.linalg.svd(A,compute_uv=False)
    rate=1/max(float(s[0]**2/len(A))*(.25 if loss=='ce' else 1),1e-20)
    for _ in range(n):
        v=A@x
        g=A.T@((1/(1+np.exp(-np.clip(v+b,-700,700)))-y) if loss=='ce' else (v-b))/len(A)
        x-=rate*g;norm=np.linalg.norm(x)
        if norm>r:x*=r/norm
    return x,{'method':'FULL_BATCH_PROJECTED_GRADIENT','loss':loss,'gradient_evaluations':n,'optimizer_updates':n,'svd_calls':1,
              'training_row_presentations':len(A)*n,'learning_rate':rate,'elapsed_seconds':time.perf_counter()-start}

def run(packed,output=None):
    start=time.perf_counter();d,H,L,W,P,b,raw,hd,t,off=load(packed)
    act=np.array([i for i,r in enumerate(d['rows']) if r['kind']=='ACT']);price=np.array([i for i,r in enumerate(d['rows']) if r['kind']=='PRICE'])
    y=np.array([bool(r['parent_correct']) for r in d['rows']]);assert len(act)==40 and y[act].sum()==20 and len(price)==32
    A=t['model.act_head.2.A'];B=t['model.act_head.2.B'];assert np.array_equal(B[0],-B[1])
    current=fwd(H,W,b,A,B);E=effective(W,A,B);base=fwd(H,W,b,np.zeros((1,64),np.float32),np.zeros((2,1),np.float32))
    parity=float(np.max(abs(current.astype(float)-L.astype(float))));assert parity<.003
    pnorm=float(np.linalg.norm(P.astype(float)));radius=.005*pnorm;R=math.sqrt(2)*radius*(1-1e-5)
    v0=((B[0,0]-B[1,0])*A[0]).astype(float);X=H[:,:64].astype(float)/T
    parent=H.astype(float)@P.astype(float).T+b.astype(float);margin=parent[:,0]-parent[:,1];m0=margin/T
    target=(2*y[act].astype(float)-1)*math.log(9.)
    u,s,V=np.linalg.svd(X[price],full_matrices=True);rank=int(np.sum(s>s[0]*max(X[price].shape)*np.finfo(float).eps));Q=V[rank:].T;Proj=Q@Q.T
    upper=math.sqrt(2)*radius*np.linalg.norm(H[:,:64].astype(float),axis=1);threshold=T*math.log(5.)
    pos=act[y[act]];unreachable=(margin+upper<threshold)
    report={'schema':'wsp.actual-act-head-repairability.v1','status':'RETROSPECTIVE_DIAGNOSTIC_ONLY','input_sha256':sha(packed),
      'numpy_version':np.__version__,'base_model_sha256':d['base_model_sha256'],'latest_adapter_sha256':sha(raw),
      'capture_manifest_sha256':d['capture_manifest_sha256'],'head_manifest_sha256':d['head_manifest_sha256'],
      'labels':40,'unlabeled_PRICE_anchors':32,'all_labels_previously_exposed':True,'fresh_holdout_rows':0,
      'new_encoder_or_full_model_forwards':0,'new_live_trades':0,'native_HIA_execution':False,
      'norm_scope':'ACT per-layer radius only. Fixed PRICE edits and complete original global admission must be checked separately.',
      'gate':{'ACT_index':0,'ESCALATE_index':1,'temperature':T,'threshold':5/6,'OOD_abs_margin_over_T':10.,'wrong_ACT_cost':3.,'ESCALATE_cost':.5,'source':GATE_SOURCE},
      'parity':{'numpy_factor_vs_GPU_max_abs':parity,'numpy_merged_vs_GPU_max_abs':float(np.max(abs(H@E.T+b-L))),'GPU_word_identity_claimed':False},
      'baseline':{'captured_current':measure(L,y,act),'numpy_current':measure(current,y,act),'parent_head_current_features':measure(base,y,act)},
      'geometry':{'parent_head_norm':pnorm,'head_radius':radius,'latest_relative_effective_head_norm':float(np.linalg.norm(E.astype(float)-P.astype(float))/pnorm),
          'editable_columns':64,'anchor_rank':rank,'anchor_nullity':64-rank,'anchor_singular_values':s.tolist(),'anchor_projection_residual':float(np.max(abs(X[price]@Proj))),
          'parent_margin_range':[float(margin.min()),float(margin.max())],'ACT_margin_threshold':threshold,'max_margin_move_in_norm_ball':float(upper.max()),
          'positive_ACT_unreachable':int(unreachable[pos].sum()),'all_72_ACT_unreachable':bool(unreachable.all()),
          'minimum_positive_gap_after_best_norm_shift':float((threshold-margin-upper)[pos].min()),
          'max_PRICE_nullspace_margin_shift_parent_centered':float((math.sqrt(2)*radius*np.linalg.norm(H[:,:64].astype(float)@Proj,axis=1)).max()),
          'bound_scope':'Any real first64-column 2x64 edit under this parent-centered Frobenius radius; broader than rank1. Separately measured F32 errors cannot close the reported gap.',
          'per_row':[{'row_index':int(i),'kind':d['rows'][i]['kind'],'parent_margin':float(margin[i]),'norm_shift_bound':float(upper[i]),'margin_lower':float(margin[i]-upper[i]),'margin_upper':float(margin[i]+upper[i]),'ACT_threshold_gap':float(threshold-margin[i]-upper[i])} for i in range(72)]},
      'objectives':{'direct':'squared calibrated margin residual to fixed +/-log(9)','pgd_mse':'same squared calibrated margin loss','pgd_ce':'calibrated binary CE'},
      'selection':{'result_based_selection':False,'invented_holdout_split':False,'reason':'All40 labels already exposed; all are diagnostic fit rows. PRICE labels never enter fitting.'},'arms':[],'artifacts':[]}
    out=Path(output) if output else None
    if out:out.mkdir(parents=True,exist_ok=True)
    vectors={}
    def evaluate(name,v,stats,protected):
        aa=v.astype(np.float32).reshape(1,64);bb=np.array([[.5],[-.5]],np.float32)
        candidate,restored=patch(raw,hd,off,{'model.act_head.2.A':aa,'model.act_head.2.B':bb})
        _,ct,_=parse_safetensors(candidate);loaded=fwd(H,W,b,ct['model.act_head.2.A'],ct['model.act_head.2.B']);eff=effective(W,ct['model.act_head.2.A'],ct['model.act_head.2.B'])
        rel=float(np.linalg.norm(eff.astype(float)-P.astype(float))/pnorm);assert rel<=.005+1e-10
        assert np.array_equal(eff[:,64:],P[:,64:])
        assert all(np.array_equal(ct[k],t[k]) for k in t if not k.startswith('model.act_head.2.'))
        lm=loaded[:,0].astype(float)-loaded[:,1].astype(float);cm=current[:,0].astype(float)-current[:,1].astype(float)
        item={'name':name,'protected_PRICE_anchors':protected,'metrics':measure(loaded,y,act),'actual_F32_relative_head_norm':rel,
              'candidate_adapter_sha256':sha(candidate),'rollback_sha256':sha(restored),'rollback_byte_identity':restored==raw,
              'squared_calibrated_margin_error':float(np.mean((m0[act]+X[act]@v-target)**2)),
              'PRICE_margin_change_max_F32':float(np.max(abs(lm[price]-cm[price]))),
              'PRICE_margin_change_max_real':float(np.max(abs(H[price,:64].astype(float)@(v-v0)))),'solver':stats}
        report['arms'].append(item);vectors[name]=v.copy()
        if out:
            a=out/(name+'.safetensors');r=out/(name+'.rollback.safetensors');a.write_bytes(candidate);r.write_bytes(restored)
            assert a.read_bytes()==candidate and r.read_bytes()==raw
            report['artifacts'].append({'name':a.name,'bytes':len(candidate),'sha256':sha(candidate),'rollback':r.name,'rollback_sha256':sha(restored)})
    for protected in (False,True):
        suffix='protected' if protected else 'unprotected';basis=Q if protected else np.eye(64)
        fixed=v0-basis@(basis.T@v0) if protected else np.zeros(64)
        rem=math.sqrt(max(0,R*R-float(fixed@fixed)));Af=X[act]@basis;bt=target-m0[act]-X[act]@fixed
        z,st=direct(Af,bt,rem);evaluate('direct_'+suffix,fixed+basis@z,st,protected);initial=basis.T@(v0-fixed)
        for loss in ('mse','ce'):
            for n in (1,10,80,1000):
                rhs=m0[act]+X[act]@fixed if loss=='ce' else bt
                zz,ss=pgd(Af,rhs,y[act].astype(float),rem,initial,n,loss)
                evaluate(f'pgd_{loss}_{n}_'+suffix,fixed+basis@zz,ss,protected)
        perm=np.random.default_rng(20261220).permutation(target);zz,ss=direct(Af,perm-m0[act]-X[act]@fixed,rem)
        evaluate('permuted_labels_'+suffix,fixed+basis@zz,ss,protected)
        for seed in (1101,1102,1103,1104,1105):
            rr=np.random.default_rng(seed).normal(size=basis.shape[1]);rr*=np.linalg.norm(z)/np.linalg.norm(rr)
            evaluate(f'random_{seed}_'+suffix,fixed+basis@rr,{'gradient_evaluations':0,'optimizer_updates':0,'seed':seed,'norm_matched_to':'direct_'+suffix},protected)
    report['noop']={'adapter_bytes_identical':True,'forward_words_identical':bool(np.array_equal(fwd(H,W,b,A,B),current)),'metrics':measure(current,y,act)}
    report['rollback_all_exact']=all(r['rollback_byte_identity'] for r in report['arms'])
    report['all_arms_ACT_zero']=all(r['metrics']['act_count']==0 for r in report['arms'])
    report['all_arms_cost_half']=all(r['metrics']['nominal_cost']==.5 for r in report['arms'])
    report['elapsed_seconds']=time.perf_counter()-start
    if out:
        np.savez_compressed(out/'candidate_margin_vectors.npz',**vectors)
        (out/'results.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--inputs',required=True);ap.add_argument('--output');a=ap.parse_args()
    print(json.dumps(run(Path(a.inputs).read_bytes(),a.output),sort_keys=True))

if __name__=='__main__':main()

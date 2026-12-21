#!/usr/bin/env python3
"""Independent stored-artifact and actual Torch forward check; no study import."""
import os
for name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):
    os.environ[name]='1'
import hashlib,json,time,resource
from pathlib import Path
import numpy as np
import torch
from safetensors.numpy import load_file

ROOT=Path('/tmp/bbec3217471b-root/tiny7_residual_wsp/replay_output')
DATA=Path('/tmp/bbec3217471b-data/features-targets.npz')
OUT=ROOT.parent/'INDEPENDENT_REPLAY_VERIFICATION.json'
torch.set_num_threads(1)
torch.set_num_interop_threads(1)
torch.use_deterministic_algorithms(True)
wall,cpu=time.perf_counter(),time.process_time()
def read(p):return json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
files,bytes_checked=0,0
def check_manifest(folder,records):
    global files,bytes_checked
    for r in records:
        p=folder/r['path']
        assert p.resolve().is_relative_to(folder.resolve())
        assert p.stat().st_size==r['bytes'] and sha(p)==r['sha256'],str(p)
        files+=1;bytes_checked+=p.stat().st_size

frozen=read(ROOT/'FROZEN.json')
completed=read(ROOT/'evaluation/EVALUATION_COMPLETE.json')
assert completed['frozen_sha256']==sha(ROOT/'FROZEN.json')
check_manifest(ROOT,frozen['shared_files'])
check_manifest(ROOT/'evaluation',completed['files'])
assert sha(DATA)==frozen['signature']['data_sha256']
with np.load(DATA,allow_pickle=False) as z:
    x=z['features'];y=z['targets'];anchors=z['anchor_ms']
with np.load(ROOT/'SPLIT_INDICES.npz',allow_pickle=False) as z:
    split={k:z[k].copy() for k in z.files}
ms=lambda s:np.datetime64(s,'ms').astype(np.int64)
train=np.flatnonzero(anchors+300000<ms('2026-08-01T00:00:00'))
val=np.flatnonzero((anchors>=ms('2026-08-01T01:00:00'))&(anchors+300000<ms('2026-09-01T00:00:00')))
test=np.flatnonzero(anchors>=ms('2026-09-01T01:00:00'))
for name,ind in [('train',train),('validation',val),('test',test)]:assert np.array_equal(split[name],ind)
norm=load_file(str(ROOT/'normalization.safetensors'))
tx=torch.from_numpy(np.ascontiguousarray(x[train],dtype=np.float32))
assert tx.mean(0).numpy().tobytes()==norm['mean'].tobytes()
assert tx.std(0,correction=1).clamp(min=1e-3).numpy().tobytes()==norm['std'].tobytes()
def normalized(ind):
    a=torch.from_numpy(np.ascontiguousarray(x[ind],dtype=np.float32))
    return ((a-torch.from_numpy(norm['mean']))/torch.from_numpy(norm['std'])).clamp(-6,6)
xtest=normalized(test)
with np.load(ROOT/'evaluation/PRIVATE_TEST_IDENTITIES.npz',allow_pickle=False) as z:
    assert np.array_equal(z['labels'],y[test]) and np.array_equal(z['indices'],test)
    assert np.array_equal(z['anchors'],anchors[test])
float_comparisons=0;max_float_error=0.;forward_rows=0;forward_batches=0
def close(actual,expected):
    global float_comparisons,max_float_error
    if isinstance(expected,list):
        assert len(actual)==len(expected)
        for a,b in zip(actual,expected):close(a,b)
    elif isinstance(expected,dict):
        for k,b in expected.items():close(actual[k],b)
    elif expected is None:assert actual is None
    elif isinstance(expected,(int,str,bool)):assert actual==expected,(actual,expected)
    else:
        e=abs(float(actual)-float(expected));float_comparisons+=1;max_float_error=max(max_float_error,e)
        assert e<=1e-12+1e-12*abs(float(expected)),(actual,expected,e)

def independent_metrics(z,label):
    zz=z.astype(np.float64);zz-=np.max(zz,axis=1)[:,None]
    exp=np.exp(zz);p=exp/np.sum(exp,axis=1)[:,None]
    ce=-zz[np.arange(len(label)),label]+np.log(np.sum(exp,axis=1))
    target=np.zeros_like(p);target[np.arange(len(label)),label]=1.
    brier=np.einsum('ij,ij->i',p-target,p-target)
    pred=np.argmax(z,axis=1);correct=pred==label
    cm=np.bincount(7*label+pred,minlength=49).reshape(7,7)
    counts=cm.sum(1);recall=[float(cm[k,k]/counts[k]) if counts[k] else None for k in range(7)]
    bins=np.minimum(np.floor(p.max(1)*15).astype(np.int64),14);cal=[];ece=0.
    for k in range(15):
        m=bins==k;n=int(m.sum());a=float(correct[m].mean()) if n else None;c=float(p.max(1)[m].mean()) if n else None
        if n:ece+=n/len(label)*abs(a-c)
        cal.append({'bin':k,'count':n,'accuracy':a,'mean_confidence':c})
    return {'n':len(label),'ce':float(ce.mean()),'brier':float(brier.mean()),'source_clipped_nll':float(-np.log(np.clip(p[np.arange(len(label)),label],1e-12,1)).mean()),'correct':int(correct.sum()),'accuracy':float(correct.mean()),'recall':recall,'macro_recall_present_classes':float(np.mean([r for r in recall if r is not None])),'confusion':cm.tolist(),'ece15':ece,'ece_bins':cal},ce,brier,correct

def actual_forward(params,inputs):
    global forward_rows,forward_batches
    t={k:torch.from_numpy(v) for k,v in params.items()};parts=[]
    with torch.inference_mode():
        for start in range(0,len(inputs),8192):
            a=inputs[start:start+8192]
            h=torch.tanh(torch.nn.functional.linear(a,t['fc1.weight'],t['fc1.bias']))
            z=torch.nn.functional.linear(h,t['fc2.weight'],t['fc2.bias'])
            parts.append(z.numpy().copy());forward_rows+=len(a);forward_batches+=1
    return np.concatenate(parts)

summary=read(ROOT/'evaluation/SUMMARY.json');details=[]
assert len(frozen['seeds'])==3
for entry,ss in zip(frozen['seeds'],summary['seeds']):
    folder=ROOT/entry['path'];base=load_file(str(folder/'baseline.safetensors'))
    seedf=read(folder/'SEED_FROZEN.json');sel=read(folder/'SELECTION.json')
    assert ss['seed']==entry['seed'] and ss['selected_arm']==entry['selected']
    selected='noop';best=seedf['candidates'][0]['validation']['brier'];parent_ce=seedf['candidates'][0]['validation']['ce']
    for c in seedf['candidates']:
        if c['arm'] not in frozen['excluded_controls'] and c['arm']!='noop' and c['validation']['ce']<=parent_ce and c['validation']['brier']<best-1e-7:
            selected,best=c['arm'],c['validation']['brier']
    assert selected==entry['selected']==sel['selected_arm']
    cached={}
    for arm,result in zip(frozen['candidate_order'],ss['arms']):
        assert result['arm']==arm
        af=folder/'arms'/arm;params=load_file(str(af/'model.safetensors'))
        assert sum(a.size for a in params.values())==1031
        assert all(a.dtype==np.float32 and np.isfinite(a).all() for a in params.values())
        if arm=='noop':assert all(params[k].tobytes()==base[k].tobytes() for k in base)
        if arm in ('ce_ridge','brier_ridge','ce_same_j_adam1000','brier_same_j_adam1000','ce_permuted_labels','ce_norm_matched_random','brier_norm_matched_random','head_ce','head_brier'):
            assert all(params[k].tobytes()==base[k].tobytes() for k in ('fc1.weight','fc1.bias'))
        with np.load(af/'actual_parameter_delta.npz',allow_pickle=False) as d:
            for k in params:assert np.array_equal(d[k],params[k].astype(np.float64)-base[k].astype(np.float64))
            actual_head=np.vstack((params['fc2.weight'].T,params['fc2.bias'][None,:])).astype(np.float64)-np.vstack((base['fc2.weight'].T,base['fc2.bias'][None,:])).astype(np.float64)
            assert np.array_equal(d['actual_delta_w'],actual_head)
        ef=ROOT/'evaluation'/str(entry['seed'])/arm
        with np.load(ef/'PRIVATE_LOGITS.npz',allow_pickle=False) as z:logits=z['logits'].copy()
        regenerated=actual_forward(params,xtest)
        assert regenerated.tobytes()==logits.tobytes(),(entry['seed'],arm,'actual forward mismatch')
        scores,ce,brier,correct=independent_metrics(logits,y[test]);close(read(ef/'METRICS.json'),scores);close(result['metrics'],scores)
        cached[arm]=(scores,ce,brier,correct)
    for result in ss['arms']:
        for ref,key in [('noop','paired_vs_noop'),('train_class_prior','paired_vs_train_prior')]:
            scores,ce,brier,c=cached[result['arm']];_,bce,bb,bc=cached[ref]
            dd=brier-bb;dc=ce-bce;days=anchors[test].astype('datetime64[ms]').astype('datetime64[D]')
            expected={'wrong_to_correct':int((c&~bc).sum()),'correct_to_wrong':int((~c&bc).sum()),'both_correct':int((c&bc).sum()),'both_wrong':int((~c&~bc).sum()),'mean_brier_delta':float(dd.mean()),'mean_ce_delta':float(dc.mean()),'daily_blocks':[{'utc_day':str(day),'n':int((days==day).sum()),'brier_delta_sum':float(dd[days==day].sum()),'ce_delta_sum':float(dc[days==day].sum())} for day in np.unique(days)]}
            close(result[key],expected)
    details.append({'seed':entry['seed'],'models_checked':15,'selected':selected,'actual_f32_forward_bits_match':True})
report={'status':'PASS','independent_source_sha256':sha(Path(__file__)),'frozen_sha256':sha(ROOT/'FROZEN.json'),'evaluation_complete_sha256':sha(ROOT/'evaluation/EVALUATION_COMPLETE.json'),'manifest_entries_checked':files,'manifest_bytes_checked':bytes_checked,'models_checked':45,'seeds':details,'float_comparisons':float_comparisons,'max_absolute_metric_difference':max_float_error,'actual_forward_input_rows':forward_rows,'actual_forward_batches':forward_batches,'model_training_or_candidate_changes':0,'new_market_observations':0,'cpu_seconds':time.process_time()-cpu,'wall_seconds':time.perf_counter()-wall,'peak_rss_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
OUT.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

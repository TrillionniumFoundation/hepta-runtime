"""Independent, preregistered controls around the released WeightLoop CPU demo.

This is synthetic mechanics verification, not a replication of the four scientific
tasks or an independent runtime LLM experiment. All proposals see feedback only.
"""
import os
os.environ.setdefault('OPENBLAS_NUM_THREADS', '1')
os.environ.setdefault('OMP_NUM_THREADS', '1')
import argparse
import hashlib
import importlib.util
import json
import time
from pathlib import Path
import sys
import numpy as np

ROOT = Path(__file__).resolve().parent
UPSTREAM = ROOT / 'WeightLoop'
sys.path.insert(0, str(UPSTREAM))
from weightloop import choose_update, functional_utility
from weightloop.selection import pair_loss
sp = importlib.util.spec_from_file_location('wl_static', UPSTREAM/'programs/static_reference.py')
static = importlib.util.module_from_spec(sp)
sp.loader.exec_module(static)

PROTOCOL = {
    'upstream_commit': 'cbd76b57e6ecfc0be0fda3c797146cb06e82f7be',
    'seeds': [17, 101, 211, 307, 401],
    'feedback': 75, 'query': 150, 'width': 128, 'folds': 3,
    'scenario': 'author_demo_two_planted_output_coefficients',
    'arms': ['unchanged', 'author_weightloop', 'norm_matched_random',
             'analytic_mse', 'adam_80', 'adam_800'],
    'static_menu': '11 MSE-only settings from anchors(False)+fixed_extra(False)',
    'selection': 'same fold-mean pair_loss minimization subject to nondecreasing fold-mean BU10',
    'adam': 'author static_reference.fit, LR 0.03, moments 0.9/0.999, 80 or 800 updates per fit',
    'matching': 'same feedback IDs, fold IDs, writable output coordinates, and static MSE menu; runtime and optimization costs are reported, not claimed equal',
    'random': 'one seeded isotropic output edit with the norm of the selected author edit; no candidate search',
    'query_policy': 'no query input or outcome used in proposal/selection; save every final checkpoint before query forward',
    'llm_calls': 0,
}

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def data(seed):
    rng=np.random.default_rng(seed)
    z=rng.normal(size=(225,128)); hidden=rng.normal(0.,.03,128)
    truth=np.zeros(128); truth[7],truth[29]=.10,-.06
    bias=.1; y=np.maximum(z,0.)@truth+bias
    return z, y, hidden, bias

def fold_metrics(pred, y, folds):
    return {'utility':float(np.mean([functional_utility(pred[folds==f],y[folds==f],10) for f in range(3)])),
            'pair_loss':float(np.mean([pair_loss(pred[folds==f],y[folds==f]) for f in range(3)])),
            'mse':float(np.mean((pred-y)**2))}

def static_select(z,y,w,bias,optimizer,iterations):
    """Unmodified author fitting function; independent matched-fold harness."""
    h=np.maximum(z,0.); p0=(h@w+bias)[:,None]
    jac=h[:,None,:]; folds=np.arange(len(y))%3
    scale=np.full(128,.01)
    menu=[s for s in static.anchors(False)+static.fixed_extra(False) if s['loss']=='mse']
    baseline=fold_metrics(p0[:,0],y,folds)
    best=baseline.copy(); selected=None
    trials=[]; cost={'objective_evaluations':0,'optimizer_steps':0,'linear_solves':0,'sample_objective_evaluations':0,'seconds':0.}
    def accumulate(report,n):
        for key in ('objective_evaluations','optimizer_steps','linear_solves','seconds'):
            cost[key]+=report['cost'][key]
        cost['sample_objective_evaluations']+=n*report['cost']['objective_evaluations']
    for index,spec in enumerate(menu):
        predictions=np.empty_like(y)
        per_fold=[]
        for f in range(3):
            tr=np.flatnonzero(folds!=f); va=np.flatnonzero(folds==f)
            fitted,report=static.fit(p0[tr],jac[tr],w,scale,y[tr,None],jac[tr],np.arange(128),spec,
                output_scale=1.,optimizer=optimizer,max_iterations=iterations)
            accumulate(report,len(tr)); predictions[va]=h[va]@fitted+bias
            per_fold.append(report)
        metrics=fold_metrics(predictions,y,folds)
        trials.append({'index':index,'spec':spec,'metrics':metrics,'fits':per_fold})
        if metrics['utility']>=baseline['utility']-1e-12 and metrics['pair_loss']<best['pair_loss']-1e-12:
            selected=index; best=metrics
    if selected is None:
        return w.copy(),{'status':'base-kept','selected':None,'trials':trials,'cost':cost}
    fitted,report=static.fit(p0,jac,w,scale,y[:,None],jac,np.arange(128),menu[selected],
        output_scale=1.,optimizer=optimizer,max_iterations=iterations)
    accumulate(report,len(y))
    return fitted,{'status':'updated','selected':selected,'selected_spec':menu[selected],'validation':best,
                   'trials':trials,'final_fit':report,'cost':cost}

def run(out):
    if out.exists(): raise RuntimeError('Output already exists; preserve the prior experiment')
    out.mkdir(parents=True)
    (out/'PROTOCOL.json').write_text(json.dumps(PROTOCOL,indent=2)+'\n')
    protocol_sha=sha(out/'PROTOCOL.json')
    records=[]
    for seed in PROTOCOL['seeds']:
        sd=out/str(seed);sd.mkdir()
        z,y,hidden,bias=data(seed); zf,yf=z[:75],y[:75]
        w=np.zeros(128); folds=np.arange(75)%3
        np.savez(sd/'feedback.npz',z=zf,y=yf,folds=folds,hidden_bias=hidden,bias=bias)
        arms={'unchanged':(w.copy(),hidden.copy(),{'status':'base-kept','seconds':0.})}
        t=time.perf_counter()
        vector,report=choose_update(zf,yf,w,bias,hidden,folds)
        report['wall_seconds']=time.perf_counter()-t
        report['estimated_sample_forward_equivalents']=75+18*(2*50+25)+18*(66*50+25)+(2 if report['recipe'].startswith('output') else 66)*75
        report['linear_solve_dimensions']='36 fold output solves (128x128), 18 fold hidden solves (32x32), plus selected full-feedback refit'
        arms['author_weightloop']=(vector[:128],vector[128:],report)
        rng=np.random.default_rng(seed+9183);r=rng.normal(size=128);r*=np.linalg.norm(vector[:128])/np.linalg.norm(r)
        arms['norm_matched_random']=(r,hidden.copy(),{'status':'control-only','norm':float(np.linalg.norm(r)),'candidate_count':1})
        for name,optimizer,iterations in [('analytic_mse','analytic',1),('adam_80','adam',80),('adam_800','adam',800)]:
            t=time.perf_counter();new_w,diag=static_select(zf,yf,w,bias,optimizer,iterations)
            diag['wall_seconds']=time.perf_counter()-t
            arms[name]=(new_w,hidden.copy(),diag)
        # Freeze all methods and diagnostics before evaluating the reserved query.
        freeze=[]
        for name,(ww,bb,diag) in arms.items():
            fn=sd/(name+'.npz');np.savez(fn,w=ww,bias=np.array(bias),hidden_bias=bb)
            (sd/(name+'_selection.json')).write_text(json.dumps(diag,indent=2)+'\n')
            freeze.append({'arm':name,'checkpoint_sha256':sha(fn)})
        (sd/'FROZEN_BEFORE_QUERY.json').write_text(json.dumps({'protocol_sha256':protocol_sha,'checkpoints':freeze},indent=2)+'\n')
        for name,(ww,bb,diag) in arms.items():
            pred=np.maximum(z[75:]+bb-hidden,0.)@ww+bias
            with np.load(sd/(name+'.npz'),allow_pickle=False) as load:
                replay=np.maximum(z[75:]+load['hidden_bias']-hidden,0.)@load['w']+float(load['bias'])
            assert np.array_equal(pred,replay)
            records.append({'seed':seed,'arm':name,'query_mse':float(np.mean((pred-y[75:])**2)),
                'query_BU20':functional_utility(pred,y[75:],20),'native_reload_max_error':float(np.max(np.abs(pred-replay))),
                'changed_parameters':int(np.count_nonzero(ww-w)+np.count_nonzero(bb-hidden)),
                'wall_seconds':diag.get('wall_seconds',0.),'status':diag['status'],'cost':diag.get('cost',{})})
        print(json.dumps({'seed':seed,'done':True}),flush=True)
    summary=[]
    for name in PROTOCOL['arms']:
        rows=[r for r in records if r['arm']==name]
        summary.append({'arm':name,'query_mse_mean':float(np.mean([r['query_mse'] for r in rows])),
                        'query_mse_sd':float(np.std([r['query_mse'] for r in rows],ddof=1)),
                        'query_BU20_mean':float(np.mean([r['query_BU20'] for r in rows])),
                        'seconds_mean':float(np.mean([r['wall_seconds'] for r in rows])),
                        'base_kept':sum(r['status']=='base-kept' for r in rows),
                        'native_reload_max_error':max(r['native_reload_max_error'] for r in rows)})
    result={'scope':'independent synthetic mechanics controls, not the paper scientific benchmark reproduction',
            'protocol_sha256':protocol_sha,'protocol':PROTOCOL,'summary':summary,'records':records}
    (out/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,default=ROOT/'weightloop_ablation_results');args=ap.parse_args();run(args.out)

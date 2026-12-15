"""Run a discrete PRICE editing loop over a frozen, separately bound R20 archive."""
import sys
from pathlib import Path
from hashlib import sha256
import json
import os
for key in ('OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','OMP_NUM_THREADS','BLIS_NUM_THREADS'):
    os.environ[key]='1'
import locate
from locate import np
from build import SOURCE,OBJECT,MACHINE

def run(root,archive,objects):
    sys.path.insert(0,str(root/'raw'))
    from assess import inspect,Circuit,law,Engine
    c=Circuit(archive)
    db=law.load(archive/'R13/control/sample.npz')
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reach'))
    import gate
    from program import quality
    engine=Engine(objects)
    samples=list(zip(db['Y_ix']%4,db['Y_cost'],strict=True))
    def blocked():
        raise AssertionError('infeasible goal must never enter proposal builder')
    dispatch={}
    for target in ('call','both'):
        status,value=gate.dispatch(blocked,db,samples,scope='price_logits_only',goal=target)
        assert status=='prune' and value is None
        dispatch[target]=status
    for target in ('put','either'):
        status,value=gate.dispatch(lambda: True,db,samples,scope='price_logits_only',goal=target)
        assert status=='review' and value
        dispatch[target]=status
    status,stats=gate.dispatch(lambda:locate.encode(c.a.Hcur[c.fit],c.a.w,c.A),
                                 db,samples,scope='price_logits_only',goal='other')
    assert status=='out_of_scope' and engine.forwards==0
    dispatch['classification']=status
    a=c.a
    x,z,A=stats
    g=locate.dots(x,z)
    # Signal provenance and change-of-index controls, never used to refit.
    fit=a.Hcur[c.fit]
    dead=np.all(fit==0,axis=(0,1))
    g_real=c.g
    true_order=np.argsort(-abs(g_real),kind='stable')[:7]
    b_order=np.argsort(-abs(a.w-c.p),kind='stable')[:7]
    shuffled=np.random.default_rng(6571).permutation(768)
    g2=locate.dots(np.ascontiguousarray(x[:,shuffled]),z)
    assert np.array_equal(g2,g[shuffled])
    H={}; primary={}
    for t in range(1,12):
        result=locate.plan(g,A,t)
        assert len(result)==7
        dup=locate.plan(g2,A[shuffled],t)
        assert np.array_equal(shuffled[dup[:,0]],result[:,0])
        assert np.array_equal(dup[:,1:],result[:,1:])
        for k in range(1,8):
            rows=result[:k]
            ix=np.argsort(rows[:,0])
            S=rows[ix,0]
            xnew=(rows[ix,1]/65536).astype('<f4')
            assert np.all(xnew!=c.A[S]) and not dead[S].any()
            rec=inspect(c,db,engine,S,xnew)
            name=f'{k}_{t}'
            info=dict(k=k,t=t,overlap_top_W=len(np.intersect1d(S,b_order)),
                      overlap_top_G=len(np.intersect1d(S,true_order)),dead=int(dead[S].sum()),
                      linear_gain=int(sum(rows[:,2])),state=rec['status'])
            if rec['status']=='preview':
                ok=rec['protected_margin']>1.e-5
                for panel,mask in [('fit',c.fit),('dev',c.dev)]:
                    # Missing labels still count for winner retention.
                    B=float(np.float32(.05))
                    delta=B*c.A-a.l
                    delta[S]+=B*(xnew-c.A[S])
                    logits=a.z0[mask]+a.Hcur[mask]@delta
                    flips=int(np.sum(logits.argmax(1)!=a.z0[mask].argmax(1)))
                    info[panel+'_changes']=flips
                    ok &= flips==0
                info.update(sha=rec['sha'],radius=rec['radius'],l2=rec['raw'],eligible=bool(ok),
                            fit=rec['fit']['pair'],dev=rec['dev']['pair'],
                            review=rec['test'],total_changes=rec['changed'],
                            day_gate={phase:rec['control'][phase]['passes'] for phase in ('C','F')})
                # The score for selection has no review-period fields.
                if ok:primary[name]=(info['dev'],k,t)
            H[name]=info
    assert primary and engine.forwards==engine.inverses
    # Selection among 77 candidates with a lexicographic comparator.
    # Use disjoint sorted chunks and the existing HIA choose kernel.
    def cost(name):
        v,k,t=primary[name]
        return int(round(v*10**12))*128+k*12+t
    shortlist=list(primary)
    while len(shortlist)>1:
        groups=[shortlist[j:j+8] for j in range(0,len(shortlist),8)]
        shortlist=[group[engine.minimum(list(map(cost,group)))] for group in groups]
    winner=shortlist[0]
    assert winner==min(primary,key=primary.get)
    held=H[winner]
    clean=quality(a,a.z0,c.tst)
    eighth=quality(a,a.z0/8,c.tst)
    reasons=[]
    if held['day_gate']!={'C':12,'F':12}:reasons.append('CONTROL_FAILURE')
    if held['radius']>a.r3:reasons.append('ORIGINAL_ROW_BUDGET')
    if all(eighth[k]<held['review'][k] for k in ('nll','pair')):reasons.append('NO_WRITE_DOMINATES')
    if held['review']['hits']<=clean['hits']:reasons.append('NO_ACCURACY_GAIN')
    assert reasons and all(v['day_gate']!={'C':12,'F':12} for v in H.values())
    # Force a failure after successful native exchange, verify engine reversed.
    baseline=a.raw
    A0=c.A.astype('<f4')
    P=locate.plan(g,A,10)[:3]
    A0[P[:,0]]=P[:,1]/65536
    target=bytearray(baseline)
    target[a.spans['3.A']]=A0.tobytes()
    target[a.spans['3.B']]=np.array([.05],'<f4').tobytes()
    from native import prepare_tape
    h=sha256(target).hexdigest()
    assert h==H['3_10']['sha']
    tape=prepare_tape(baseline,target,sorted(P[:,0].tolist()),h)
    def abort(image):
        assert image==target
        raise RuntimeError('injected')
    try:engine.preview(baseline,tape,h,abort)
    except RuntimeError as exc:assert str(exc)=='injected'
    else:raise AssertionError('expected exception')
    assert engine.inverses==engine.forwards==len(H)+1 and a.raw==baseline
    return dict(schema='wsp20.locate.v1',source=sha256(a.raw).hexdigest(),
        hia=dict(source=SOURCE,object=OBJECT,text=MACHINE),inputs=len(fit),
        inactive=int(dead.sum()),inactive_top_W=int(dead[b_order].sum()),
        quantized_zero=int((g==0).sum()),cosine=float(g_real@(g/np.linalg.norm(g))),
        calls=engine.forwards,inverses=engine.inverses,choose=engine.chosen,
        counts=dict(attempts=len(H),eligible=len(primary),permutation_checks=11),
        candidate=winner,decision='RETAIN_SOURCE',reasons=reasons,dispatch=dispatch,
        no_write=dict(clean=clean,eighth=eighth),abort_after_write=1,rows=H)

if __name__=='__main__':
    if not __debug__:raise SystemExit('need assertions')
    print(json.dumps(run(*map(Path,sys.argv[1:])),allow_nan=False,indent=1))

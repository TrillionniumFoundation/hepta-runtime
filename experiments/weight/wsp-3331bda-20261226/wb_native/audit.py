"""Independent integer bisection, FP32 reloads, published TR04 scoring."""
from export import build,sources,HERE
from run import bp,as_written,FILES,REV
from refine import solve
from control import (B,Q,DELTA,T,UNIT,KEY,Reference,encode,sha,targets,parse,
                     loads,safefile,plan,materialize,certify)
from execute import run_case,simulate,qualify,RUNTIME
from emit import generate
from pathlib import Path
from collections import Counter
import json,zlib,struct,sys,math
import numpy as np


def pack(e,d):
    return safefile(e.astype('<f4').tobytes()+d.astype('<f4').tobytes())


def matrices(blob):
    arr=np.frombuffer(blob[-512:],dtype='<f4').astype(float)
    return arr[:112].reshape(8,14),arr[112:].reshape(2,8)


def integer_search(e,d,goal,v):
    """Compute all 97 options concurrently. Binary search is independent of HIA bounds."""
    a=np.rint(e*B).astype(np.int64)
    h=np.rint(d*B).astype(np.int64)
    dec=np.tile(h.ravel(),(97,1))
    i=0
    for j in range(16):
        for level in (-4,-2,-1,1,2,4):
            i+=1
            dec[i,j]=level*B
    # data axes are prospective decoder / state / hidden unit / queue
    hidden=(a@v.astype(np.int64)).reshape(8,8,8).transpose(1,0,2)[None,:,:,:]
    signed=np.asarray(goal,dtype=np.int64)[None,:,None,None]
    coeff=(dec[:,8:]-dec[:,:8])[:,None,:,None]*signed
    old=a[:,:8].T[None,:,:,None]
    part=coeff*np.maximum(hidden,0)
    total=part.sum(axis=2,keepdims=True)
    rest=total-part
    solved=(total>=T).all(axis=3)[:,:,0]
    def level(mid):
        return np.where(coeff>=0,mid-1024,1023-mid)
    def feasible(mid):
        z=hidden-old+DELTA*level(mid)
        return (rest+coeff*np.maximum(z,0)>=T).all(axis=3,keepdims=True)
    low=np.zeros_like(coeff)
    high=np.full_like(coeff,2048)
    for _ in range(12):
        mid=(low+high)//2
        enough=feasible(mid)
        active=low<high
        high=np.where(active & enough,mid,high)
        low=np.where(active & ~enough,mid+1,low)
    assert np.array_equal(low,high)
    grid=level(low)
    assert ((low==2048)|feasible(low)).all()
    assert ((low==0)|~feasible(low-1)).all()
    cost=(grid*DELTA-old)**2
    penalty=2**58
    cost=np.where(low<2048,cost,penalty)[:,:,:,0]
    ids=np.argmin(cost,axis=2)
    costs=np.where(solved,0,cost.min(axis=2))
    dt=dec-h.ravel()
    count=(~solved).sum(axis=1)+(dt!=0).sum(axis=1)
    scores=costs.sum(axis=1)+(dt**2).sum(axis=1)
    ok=(scores<penalty)
    indices=np.flatnonzero(ok)
    result={}
    if not len(indices):
        return result
    def read(name,j):
        edits=[]
        for x in range(8):
            if not solved[j,x]:
                t=int(ids[j,x])
                edits.append((14*t+x,int(grid[j,x,t,0])))
        for k in np.flatnonzero(dt[j]):
            edits.append((112+int(k),int(dec[j,k]//DELTA)))
        result[name]=(int(count[j])*UNIT+int(scores[j]),sorted(edits))
    read('words',min(indices,key=lambda j:(count[j],scores[j])))
    read('norm',min(indices,key=lambda j:(scores[j],count[j])))
    if ok[0]:
        read('frozen',0)
    return result


def assess(env,p,r,source):
    """Use the upstream scoring function. Track physical words and delta-contract actions."""
    e,d=matrices(source)
    v=env.observations(8,2,4)
    y=env.optimal_table(p,r,4)
    true=np.repeat(y,8)
    sign=2*y-1
    floor=env.gain(p,r,np.zeros_like(true),4)
    best=env.ceiling(p,r,4)
    def score(ee,dd,official):
        pre=ee@v
        vals=dd@np.maximum(pre,0)
        z=(vals[1]-vals[0])*(2*true-1)
        act=env.policy_actions(ee,dd,8,2,4)
        gain=env.gain(p,r,act,4)
        u,t=ee-e,dd-d
        a,b=np.linalg.norm(u),np.linalg.norm(t)
        return dict(all_actions=int(np.array_equal(act,true)),miss=int((act!=true).sum()),
                    ceiling=int(abs(gain-best)<1.e-9),regret=best-gain,
                    normalized=env.normalised_gain(gain,floor,best),
                    min_margin=float(z.min()),gain=gain,
                    words=int(np.count_nonzero(u)+np.count_nonzero(t)),
                    combined=math.hypot(a,b),sum_norm=float(a+b),
                    decoder=int(np.count_nonzero(t)),contract_flips=int((act!=official).sum()),
                    contract_miss=int((official!=true).sum()))
    def from_file(data):
        a,b=matrices(data)
        official=env.policy_actions(e+as_written(a-e),d+as_written(b-d),8,2,4)
        return score(a,b,official)
    def from_delta(change):
        u,t=map(as_written,change)
        ee,dd=e+u,d+t
        return score(as_written(ee),as_written(dd),env.policy_actions(ee,dd,8,2,4))
    expected=targets(Reference,p.ravel(),r.ravel())
    tables={}
    observed={}
    if expected is not None:
        assert np.array_equal(expected,sign)
        tables=integer_search(e,d,expected,v)
        planned=plan(Reference,source,expected)
        assert tables==planned
    observed['original']=from_file(source)
    observed['bp']=from_delta(bp(e,d,v,true,True))
    baseline=solve(e,d,y,v,True)
    if baseline is not None:
        observed['B']=from_delta(baseline)
    selected={}
    for name,(rank,entries) in tables.items():
        data,_=materialize(Reference,source,entries)
        row=from_file(data)
        assert row['all_actions']==1 and row['ceiling']==1 and row['min_margin']>=1
        assert row['words']==rank//UNIT
        assert row['decoder']<=(name!='frozen')
        a,b=matrices(data)
        assert np.array_equal(e[:,8:],a[:,8:])
        # Rounding the differences can disagree at a tie. Check the rounded parameters directly.
        w,w2=parse(source),parse(data)
        assert sum((x-y)**2 for x,y in zip(w,w2,strict=True))==rank%UNIT
        observed[name]=row
        selected[name]=sha(data)
    constant=np.ones_like(true)
    constant_gain=env.gain(p,r,constant,4)
    meta=dict(ones=int(y.sum()),best=best,floor=floor,one_regret=best-constant_gain,
              one_miss=int((constant!=true).sum()),selected=selected)
    return meta,observed,from_file


def aggregate(rows):
    assembled={}
    for key in sorted(set(k for row in rows for k in row)):
        group=[a[key] for a in rows if key in a]
        current=dict(n=len(group),unavailable=len(rows)-len(group))
        for field in group[0]:
            values=[v[field] for v in group]
            if field in ('all_actions','miss','ceiling','contract_flips','contract_miss'):
                current[field]=sum(values)
            else:
                current[field]=[min(values),sum(values)/len(values),max(values)]
        assembled[key]=current
    return assembled


def audit(root,reply,native):
    assert reply['activated'] is False
    for path,key in reply['sources'].items():
        assert sha((HERE/path).read_bytes())==key
    assert (HERE/'horizon.hia').read_bytes()==generate()
    if native:
        assert reply['compiler']['source']==reply['sources']['horizon.hia']
        assert reply['runtime']==RUNTIME
    else:
        assert reply['compiler'] is None
    assert qualify(Reference)==reply['checks']
    data=build(root)
    assert sha(data)==reply['input']
    _,env=sources(root)
    logs=[]
    samples=[]
    detail=[]
    faults=[]
    counters=Counter()
    for (seed,source,p,r),saved in zip(loads(data),reply['records'],strict=True):
        with simulate(seed,source) as (key,stage):
            compare=run_case(Reference,seed,key,p,r,stage)
        assert encode(compare)==encode(saved)
        p=np.array(p).reshape(8,8);r=np.array(r).reshape(8,2)
        meta,observed,score=assess(env,p,r,source)
        samples.append(observed)
        detail.append(dict(seed=seed,summary=meta))
        for case in saved['cases']:
            name=case['method']
            if case.get('skipped'):
                counters['skipped']+=1
                continue
            # Reconstruct via direct FP32 serialization of the grid, independent of the HIA packer.
            arr=np.frombuffer(source[-512:],dtype='<f4').copy()
            for j,g in case['edits']:
                assert j>=112 or j%14<8
                arr[j]=g/128
            blob=safefile(arr.tobytes())
            assert sha(blob)==case['candidate'] and sha(source)==case['inverse']
            row=score(blob)
            assert abs(row['min_margin']-case['projected_margin']/B**2)<300/B
            if name in ('norm','words'):
                assert row==observed[name] and case['reason']==0
                assert meta['selected'][name]==case['candidate']
                assert case['idempotent'] is True
                counters['accepted']+=1
            else:
                faults.append(dict(seed=seed,method=name,mask=case['reason'],real=row))
                counters['fault_rejected']+=int(bool(case['reason']))
            logs.append([seed,sha(blob),sha(source)])
    if native:
        assert logs==[v[:3] for v in reply['events']]
        assert all(type(v[3]) is int and v[3]>0 for v in reply['events'])
        n=len(reply['records'])
        assert reply['calls']==dict(rea_model_session_open=n,rea_model_session_read=2*n+len(logs),
            weight_artifact_patch=len(logs),weight_artifact_restore=len(logs))
    parent=HERE.parent/'wb_control'
    pins={f:sha((parent/f).read_bytes()) for f in ('run.py','solvers.py','refine.py')}
    return dict(receipt_sha=sha(encode(reply)),revision=REV,upstream=FILES,dependency=pins,
                receipt=reply,summary=aggregate(samples),checks=counters,faults=faults,
                detail=detail,fixed_action_worlds=sum(v['summary']['ones'] in (0,8) for v in detail))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    root=Path(sys.argv[1])
    response=Path(sys.argv[2])
    if response.suffix=='.json':
        saved=json.loads(response.read_bytes())
        assert saved==audit(root,saved['receipt'],True)
        print('native receipt, F32 reloads, integer optima and gains OK')
    else:
        result=audit(root,json.loads(zlib.decompress(response.read_bytes())),'--reference' not in sys.argv)
        print(json.dumps(result,indent=1,sort_keys=True,allow_nan=False))

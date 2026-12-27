"""Synthetic replay with independent rational checks and all small expression trees."""
from guard import Pair,Guard,Rejected,ROOT,engine,sha,digest,need
from oracle import words,value,raw,word,run_trees,pow2,analyze
from array import array
from collections import Counter
from dataclasses import asdict,replace
from fractions import Fraction as F
from itertools import product
from pathlib import Path
import argparse,json,random,statistics,time,platform

SEED=170240621


def pair(weights,src,dst,bias=None,relu=False):
    n=len(src)
    need(len(weights)==n*len(dst),'dimensions')
    proposed=raw(x*pow2(dst[i//n]-src[i%n]) for i,x in enumerate(weights))
    return Pair(raw(weights),proposed,tuple(dst),None if bias is None else raw(bias),
                None if bias is None else raw(x*pow2(s) for x,s in zip(bias,dst,strict=True)),relu)


def rank_one(w,k,outer=1):
    return (pair(w,(0,)*len(w),(k,)),pair([outer],(k,),(0,)))


def check(g,layers,domain,strict=False):
    try:
        result=analyze(layers,domain,strict)
    except ValueError as e:
        result=str(e)
    try:
        rec=g.certify(layers,domain,independent=strict)
        need((rec.outputs,rec.exact_rows)==result,'envelope disagreement')
        return rec
    except Rejected as e:
        need(e.reason==result,'classification disagreement')
        return e.reason


def exhaustive(g):
    # Every grid point in each of two independent input panels.
    positive=(pair([3,-1,2,1],(0,0),(4,-3),[1,-1],True),
              pair([2,-1,1,3],(4,-3),(-3,2),[-1,0],True),
              pair([1,2],(-3,2),(0,),[1]))
    rounded=(pair([1-pow2(-23),-1,1+pow2(-23),1],(0,0),(2,-2),[1,0],True),
             pair([2,-1],(2,-2),(0,)))
    out={}
    for name,model,strict in [('exact',positive,True),('matched',rounded,False)]:
        grid=[(word(F(u,4)),word(F(v,4))) for u,v in product(range(-4,5),repeat=2)]
        buf=words(q for sample in grid for q in sample).tobytes()
        dom=g.profile(buf,2)
        need(dom==((-2,0),(-2,0)),'profile')
        rec=check(g,model,dom,strict)
        need(not isinstance(rec,str) and rec.independent==strict,'level')
        need(g.verify(rec,model,buf,independent=strict),'verification')
        n=disagree=0
        trace=[]
        for x in grid:
            pairs=run_trees(model,x)
            n+=sum(pairs.values())
            need(all(a==b for a,b in pairs),'matched execution')
            disagree+=int(len(pairs)>1)
            trace.append(sorted(pairs.items()))
        need(not strict or disagree==0,'independent orders')
        out[name]=dict(panel=len(grid),schedules=n,inputs_with_different_orders=disagree,
                       signature=digest(trace),certificate=asdict(rec))
    return out


def fixed(g):
    tests=[
      ('normal',rank_one([1,2],1,8),[1,F(-1,4)],'exact'),
      ('safe_subnormal',rank_one([pow2(-126)],126,pow2(126)),[pow2(-23)],'exact'),
      ('underflow_before',rank_one([pow2(-126)],126,pow2(126)),[pow2(-24)],'lattice'),
      ('underflow_after',rank_one([pow2(126),1],-43,pow2(40)),[0,pow2(-108)],'lattice'),
      ('overflow',rank_one([pow2(126)],1),[2],'overflow'),
      ('ordering',rank_one([pow2(24),1,-pow2(24)],1),[1,1,1],'matched'),
      ('fusion',rank_one([1-pow2(-23),-1],1),[1+pow2(-23),1],'matched'),
      ('conservative',rank_one([pow2(-126)],-1),[pow2(-30)],'lattice'),
      ('zero_shift',(pair([pow2(-126)],(0,),(0,)),),[pow2(-30)],'matched'),
      ('zero_row',rank_one([0,0],127),[1,-1],'exact')]
    info={}
    for name,model,x,status in tests:
        dom=g.profile(raw(x),len(x))
        a=check(g,model,dom)
        b=check(g,model,dom,True)
        kind=a if isinstance(a,str) else ('exact' if a.independent else 'matched')
        need(kind==status,name)
        if kind=='matched':need(b=='order','strict refusal')
        item=dict(verdict=kind,strict=b if isinstance(b,str) else 'exact')
        try:
            z=run_trees(model,words(raw(x)))
            item.update(schedules=sum(z.values()),different_same_order=sum(q for (x,y),q in z.items() if x!=y),
                        outcomes=sorted([[str(value(x[0])),str(value(y[0]))] for x,y in z]))
            if kind in ('exact','matched'):
                need(not item['different_same_order'],'matched guarantee')
            if kind=='exact':need(len(z)==1,'order guarantee')
        except OverflowError:
            need(name=='overflow','unanticipated overflow')
            item['outcomes']='overflow'
        info[name]=item
    for k in ('ordering','fusion'):
        need(len(info[k]['outcomes'])==2,'different schedules')
    for k in ('underflow_before','underflow_after'):
        need(info[k]['different_same_order']>0,'real mismatch')
    return info


def generated(seed,n,m,dsrc,ddst,broad=False):
    rng=random.Random(seed)
    a=array('I')
    b=array('I')
    for j in range(m):
        for i in range(n):
            e=(16+rng.getrandbits(32)%222 if broad else 116+rng.getrandbits(3))
            u=(rng.getrandbits(1)<<31)|(e<<23)|rng.getrandbits(23)
            a.append(u)
            b.append(u+((ddst[j]-dsrc[i])<<23))
    return Pair(a.tobytes(),b.tobytes(),tuple(ddst))


def random_crosscheck(g):
    rng=random.Random(SEED)
    verdict=Counter()
    rows=[]
    for j in range(512):
        n=1+rng.getrandbits(3)
        m=1+rng.getrandbits(2)
        k=tuple(rng.getrandbits(4)-8 for _ in range(m))
        policy=(generated(rng.getrandbits(32),n,m,(0,)*n,k,j%3==0),
                generated(rng.getrandbits(32),m,1,k,(0,),j%4==0))
        env=[]
        for i in range(n):
            high=(rng.getrandbits(32)%240-120 if j%2==0 else 4)
            low=max(-149,high-rng.getrandbits(7))
            env.append((low,high))
        entry=[]
        for strict in (False,True):
            rec=check(g,policy,env,strict)
            code=rec if isinstance(rec,str) else ('exact' if rec.independent else 'matched')
            verdict[('strict_' if strict else 'same_')+code]+=1
            entry.append(code if isinstance(rec,str) else asdict(rec))
        rows.append(entry)
    return dict(cases=len(rows),outcomes=dict(verdict),trace=digest(rows))


def fault_checks(g):
    base=rank_one([1,2],1)
    p,q=base
    x=raw([1,-1])
    dom=g.profile(x,2)
    proof=g.certify(base,dom)
    yes0=raw([0,0])
    bad=words([0x80000000,0]).tobytes()
    inf=words([0x7f800000]).tobytes()
    def staged(a,b=q):
        return lambda:g.certify([a,b],dom)
    tests={
      'nonfinite':(staged(replace(p,old=inf+raw([1]))),'nonfinite'),
      'zero_sign':(staged(Pair(yes0,bad,(1,))),'not_dyadic'),
      'one_ulp':(staged(replace(p,new=words([0x40000001,0x40800000]).tobytes())),'not_dyadic'),
      'wrong_potential':(staged(replace(p,dst=(0,))),'not_dyadic'),
      'unclosed':(lambda:g.certify([p],dom),'unclosed'),
      'bias_missing':(staged(replace(p,old_bias=raw([1]))),'invalid'),
      'bias_unscaled':(staged(replace(p,old_bias=raw([1]),new_bias=raw([1]))),'not_dyadic'),
      'truncated':(staged(replace(p,old=p.old[:-1])),'invalid'),
      'outside_range':(lambda:g.contains(raw([2,0]),dom),'not_member'),
      'outside_lattice':(lambda:g.contains(raw([F(1,2),1]),dom),'not_member'),
      'foreign_output':(lambda:g.verify(replace(proof,outputs=(None,)),base,x),'invalid'),
      'activation':(lambda:g.verify(proof,[replace(p,relu=True),q],x),'invalid'),
      'bad_sample':(lambda:g.profile(inf,1),'nonfinite')}
    out={}
    for name,(run,reason) in tests.items():
        try:
            run()
        except ValueError as e:
            observed=e.reason if isinstance(e,Rejected) else 'invalid'
            need(observed==reason,name)
            out[name]=observed
        else:
            raise AssertionError(name)
    return out


def dense(g):
    widths=[512,128,32,16]
    shifts=[tuple((j%9-4) if i in (1,2) else 0 for j in range(n)) for i,n in enumerate(widths)]
    layers=[generated(SEED+i,n,m,shifts[i],shifts[i+1]) for i,(n,m) in enumerate(zip(widths,widths[1:]))]
    r=random.Random(SEED+3)
    grid=raw(F(r.getrandbits(11)-1024,1024) for j in range(64*widths[0]))
    dom=((-10,0),)*widths[0]
    def bench(fn):
        costs=[]
        for _ in range(5):
            start=time.process_time_ns()
            rec=fn()
            costs.append(time.process_time_ns()-start)
        return rec,int(statistics.median(costs))
    _,scan=bench(lambda:g.contains(grid,dom))
    rec,elapsed=bench(lambda:g.certify(layers,dom))
    need(analyze(layers,dom)==(rec.outputs,rec.exact_rows),'dense')
    need(g.verify(rec,layers,grid),'dense membership')
    # The uncontrolled exponent range includes extremely small subnormals.
    try:
        g.certify(layers,((-149,0),)*widths[0])
    except Rejected as e:
        need(e.reason=='lattice','full range')
    else:
        raise AssertionError('expected a missing subnormal bound')
    return dict(widths=widths,words=sum(x*y for x,y in zip(widths,widths[1:])),inputs=64,
                sample_sha=sha(grid),proof=asdict(rec),unrestricted='lattice'),dict(compile_ns=elapsed,scan_ns=scan)


def measure(g):
    simple=fixed(g)
    trees=exhaustive(g)
    panel=random_crosscheck(g)
    faults=fault_checks(g)
    large,timing=dense(g)
    facts=dict(simple=simple,trees=trees,random=panel,faults=faults,dense=large)
    return dict(facts=facts,summary=digest(facts),timing=timing,python=platform.python_version(),
                program=g.meta['program'],binary=g.meta['binary'],layer=g.loop['binary'],
                sources={n:sha((ROOT/n).read_bytes()) for n in
                         ('emit.py','certificate.hia','build.py','guard.py','layer.c','oracle.py','exercise.py')})


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--lib',type=Path,default=ROOT)
    parser.add_argument('--translated',action='store_true')
    parser.add_argument('--compare',type=Path)
    parser.add_argument('--out',type=Path)
    options=parser.parse_args()
    with engine(options.lib,options.translated) as g:
        result=measure(g)
    if options.compare:
        ref=json.loads(options.compare.read_bytes())
        need(result['sources']==ref['sources'] and digest(ref['facts'])==result['summary']==ref['summary'],'repeat')
    if options.out:
        with options.out.open('x') as f:
            f.write(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(result['summary'],result['timing'],result['facts']['random'])

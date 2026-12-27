"""Exact support lower bounds by monotone half-lines for continuous replacements."""
from fractions import Fraction as F
from pathlib import Path
from audit import HERE,matrices,pack,sources,np,sys,json,sha,encode
from balance import balanced
from control import targets,Reference
import itertools


def prepare(source,goal):
    e,d=matrices(source)
    data=[F(float(x)) for x in np.r_[e.flatten(),d.flatten()]]
    unit=max(x.denominator for x in data)
    nums=[int(x*unit) for x in data]
    assert max(map(abs,nums))<=4*unit
    old=nums[112:]
    diff=[old[8+j]-old[j] for j in range(8)]
    variants=[]
    frozen=[]
    for x,s in enumerate(goal):
        pre=[[nums[14*j+x]+sum(nums[14*j+8+2*t+b] for t,b in enumerate(q))
              for j in range(8)] for q in itertools.product((0,1),repeat=3)]
        options=[]
        for j,swap in [(None,None)]+list(itertools.product(range(8),(-8,8))):
            hidden=[list(max(z,0) for z in p) for p in pre]
            if j is not None:
                for h,p in zip(hidden,pre):
                    h[j]=max(0,p[j]-nums[14*j+x]+swap*unit)
            margins=[s*sum(u*v for u,v in zip(diff,h)) for h in hidden]
            options.append((j,swap,hidden,margins))
        variants.append(options)
        frozen.append(max(min(t[-1]) for t in options))
    return unit,old,variants,frozen


def crossing(hidden,margins,k,unit):
    # t is the signed change of one decoder word in units 1/unit.
    # It cannot be less than -8*unit under the stated contract.
    best=-9*unit
    for h,b in zip(hidden,margins):
        need=unit*unit-b
        if h[k]:
            best=max(best,F(need,h[k]))
        elif need>0:
            return 9*unit
    return best


def solve(source,goal,grid=False):
    """Continuous encoder. Optionally restrict only the decoder to its original dictionary."""
    unit,old,variants,worst=prepare(source,goal)
    best=None
    groups=[]
    for i,base in enumerate(old):
        a,k=divmod(i,8)
        signs=[s*(2*a-1) for s in goal]
        lower,upper=-4*unit,4*unit
        roots={base}
        limits=[]
        for options,sign in zip(variants,signs):
            times=[crossing(hidden,margins,k,unit) for j,swap,hidden,margins in options]
            limits.append(times)
            roots.add(base+sign*times[0])
            if sign>0:
                lower=max(lower,base+min(times))
            else:
                upper=min(upper,base-min(times))
        if grid:
            roots={base,-unit,unit,-2*unit,2*unit,-4*unit,4*unit}
        else:
            roots.update([lower,upper])
        candidates=[]
        for t in roots:
            if lower<=t<=upper:
                cost=int(t!=base)+sum(sign*(t-base)<times[0] for sign,times in zip(signs,limits))
                candidates.append((cost,t))
        groups.append(min(candidates)[0] if candidates else None)
        if not candidates:
            continue
        cost,t=min(candidates)
        if best is not None and best['cost']<=cost:
            continue
        edits=[]
        if t!=base:
            edits.append([112+i,str(F(t,unit))])
        # Emit and verify a witness with actual rational arithmetic.
        score=[]
        for x,(options,sign,times) in enumerate(zip(variants,signs,limits)):
            j,swap,hidden,margins=next(o for o,v in zip(options,times) if sign*(t-base)>=v)
            if j is not None:
                edits.append([14*j+x,str(swap)])
            score.extend(F(m+sign*(t-base)*h[k],unit**2) for h,m in zip(hidden,margins))
        assert min(score)>=1 and len(edits)==cost
        best=dict(cost=cost,edits=sorted(edits),minimum=str(min(score)))
    assert best is None or best['cost']==min(n for n in groups if n is not None)
    return best,groups,[F(x,unit**2) for x in worst]


def evaluate(root):
    _,env=sources(root)
    actual=json.loads((HERE/'result.json').read_bytes())
    data=json.loads((HERE/'balance.json').read_bytes())
    expected={('native',v['seed']):v['cases'][0]['candidate'] for v in actual['receipt']['records']}
    expected.update({(v['panel'],v['seed']):v['selected']['words'] for v in data['records']})
    counts={}
    cases=[]
    for (kind,seed),expected_hash in expected.items():
        game=env.generate(seed)
        p=game['P'];r=game['R']
        if kind=='balanced':
            r=balanced(p,r)
        source=pack(*env.init_network(seed,8,2,4))
        y=targets(Reference,p.ravel(),r.ravel())
        assert y is not None
        # Independent integer result, not used to solve the relaxation.
        from audit import integer_search
        from control import materialize
        m=integer_search(*matrices(source),y,env.observations(8,2,4))
        _,changes=m['words']
        assert sha(materialize(Reference,source,changes)[0])==expected_hash
        best,all_cost,worst=solve(source,y)
        backup,_,_=solve(source,y,True)
        count=len(changes)
        assert best['cost']<=backup['cost']<=count
        c=counts.setdefault(kind,dict(n=0,frozen_block=0,continuous=0,dictionary=0,native=0,
                                 matches=0,grid_cost=0,decoder_cost=0,wrong_action=0))
        c['n']+=1
        c['frozen_block']+=int(min(worst)<1)
        c['wrong_action']+=int(min(worst)<0)
        c['matches']+=int(count==best['cost'])
        c['continuous']+=best['cost']
        c['dictionary']+=backup['cost']
        c['native']+=count
        c['grid_cost']+=count-backup['cost']
        c['decoder_cost']+=backup['cost']-best['cost']
        cases.append(dict(seed=seed,kind=kind,native=count,dict_optimum=backup['cost'],
                          continuous=best,decoder_lower=all_cost,weakest_state=worst.index(min(worst)),
                          frozen_best=str(min(worst))))
    return dict(digests={p:sha((HERE/p).read_bytes()) for p in
                ('continuous.py','CONTINUOUS.md','result.json','balance.json')},cases=cases,summary=counts)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('need assertions')
    result=evaluate(Path(sys.argv[1]))
    if '--check' in sys.argv:
        assert result==json.loads((HERE/'continuous.json').read_bytes())
        print('continuous support bounds OK')
    else:
        print(json.dumps(result,ensure_ascii=False,separators=(',',':'),sort_keys=True))

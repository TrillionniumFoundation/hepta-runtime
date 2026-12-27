"""Balanced native timing. No changes to the original input generator or shared libraries."""
from collections import Counter
from pathlib import Path
from fractions import Fraction as F
from time import perf_counter_ns
import argparse,random,json,statistics
from exercise import encoded,roots,bisect,directions,budgets,rejected
from mixture import HERE,D,U,Planner,Direction,require,sha
from rapid import propose,EndpointPlanner


def heldout():
    rng=random.Random(67013721)
    out=[]
    for i in range(512):
        def column():
            if i%2:
                return [F(rng.randrange(1,2**24),rng.randrange(1,2**24)) for _ in range(7)]
            return [rng.randrange(1,1000) for _ in range(7)]
        z=Direction(column(),column())
        k=rng.randrange(1,D)
        b,r=z.quote(k)
        terms=[(b,r),(max(0,b-1),r),(b,min(U,r+1)),(b,None),(None,r),(0,U),(None,None)]
        out.append((z,*terms[i%len(terms)]))
    return out


def controls(p,items,answers):
    seen=0
    # Deliberately give a predecessor or successor instead of the exact integer.
    for j in range(24):
        k=answers[j]
        for bad in [k-1,k+1]:
            if 0<=bad<=D:
                seen+=rejected(p.inspect,[items[j]],[bad])
    a,b=next((0,j) for j in range(1,len(items)) if answers[j]!=answers[0])
    seen+=rejected(p.inspect,[items[a],items[b]],[answers[b],answers[a]])
    # Substitute a degenerate direction with every grid point feasible.
    c=next(j for j,v in enumerate(answers) if v<D)
    wrong=Direction(items[c][0].p,items[c][0].p)
    seen+=rejected(p.inspect,[(wrong,*items[c][1:])],[answers[c]])
    return seen


def profile(base,fast,requests):
    start=perf_counter_ns()
    items,raw=base._pack(requests)
    packed=perf_counter_ns()-start
    answers=[roots(*q) for q in items]
    count=len(items)
    require(answers==[propose(*q) for q in items],'root')
    controls_count=controls(fast,items,answers)
    baseline=base.inspect(items)
    accelerated=fast.inspect(items)
    require(all(a[:2]==b[:2] and a[3]==b[3] and b[2]==0 for a,b in zip(baseline,accelerated)),
            'different decisions')
    start=perf_counter_ns()
    reasons=fast.verify(items,answers)
    direct=perf_counter_ns()-start
    require(reasons==[r[1] for r in accelerated],'independent audit')
    options={
        'root_only':lambda:[roots(*q) for q in requests],
        'bisect_only':lambda:[bisect(*q) for q in requests],
        'batch':lambda:base.batch(requests),
        'root_batch':lambda:fast.batch(requests),
        'single':lambda:[base.choose(*q) for q in requests],
        'root_single':lambda:[fast.choose(*q) for q in requests],
        'packed':lambda:base._run(raw,count),
        'packed_proposals':lambda:base._run(raw,count,answers),
    }
    times={k:[] for k in options}
    keys=list(options)
    for r in range(-1,len(options)):
        for name in keys[r:]+keys[:r]:
            start=perf_counter_ns()
            actual=options[name]()
            elapsed=perf_counter_ns()-start
            match=baseline if name=='packed' else accelerated if name=='packed_proposals' else answers
            require(actual==match,'timing result changed')
            if r>=0:
                times[name].append(elapsed)
    def calls(values):
        return sum(2*w*(t+1+(k<D)) for k,_,t,w in values)
    return dict(rows=count,packet=sha(raw),bytes=len(raw),baseline=sha(encoded(baseline)),
                endpoints=sha(encoded(accelerated)),faults=controls_count,binary_calls=calls(baseline),
                endpoint_calls=calls(accelerated),steps=sum(r[2] for r in baseline),
                endpoint_steps=sum(r[2] for r in accelerated),reasons=dict(Counter(str(x) for x in reasons)),
                ns=times,direct_ns=direct,pack_ns=packed)


def execute(base,fast):
    require(base.origin==fast.origin,'shared build required')
    return dict(origin=base.origin,
                sources={k:sha((HERE/k).read_bytes()) for k in ['rapid.py','exercise.py','compare.py','account.py']},
                original=profile(base,fast,budgets(directions())),fresh=profile(base,fast,heldout()))


def summary(row):
    return dict(steps=[row['steps'],row['endpoint_steps']],faults=row['faults'],
        calls=[row['binary_calls'],row['endpoint_calls']],
        times_ms={k:[round(y/1e6,4) for y in [min(v),statistics.median(v),max(v)]] for k,v in row['ns'].items()})


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--translated',action='store_true')
    p.add_argument('--out',type=Path)
    p.add_argument('--folder',type=Path,default=HERE)
    opt=p.parse_args()
    if opt.translated:
        from portable import fixture
        with fixture() as base:
            fast=EndpointPlanner.__new__(EndpointPlanner)
            fast.__dict__.update(vars(base))
            doc=execute(base,fast)
    else:
        doc=execute(Planner(opt.folder),EndpointPlanner(opt.folder))
    if opt.out is not None:
        with opt.out.open('x') as f:
            json.dump(doc,f,indent=2,sort_keys=True)
            f.write('\n')
    print(json.dumps([summary(doc[k]) for k in ['original','fresh']]))


if __name__=='__main__':
    main()

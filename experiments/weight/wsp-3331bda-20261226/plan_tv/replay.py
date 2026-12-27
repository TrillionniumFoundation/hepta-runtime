"""Compare all frozen public prefixes to exact rational TV bounds and nominal-tree planning."""
from fractions import Fraction as F
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse,json,time,math
from core import HERE,PIN,PLANS,sha,pack,native,require,P,R,S
from bound import issue,validate
from data import inputs,scene
from bench import dual,sample,exercise

ARMS=('nominal','tv01','tv05')


def replay(ops):
    data=inputs()
    manifest=json.loads((scene.HERE/'plans.json').read_bytes())
    expected=manifest['statistics']
    counts=Counter()
    stat={k:Counter() for k in ARMS}
    source=sha256()
    outputs=sha256()
    targets=sha256()
    paths=[sha256() for _ in ARMS]
    timing=Counter()
    lower_values=[[],[],[]]
    worst=[F(0)]*3
    frac=[F(0)]*3
    least=[F(1)]*3
    panel=[]
    for i,p in enumerate(data):
        started=time.process_time_ns()
        nodes=scene.first(p)
        table=scene.integrate(p,nodes,scene.OWN)
        old,new,edges,reach=table
        timing['tree']+=time.process_time_ns()-started
        started=time.process_time_ns()
        original,audit=scene.plan(nodes,table,Counter())
        timing['rational']+=time.process_time_ns()-started
        top={}
        wh=scene.digest(p)
        for k,(_,_,a,label,ch,_) in nodes.items():
            counts['states']+=1
            if not ch:
                top[k]=[(0,0,())]*3
                continue
            active=int(reach[k]>0)
            started=time.process_time_ns()
            seal,payload=issue(sha(pack([PIN,wh,k])),old[k],new[k],active)
            timing['seal']+=time.process_time_ns()-started
            source.update(bytes.fromhex(seal.digest))
            started=time.process_time_ns()
            out=validate(ops,seal,payload)
            timing['hia_with_host']+=time.process_time_ns()-started
            started=time.process_time_ns()
            _,_,x,y=json.loads(payload)
            if len(panel)<64:
                panel.append([i,active,x,y])
            require(dual(x,y,active)==out,'independent integer dual')
            timing['integer_dual']+=time.process_time_ns()-started
            slots=len(x)+len(y)
            counts['max_side']=max(counts['max_side'],len(x),len(y))
            counts['max_bytes']=max(counts['max_bytes'],len(payload))
            counts['encoded_zero']+=sum(m==0 for r,n,m in x+y)
            counts['prefixes']+=1
            counts['eligible']+=active
            counts['support_rows']+=slots
            counts['scored_atoms']+=slots**2
            counts['transport_steps']+=slots**2*3
            outputs.update(pack(out))
            exact=audit[k]['lower']
            targets.update(pack([[hex(v.numerator),hex(v.denominator)] for v in exact]))
            top[k]=[]
            for j,key in enumerate(ARMS):
                group=stat[key]
                z=exact[j]
                lo,hi=out['bounds'][j]
                gain=out['gain'][j]
                require(F(lo,S)<=z<=F(hi,S),'rational enclosure')
                delta=abs(z-F(gain,S))
                worst[j]=max(worst[j],delta)
                frac[j]=max(frac[j],delta*S/(hi-gain))
                least[j]=min(least[j],abs(z))
                allowed=out['mask']>>j&1
                require(allowed==int(lo>0 and active),'mask')
                require(not allowed or z>0,'false acceptance')
                group['rational_positive_all']+=int(z>0)
                group['positive_lower_all']+=int(lo>0)
                group['eligible_positive']+=int(z>0 and active)
                group['permits']+=allowed
                group['uncertain_all']+=out['mask']>>(3+j)&1
                group['uncertain_eligible']+=active*(out['mask']>>(3+j)&1)
                group['missed']+=int(z>0 and active and not allowed)
                group['false_positive']+=int(z<=0 and allowed)
                group['max_width_units']=max(group['max_width_units'],hi-lo)
                if not active:
                    top[k].append((0,0,()))
                    continue
                # Conservative DP on the host. Comparisons use the full intervals,
                # not rounded central scores. Ambiguities keep the child plan.
                keep_lo=keep_hi=F(0)
                keep_plan=()
                for nxt,w in edges[k]:
                    l,u,sub=top[nxt][j]
                    keep_lo+=w*l
                    keep_hi+=w*u
                    if w:
                        keep_plan+=sub
                keep_lo=math.floor(keep_lo)
                keep_hi=math.ceil(keep_hi)
                if allowed and lo>keep_hi:
                    top[k].append((lo,hi,(k,)))
                else:
                    group['comparison_uncertain']+=int(hi>keep_lo)
                    top[k].append((keep_lo,keep_hi,keep_plan))
        for j,key in enumerate(ARMS):
            lo,hi,route=top[()][j]
            paths[j].update(pack([wh,route]))
            stat[key]['stops']+=len(route)
            stat[key]['worlds']+=int(bool(route))
            stat[key]['different_plans']+=int(tuple(sorted(route))!=tuple(sorted(original[key])))
            stat[key]['exact_worlds']+=int(bool(original[key]))
            actual=sum(reach[k]*audit[k]['lower'][j] for k in route)
            require(F(lo,S)<=actual<=F(hi,S),'route bound')
            lower_values[j].append(lo)
    require(panel==sample(),'representative panel')
    orig=expected['prefix']
    require(counts['states']==orig['parents'] and counts['prefixes']==orig['prefixes'] and
            counts['eligible']==orig['positive_prefixes'],'sample selection')
    for j,key in enumerate(ARMS):
        group=stat[key]
        require(group['eligible_positive']==orig['permit_'+key] and
                group['exact_worlds']==expected['applied'][key],'source plan')
        dict.update(group,plan_digest=paths[j].hexdigest(),max_error=float(worst[j]),max_fraction=float(frac[j]),
                     min_abs=float(least[j]),max_width=group['max_width_units']/S,
                     average_plan_lower=sum(lower_values[j])/(S*len(data)))
    return dict(manifest=PLANS,fixture=PIN,worlds=manifest['worlds'],n=len(data),
               totals=dict(counts),arms={k:dict(v) for k,v in stat.items()},
               inputs=source.hexdigest(),outputs=outputs.hexdigest(),exact=targets.hexdigest()),dict(timing)


def stable(report):
    return {k:({j:w for j,w in v.items() if j!='ns'} if isinstance(v,dict) else v)
            for k,v in report.items() if k in ('synthetic','public','faults')}


def run():
    receipt=json.loads((HERE/'hia.json').read_bytes())
    for k,v in receipt['sources'].items():
        require(sha((HERE/k).read_bytes())==v,'source '+k)
    ops=native(HERE,receipt['image'])
    report=exercise(ops)
    require(stable(report)==stable(receipt),'cross-machine')
    results,timing=replay(ops)
    results.update(sources={k:sha((HERE/k).read_bytes()) for k in ('bound.py','data.py','replay.py')},
                   image=receipt['image'],hia=sha((HERE/'hia.json').read_bytes()))
    return results,timing


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--check',action='store_true')
    args=p.parse_args()
    res,times=run()
    file=HERE/'full.json'
    if args.check:
        require(json.loads(file.read_bytes())==res,'repetition')
    else:
        with file.open('x') as f:
            json.dump(res,f,sort_keys=True,indent=2)
            f.write('\n')
        with (HERE/'timing.json').open('xb') as f:
            f.write(pack(dict(full=sha(file.read_bytes()),local_cpu_ns=times))+b'\n')
    print(json.dumps(res))
    print(times)

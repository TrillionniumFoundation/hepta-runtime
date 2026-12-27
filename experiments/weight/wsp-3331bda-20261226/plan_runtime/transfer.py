"""Post-hoc frozen-candidate transfer. Exact scoring on 128 additional public worlds."""
from collections import Counter
from pathlib import Path
from fractions import Fraction as F
import argparse,json
from shared import HERE,require,wire,digest,sha,load,Q,trial,TOOLS,CONTRACT
from full_graph import records,snapshots,actor,CTX,BASE,OWN,ENUM,MODEL,E6,codec,context,worlds,np
from grading import exact

SEED=811427711


def metric(parts):
    z=worlds.pool(parts,F(1))
    return z['J']


def support_floor(old,new):
    delta=new['mean']-old['mean']-(new['calls']-old['calls'])/100
    jumps=Counter()
    for v,s in ((old,-1),(new,1)):
        for r,p in v['payoff'].items():
            jumps[-r]+=s*p
    # Descend through all knots. The right tail is a linear combination of accumulated masses.
    tail=mass=F(0)
    lower=delta
    for t,jump in sorted(jumps.items(),reverse=True):
        lower=min(lower,delta-5*(tail-t*mass))
        mass+=jump
        tail+=jump*t
    require(not mass,'tails')
    return lower


def sign(x):
    return int(x>0)-int(x<0)


def classify(first,second,parent):
    joint=[[0]*3 for _ in range(3)]
    summaries=[]
    values=[]
    ok=True
    logs=[]
    for old,new in zip(first,second,strict=True):
        require(len(old)==len(new)==128,'population')
        delta=[metric([v])-metric([u]) for u,v in zip(old,new)]
        floor=[support_floor(u,v) for u,v in zip(old,new)]
        require(all(a>=b for a,b in zip(delta,floor)),'lower bound')
        ok=ok and all(v['completion']==1 for v in new)
        t=metric(new)-metric(old)
        minimum=min(delta)
        slices=[metric(new[i:i+16])-metric(old[i:i+16]) for i in range(0,128,16)]
        logs.extend([[hex(v.numerator),hex(v.denominator)] for v in delta+floor+[t]+slices])
        summaries.append(dict(change=float(t),worst=float(minimum),worst_index=delta.index(minimum),
                              best=float(max(delta)),support_bound=float(min(floor)),
                              support_worst_index=floor.index(min(floor)),positive=sum(z>0 for z in delta),
                              zero=delta.count(0),negative=sum(z<0 for z in delta),
                              slices=list(map(float,slices))))
        values.append((delta,floor,t,slices))
    for a,b in zip(values[0][0],values[1][0]):
        joint[sign(a)+1][sign(b)+1]+=1
    stable=sum(sum(row[1:]) for row in joint[1:])
    assert stable<=128
    lower=min(min(z[1]) for z in values)
    worst=min(min(z[0]) for z in values)
    verdict='sufficient' if lower>=0 else 'counterexample' if worst<0 else 'undetermined'
    return dict(cross=joint,nondecreasing=stable,distributions=summaries,
                fixed_admitted=parent['admitted'],served=ok,exact=digest(logs),
                pooled_pass=ok and all(z[2]*Q>=1 for z in values),
                groups_pass=sum(min(a,b)*Q>=1 for a,b in zip(values[0][3],values[1][3])),
                status=verdict,worst=float(worst),lower=float(lower))


def run(path,results):
    data=load(path)
    observations=records(results)
    snapshots_by_bytes,pairs,correct=snapshots(data,observations)
    active={}
    for tool in TOOLS:
        for row in observations[tool]['rows']:
            if row['words']:
                if row['id'] in active:
                    previous=active[row['id']]
                    require(previous['candidate']==row['candidate'] and previous['parent']==row['parent']
                            and previous['admitted']==row['admitted'],'aliased edit')
                active[row['id']]=row
    wanted={row[k] for row in active.values() for k in ('candidate','parent')}
    networks={sha(raw):actor(raw) for raw in snapshots_by_bytes if sha(raw) in wanted}
    require(set(networks)==wanted,'unverified snapshots')
    pmfs={key:[[],[]] for key in wanted}
    other=context.load_independent(codec.decode(E6)['nominal_raw'],31)
    totals=Counter()
    worlds_digest=[]
    for index,public in enumerate(worlds.sample(SEED,128,'plan-transfer')):
        states,law,p,_=worlds.graph(CTX,BASE,OWN,ENUM,public,MODEL)
        _,second,q,_=worlds.graph(CTX,BASE,other,ENUM,public,MODEL,existing_states=states)
        augmented=worlds.risk.augment(law,states,Counter())
        mask=np.asarray(law['masks'])
        worlds_digest.append(sha(wire(public)))
        encoded=[]
        for state in states:
            m,b,x=BASE.represent(public,state)
            encoded.append(np.r_[x,m,b])
        features=np.asarray(encoded)
        totals['physical']+=len(states)
        totals['augmented']+=len(augmented['keys'])
        computed={}
        for key,model in networks.items():
            n=model.network
            z=np.tanh(features@n['w1'].T+n['b1'])@n['w2'].T+n['b2']
            prob=model.sigmoid(z[:,3])
            scores=np.column_stack((np.zeros(len(z)),z[:,:3],1-2*prob,2*prob-1))
            chosen=np.argmax(np.where(mask,scores,-np.inf),axis=1)
            totals['vector_actions']+=len(chosen)
            # Cross-check all decisions on the exact reachable subtree. No labels for planning.
            seen=set()
            pending=[0]
            while pending:
                i=pending.pop()
                if i in seen:
                    continue
                seen.add(i)
                pred=model.predict(public,states[i])['q']
                a=int(np.argmax(np.where(mask[i],pred,-np.inf)))
                require(chosen[i]==a,'floating action')
                if a in (1,2,3):
                    pending.extend(j for prob,j,cost in law['edges'][i][a])
            totals['deploy_predictions']+=len(seen)
            actions=bytes(int(chosen[i]) for i,fee in augmented['keys'])
            if actions not in computed:
                computed[actions]=[worlds.risk.policy_pmf(graph,post,augmented,actions,Counter())
                                   for graph,post in ((law,p),(second,q))]
                totals['uncached_pmfs']+=2
            for j,v in enumerate(computed[actions]):
                pmfs[key][j].append(v)
                totals['pmfs']+=1
    table={ident:classify(pmfs[row['parent']],pmfs[row['candidate']],row) for ident,row in active.items()}
    return dict(source=sha(Path(__file__).read_bytes()),seed=SEED,worlds=digest(worlds_digest),
                totals=dict(totals),snapshots=len(networks),pairs=len(active),table=table,
                nominal_rows=pairs,restored_exactly=correct,
                crossings=dict(Counter(f"{int(r['fixed_admitted'])}_{int(r['pooled_pass'])}" for r in table.values())),
                robustness=dict(Counter(v['status'] for v in table.values())))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('tape',type=Path)
    p.add_argument('results',type=Path,nargs='?',default=HERE)
    p.add_argument('--out',type=Path)
    p.add_argument('--check',action='store_true')
    args=p.parse_args()
    report=run(args.tape,args.results)
    if args.out:
        payload=json.dumps(report,indent=2,sort_keys=True)+'\n'
        with args.out.open('x') as f:
            f.write(payload)
    if args.check:
        require(report==json.loads((HERE/'transfer.json').read_bytes()),'transfer regression')
    print(json.dumps({k:v for k,v in report.items() if k!='table'}))

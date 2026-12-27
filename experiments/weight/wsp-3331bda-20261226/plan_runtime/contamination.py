"""Independent tree replay, exact sufficient radius and a constructive upper witness."""
from collections import defaultdict
from fractions import Fraction as F
from pathlib import Path
import argparse,json
from shared import HERE,require,sha,wire,digest,load,TOOLS
from full_graph import records,snapshots,actor,CTX,BASE,OWN,MODEL,E6,codec,context,worlds,np
from transfer import SEED,classify


def evaluate(public,net,oracle):
    outcome=defaultdict(F)
    calls=fee=complete=F(0)
    def walk(s,cost,mass):
        nonlocal calls,fee,complete
        calls+=mass
        pred=net.predict(public,s)
        a=int(np.argmax(np.where(CTX.legal(public,s),pred['q'],-np.inf)))
        if a in (0,4,5):
            fee+=mass*cost
            if a==0:
                outcome[-cost]+=mass
                return
            complete+=mass
            p=F(oracle.posterior(s))
            win=p if a==5 else 1-p
            outcome[1-cost]+=mass*win
            outcome[-1-cost]+=mass*(1-win)
            return
        tick=CTX.due_request(public,s,a)
        edges=[(F(1),None)]
        if tick is not None:
            obs=oracle.belief(s)@oracle.transitions[s['tick']]@oracle.emissions[tick-1]
            fail=public['failure_probability']
            raw=[F(fail),F(float((1-fail)*obs[0])),F(float((1-fail)*obs[1]))]
            dest=[dict(failure=True,observation_tick=tick)]+[dict(observation=j,observation_tick=tick) for j in (0,1)]
            edges=[(v/sum(raw),child) for v,child in zip(raw,dest)]
        for probability,state in edges:
            child=CTX.successor(public,s,a,state)
            if probability:
                walk(child,cost+F(child['charges']-s['charges']),mass*probability)
    walk(CTX.initial(public),F(0),F(1))
    require(sum(outcome.values())==1,'mass')
    return dict(payoff={r:p for r,p in outcome.items() if p},mean=sum(r*p for r,p in outcome.items()),
                calls=calls,fees=fee,completion=complete)


def pool(batch):
    pay=defaultdict(F)
    for row in batch:
        for x,w in row['payoff'].items():
            pay[x]+=w/len(batch)
    return dict(payoff=pay,mean=sum(r*w for r,w in pay.items()),calls=sum(r['calls'] for r in batch)/len(batch))


def optimum(row):
    mass=F(0)
    for r,p in sorted(row['payoff'].items()):
        mass+=p
        if mass>=F(1,20):
            return -r
    raise ValueError('probability total')


def support(row,t):
    return row['mean']-row['calls']/100-t/4-5*sum(p*max(F(0),-r-t) for r,p in row['payoff'].items())


def vector(row,knots):
    # Sweep breakpoints in descending loss order, including atoms with zero mass in this row.
    w=mass=F(0)
    base=row['mean']-row['calls']/100
    out={}
    for t in knots:
        out[t]=base-t/4-5*(w-t*mass)
        q=row['payoff'].get(-t,0)
        w+=q*t
        mass+=q
    require(mass==1,'support coverage')
    return out


def envelope(batch):
    total=pool(batch)
    grid=sorted([-r for r in total['payoff']],reverse=True)
    values=[vector(r,grid) for r in batch]
    base=vector(total,grid)
    best=optimum(total)
    local=[optimum(row) for row in batch]
    require(base[best]==max(base.values()),'pooled threshold')
    return base,best,values,local


def crossing(b,y,base,local):
    # For this adversarial world and parent threshold, force every candidate
    # threshold strictly below the parent's affine support.
    lo,hi=F(0),F(1)
    for t,h in base.items():
        a=h-b
        d=local[t]-y
        if a>=0:
            if d>=0:
                return None
            lo=max(lo,a/(a-d))
        elif d>0:
            hi=min(hi,-a/(d-a))
        if lo>=hi:
            return None
    return lo,hi


def certify(parent,child):
    b,tb,worlds_b,knots_b=parent
    c,tc,worlds_c,knots_c=child
    require(c[tc]>b[tb],'strict empirical gain required')
    lower=F(1)
    arg=None
    options=set()
    for t,h in b.items():
        margin=c[tc]-h
        least,i=min((y[tc]-x[t],i) for i,(x,y) in enumerate(zip(worlds_b,worlds_c)))
        if least<0:
            threshold=margin/(margin-least)
            if threshold<lower:
                lower=threshold
                arg=(i,t)
    require(arg is not None,'scope assumes a known single-world failure')
    options.add(arg)
    for j,(x,y) in enumerate(zip(worlds_b,worlds_c)):
        if y[knots_c[j]]<x[knots_b[j]]:
            options.update(((j,knots_b[j]),(j,tb)))
    solutions=[]
    for j,t in sorted(options):
        interval=crossing(b[t],worlds_b[j][t],c,worlds_c[j])
        if interval:
            solutions.append((*interval,j,t))
    upper,stop,index,t=min(solutions)
    require(0<lower<=upper<stop<=1,'radius bracket')
    point=F(int(upper*10**6)+1,10**6)
    if point>=stop:
        point=(upper+stop)/2
    exact_new=max((1-point)*h+point*worlds_c[index][v] for v,h in c.items())
    exact_old=max((1-point)*h+point*worlds_b[index][v] for v,h in b.items())
    require(exact_new<exact_old,'strict reversal')
    code=digest([[hex(f.numerator),hex(f.denominator)] for f in (lower,upper,point,exact_new,exact_old)])
    return dict(safe_ppm=int(lower*10**6),upper_ppm=-int((-upper*10**6)//1),
                exact=lower==upper,limiting=[arg[0],str(arg[1])],candidate_cut=str(tc),
                witness=[index,str(t)],reversal_at=float(point),reversal_gain=float(exact_new-exact_old),
                constraints=len(b)*len(worlds_b),proof=code)


def study(tape,output):
    data=load(tape)
    groups=records(output)
    pairs={row['id']:row for op in TOOLS for row in groups[op]['rows'] if row['words']}
    prev=json.loads((HERE/'transfer.json').read_bytes())
    keep={k:v for k,v in pairs.items() if prev['table'][k]['pooled_pass']}
    artifacts,_,_=snapshots(data,groups)
    wanted={row[k] for row in keep.values() for k in ('parent','candidate')}
    nets={sha(b):actor(b) for b in artifacts if sha(b) in wanted}
    require(set(nets)==wanted,'candidate identification')
    pmfs={k:[[],[]] for k in wanted}
    independent=context.load_independent(codec.decode(E6)['nominal_raw'],31)
    for public in worlds.sample(SEED,128,'plan-transfer'):
        for j,law in enumerate((OWN,independent)):
            oracle=CTX.Oracle(public,law,MODEL['confusion'])
            for key,network in nets.items():
                pmfs[key][j].append(evaluate(public,network,oracle))
    regions={k:[envelope(rows) for rows in pair] for k,pair in pmfs.items()}
    report={}
    for key,r in sorted(keep.items()):
        parent,child=r['parent'],r['candidate']
        require(classify(pmfs[parent],pmfs[child],r)==prev['table'][key],'separate tree replay')
        values=[certify(*s) for s in zip(regions[parent],regions[child])]
        report[key]=dict(laws=values,safe_ppm=min(x['safe_ppm'] for x in values),
                         upper_ppm=min(x['upper_ppm'] for x in values))
    return dict(rows=report,trees=len(nets)*256,transfer=sha((HERE/'transfer.json').read_bytes()),
                script=sha(Path(__file__).read_bytes()))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('tape',type=Path)
    p.add_argument('records',type=Path,nargs='?',default=HERE)
    p.add_argument('--check',action='store_true')
    ns=p.parse_args()
    result=study(ns.tape,ns.records)
    path=HERE/'contamination.json'
    if ns.check:
        require(json.loads(path.read_bytes())==result,'replication')
    else:
        with path.open('x') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    print({k:[r['safe_ppm'],r['upper_ppm']] for k,r in result['rows'].items()})

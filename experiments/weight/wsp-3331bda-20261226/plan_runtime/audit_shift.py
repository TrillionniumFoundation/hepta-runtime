"""Independent verification. No call to the radius solver or its envelope routines."""
from collections import Counter
from fractions import Fraction as F
from bisect import bisect_left
from pathlib import Path
import json,math,sys
from contamination import (evaluate,CTX,MODEL,OWN,worlds,SEED,codec,context,E6,
                           records,snapshots,actor,sha,load,HERE,TOOLS,require)


def grid(rows):
    return sorted({-r for row in rows for r in row['payoff']})


def line(row,t):
    return row['mean']-row['calls']/100-t/4-5*sum(max(-r-t,0)*p for r,p in row['payoff'].items())


def ascending(row,cuts):
    # Start below all atoms. Remove a mass as soon as the cut reaches it.
    p=F(1)
    loss=-row['mean']
    base=row['mean']-row['calls']/100
    values=[]
    for t in cuts:
        q=row['payoff'].get(-t,F(0))
        loss-=t*q
        p-=q
        values.append(base-t/4-5*(loss-p*t))
    require(not loss and not p,'probability table')
    return values


def integers(parent,child,tb,tc):
    # Use a separate modest denominator per world. Only the uniform sums have
    # cross-world denominators. No approximation is used to compare margins.
    d,old,new=[],[],[]
    for x,y in zip(parent,child,strict=True):
        a,b=ascending(x,tb),ascending(y,tc)
        den=math.lcm(*(v.denominator for v in a+b))
        d.append(den)
        old.append([v.numerator*(den//v.denominator) for v in a])
        new.append([v.numerator*(den//v.denominator) for v in b])
    scale=math.lcm(*d)
    def uniform(z):
        return [sum(v*(scale//u) for v,u in zip(col,d)) for col in zip(*z)]
    return d,scale*len(d),old,new,uniform(old),uniform(new)


def reconstruct(parent,child,tc,entry):
    t,s=F(entry['critical_parent']),F(entry['critical_candidate'])
    local=[line(y,s)-line(x,t) for x,y in zip(parent,child)]
    a=sum(local)/len(local)
    low=min(local)
    require(a>0 and low<0,'critical residual')
    radius=a/(a-low)
    labels=[i for i,p in entry['world_mass']]
    require(all(local[i]==low for i in labels),'inactive witness')
    if len(labels)==1:
        mix={labels[0]:F(1)}
    else:
        require(len(labels)==2 and s not in tc,'non-interior pair')
        j=bisect_left(tc,s)
        dif=[line(y,tc[j])-line(y,tc[j-1]) for y in child]
        avg=sum(dif)/len(dif)
        i,k=labels
        f=(-avg*(1-radius)/radius-dif[k])/(dif[i]-dif[k])
        require(0<f<1,'mixture')
        mix={i:f,k:1-f}
    require([[i,float(v)] for i,v in mix.items()]==entry['world_mass'],'mixture identification')
    require(float(radius)==entry['radius'] and int(10**6*radius)==entry['floor_ppm'] and
            -int((-10**6*radius)//1)==entry['ceiling_ppm'],'radius')
    return radius,mix


def certificate(parent,child,entry,counts):
    tb,tc=grid(parent),grid(child)
    require(len(tc)==entry['candidate_knots'] and len(tb)==entry['cuts'],'support sizes')
    radius,mix=reconstruct(parent,child,tc,entry)
    d,unit,b,c,u,v=integers(parent,child,tb,tc)
    n=len(d)
    p=radius.numerator
    q=radius.denominator-p
    factor=[p*(unit//z) for z in d]
    counts['cases']+=1
    counts['parent_cuts']+=len(tb)
    counts['world_conditions']+=len(tb)*n
    counts['child_knots']+=len(tc)
    counts['paired']+=int(len(mix)==2)
    center=v.index(max(v))
    for t in range(len(tb)):
        cache={}
        def residual(j):
            if j not in cache:
                best=c[0][j]-b[0][t]
                k=0
                for i in range(1,n):
                    a=c[i][j]-b[i][t]
                    if a*d[k]<best*d[i]:
                        best,k=a,i
                cache[j]=q*(v[j]-u[t])+factor[k]*best
            return cache[j]
        if residual(center)>=0:
            continue
        # The pointwise minimum of the affine supports in each world is concave.
        # Its restriction to ordered candidate knots is unimodal.
        lo,hi=0,len(tc)-1
        while lo<hi:
            mid=(lo+hi)//2
            if residual(mid)<residual(mid+1):
                lo=mid+1
            else:
                hi=mid
        if residual(lo)>=0:
            counts['alternate_knot']+=1
            continue
        # Only the two neighboring segments can contain a feasible point.
        good=False
        for j in (lo-1,lo):
            if not 0<=j<len(tc)-1:
                continue
            lower,upper=F(0),F(1)
            for i in range(n):
                a=q*(v[j]-u[t])+factor[i]*(c[i][j]-b[i][t])
                z=q*(v[j+1]-u[t])+factor[i]*(c[i][j+1]-b[i][t])
                if min(a,z)>=0:
                    continue
                if max(a,z)<0:
                    lower=F(2)
                    break
                if a<0:
                    lower=max(lower,F(-a,z-a))
                else:
                    upper=min(upper,F(a,a-z))
                if lower>upper:
                    break
            if lower<=upper:
                good=True
                break
        require(good,'no common threshold')
        counts['interior_required']+=1

    # Check every candidate knot at the claimed boundary and again just above.
    t=tb.index(F(entry['critical_parent']))
    den=math.lcm(*(w.denominator for w in mix.values()))
    weights={k:w.numerator*(den//w.denominator)*(unit//d[k]) for k,w in mix.items()}
    count=0
    for j in range(len(tc)):
        a=(v[j]-u[t])*den
        h=sum(w*(c[k][j]-b[k][t]) for k,w in weights.items())
        require(q*a+p*h<=0,'upper threshold')
        if q*a+p*h==0:
            require(h<0,'failure not strict')
            count+=1
    require(count==entry['ties']>0,'binding count')
    f=entry['ceiling_ppm']
    def maximum(z,m):
        return max((10**6-f)*den*r+f*sum(w*z[k][j] for k,w in weights.items())
                   for j,r in enumerate(m))
    reversal=F(maximum(c,v)-maximum(b,u),10**6*den*unit)
    require(reversal<0 and float(reversal)==entry['trial_gain'] and f/10**6==entry['trial'],'next ppm')


def audit(path):
    doc=json.loads((HERE/'radius.json').read_bytes())
    require(doc['script']==sha((HERE/'radius.py').read_bytes()) and
            doc['runtime']==sha((HERE/'contamination.py').read_bytes()),'source')
    chosen=doc['table']
    prev=json.loads((HERE/'transfer.json').read_bytes())['table']
    require(set(chosen)=={k for k,r in prev.items() if r['pooled_pass']},'scope')
    data=load(path)
    groups=records(HERE)
    pairs={row['id']:row for op in TOOLS for row in groups[op]['rows'] if row['words'] and row['id'] in chosen}
    blobs,_,_=snapshots(data,groups)
    wanted={row[k] for row in pairs.values() for k in ('parent','candidate')}
    nets={sha(b):actor(b) for b in blobs if sha(b) in wanted}
    other=context.load_independent(codec.decode(E6)['nominal_raw'],31)
    counts=Counter()
    for j,law in enumerate((OWN,other)):
        pmfs={k:[] for k in wanted}
        for public in worlds.sample(SEED,128,'plan-transfer'):
            oracle=CTX.Oracle(public,law,MODEL['confusion'])
            for k,net in nets.items():
                pmfs[k].append(evaluate(public,net,oracle))
        for k,row in sorted(pairs.items()):
            certificate(pmfs[row['parent']],pmfs[row['candidate']],chosen[k][j],counts)
    return dict(totals=dict(counts),script=sha(Path(__file__).read_bytes()),
                source=sha((HERE/'radius.json').read_bytes()))


if __name__=='__main__':
    print(json.dumps(audit(Path(sys.argv[1])),indent=2,sort_keys=True))

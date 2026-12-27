"""Two-sided rational certificates for an equal-world mixture under contamination."""
from bisect import bisect_left,bisect_right
from fractions import Fraction as F
from collections import Counter
from pathlib import Path
import argparse,json
from contamination import (envelope,evaluate,CTX,MODEL,OWN,worlds,SEED,codec,context,E6,
                           records,snapshots,actor,sha,digest,load,HERE,TOOLS,require)


def interpolate(row,x,grid):
    if x in row:
        return row[x]
    j=bisect_left(grid,x)
    require(0<j<len(grid),'unsupported threshold')
    a,b=grid[j-1:j+1]
    return row[a]+(row[b]-row[a])*(x-a)/(b-a)


def limiting(a,d):
    require(a>=0,'empirical support')
    return F(1) if d>=0 else a/(a-d)


def advance(b,x,c,y,t,grid,s,threshold,stats):
    """Find a support safe up to threshold, or a smaller exact dual obstruction."""
    used=set()
    while True:
        require(s not in used,'repeated event')
        used.add(s)
        stats['events']+=1
        a=interpolate(c,s,grid)-b[t]
        d=[interpolate(v,s,grid)-u[t] for u,v in zip(x,y,strict=True)]
        m=min(d)
        if a<0:
            raise ValueError('invalid starting cut')
        r=limiting(a,m)
        if r>=threshold:
            return s,r,None
        require(a>0 and m<0,'boundary')
        live=[i for i,z in enumerate(d) if z==m]
        # F_i(w,r) has the sign of a*d_i(w)-m*A(w) at this r.
        left=bisect_left(grid,s)-1
        right=bisect_right(grid,s)
        move=None
        slopes=[]
        for j in (left,right):
            if not 0<=j<len(grid):
                slopes.append({i:F(-1) for i in live})
                continue
            w=grid[j]
            aw=c[w]-b[t]
            slope={i:a*(y[i][w]-x[i][t])-m*aw for i in live}
            slopes.append(slope)
            z=min(slope,key=slope.get)
            if slope[z]>0:
                require(move is None,'inconsistent concavity')
                move=w,aw,z
        if move is None:
            # Select one or two active worlds whose convex combination has a
            # nonpositive directional derivative on both sides.
            lft,rgt=slopes
            i=min(lft,key=lft.get)
            j=min(rgt,key=rgt.get)
            if rgt[i]<=0:
                return s,r,{i:F(1)}
            if lft[j]<=0:
                return s,r,{j:F(1)}
            f=lft[j]/(lft[j]-lft[i])
            require(0<f<1 and f*rgt[i]+(1-f)*rgt[j]<=0,'dual balance')
            return s,r,{i:f,j:1-f}
        w,aw,z=move
        # Advance until a new affine piece, a new active world, or a certificate at 1.
        dz=y[z][w]-x[z][t]
        step=F(1)
        for i in range(len(y)):
            overtaken=dz-(y[i][w]-x[i][t])
            if overtaken>0:
                gap=d[i]-m
                require(gap>0,'bad slope')
                step=min(step,gap/(gap+overtaken))
        if aw<0:
            step=min(step,a/(a-aw))
        require(step>0,'stalled')
        s+=step*(w-s)


def prove(b,x,c,y,grid,choices,r,t,witness):
    """Check the two finite certificates without using the search procedure."""
    require(set(choices)==set(b) and 0<r<1,'scope')
    require(sum(witness.values())==1 and all(q>0 for q in witness.values()),'adversarial law')
    for u,s in choices.items():
        before=interpolate(c,s,grid)-b[u]
        least=min(interpolate(v,s,grid)-a[u] for a,v in zip(x,y,strict=True))
        require(before>=0 and (1-r)*before+r*least>=0,'invalid lower certificate')
    ties=0
    lo,hi=F(0),F(1)
    for s,post in c.items():
        a=post-b[t]
        d=sum(v*(y[i][s]-x[i][t]) for i,v in witness.items())
        value=(1-r)*a+r*d
        require(value<=0,'invalid upper certificate')
        if value==0:
            require(d<0,'stationary tie')
            ties+=1
        if a>0:
            lo=max(lo,a/(a-d))
        elif d>0:
            hi=min(hi,-a/(d-a))
    require(ties>0 and lo==r<hi,'open reversal interval')
    trial=F(int(r*10**6)+1,10**6)
    if trial>=hi:
        trial=(hi+r)/2
    def value(empirical,local):
        return max((1-trial)*m+trial*sum(w*local[i][s] for i,w in witness.items())
                   for s,m in empirical.items())
    delta=value(c,y)-value(b,x)
    require(delta<0,'no strict reversal')
    return trial,delta,ties


def solve(parent,child):
    b,_,x,_=parent
    c,tc,y,_=child
    grid=sorted(c)
    require(len(x)==len(y)>0 and c[tc]>max(b.values()),'scope')
    order=[]
    for t in b:
        q=limiting(c[tc]-b[t],min(v[tc]-u[t] for u,v in zip(x,y,strict=True)))
        order.append((q,t))
    target=F(1)
    best=None
    choices={}
    stats=Counter()
    for lower,t in sorted(order):
        if lower>=target:
            choices[t]=tc
            continue
        stats['refined']+=1
        s,r,mix=advance(b,x,c,y,t,grid,tc,target,stats)
        choices[t]=s
        if r<target:
            target=r
            best=(t,mix)
    require(best is not None,'expected a limiting witness')
    t,mix=best
    point,delta,ties=prove(b,x,c,y,grid,choices,target,t,mix)
    cert=[[str(u),str(s)] for u,s in sorted(choices.items())]
    nums=[target,point,delta]
    fmt=lambda z:[hex(z.numerator),hex(z.denominator)]
    proof=digest([cert,str(t),[[i,fmt(v)] for i,v in sorted(mix.items())],[fmt(v) for v in nums]])
    return dict(radius=float(target),floor_ppm=int(target*10**6),ceiling_ppm=-int((-target*10**6)//1),
                cuts=len(b),worlds=len(x),candidate_knots=len(grid),stats=dict(stats),
                n_changed=sum(s!=tc for s in choices.values()),
                n_interior=sum(s not in c for s in choices.values()),critical_parent=str(t),
                critical_candidate=str(choices[t]),world_mass=[[i,float(v)] for i,v in sorted(mix.items())],
                ties=ties,trial=float(point),trial_gain=float(delta),proof=proof)


def study(path):
    data=load(path)
    groups=records(HERE)
    pairs={row['id']:row for op in TOOLS for row in groups[op]['rows'] if row['words']}
    prev=json.loads((HERE/'contamination.json').read_bytes())
    keep={k:v for k,v in pairs.items() if k in prev['rows']}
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
    table={}
    for key,row in sorted(keep.items()):
        parent,child=row['parent'],row['candidate']
        values=[solve(*v) for v in zip(regions[parent],regions[child])]
        for new,old in zip(values,prev['rows'][key]['laws'],strict=True):
            require(old['safe_ppm']<=new['floor_ppm']<=new['ceiling_ppm']<=old['upper_ppm'],'interval')
        table[key]=values
        print(key,[v['floor_ppm'] for v in values],flush=True)
    return dict(table=table,contamination=sha((HERE/'contamination.json').read_bytes()),
                script=sha(Path(__file__).read_bytes()),runtime=sha((HERE/'contamination.py').read_bytes()))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('tape',type=Path)
    p.add_argument('--check',action='store_true')
    arg=p.parse_args()
    obj=study(arg.tape)
    file=HERE/'radius.json'
    if arg.check:
        require(json.loads(file.read_bytes())==obj,'record mismatch')
    else:
        with file.open('x') as f:
            json.dump(obj,f,indent=2,sort_keys=True)
            f.write('\n')

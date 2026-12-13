"""Payment-free continuation exclusion given a sealed causal score archive."""
from pathlib import Path
from fractions import Fraction as F
from decimal import Decimal as Dm,localcontext
import sys,json,argparse
import numpy as np
import agent16 as a
from agent16 import C,H,D,require
from fresh16 import CLOCKS,load_views,filehash,new

def exp_interval(row):
    peak=F(float(max(row)))
    bounds=[]
    for value in map(float,row):
        delta=F(value)-peak
        # A finite binary64 difference is dyadic. Verify the conversion exactly.
        with localcontext()as c:
            c.prec=1800
            x=Dm(delta.numerator)/Dm(delta.denominator)
            require(F(x)==delta,"inexact normalized logit")
        with localcontext()as c:
            c.prec=64
            y=x.exp()
            lo,hi=F(y.next_minus()),F(y.next_plus())
            require(0<lo<hi,"exp range")
            bounds.append((lo,hi))
    total_low=sum(t[0]for t in bounds)
    total_high=sum(t[1]for t in bounds)
    return [(x/total_high,y/total_low)for x,y in bounds]

def upper(e,x,k,law):
    raw=x[k+"_z"]
    cost=x[k+"_cost"]
    dates=x[k+"_t"][x[k+"_ix"]]//86400000
    p=np.exp(raw-raw.max(1,keepdims=True))
    p/=p.sum(1,keepdims=True)
    q=e.simplex(p,2**26)
    w=[F(int(v),C)for v in law]
    v=np.empty((len(raw),2),float)
    integer=np.empty_like(v)
    for i,row in enumerate(raw):
        interval=exp_interval(row)
        exact=[F(float(t))for t in p[i]]
        for j,(l,h) in enumerate(interval):
            require(l-F(1,10**13)<=exact[j]<=h+F(1,10**13),"softmax reference")
        for side,s in enumerate((1,-1)):
            c=F(float(cost[i]))+F(1,10)
            a=[min(4,max(-4,F(s*int(m))-c))for m in x["M"]]
            # Nonnegative ordered continuations can only reduce these advantages.
            prior=sum(t*b for t,b in zip(a,w[1:]))
            real=prior+w[0]*sum(t*(h if t>=0 else l)for t,(l,h)in zip(a,interval))
            fixed=prior+w[0]*sum(t*F(int(value),2**26)for t,value in zip(a,q[i]))
            # H and raw projection each round once. Add tolerance for binary64 input arithmetic.
            fixed+=(1+w[0])/(2*H)+F(1,10**12)
            v[i,side]=np.nextafter(float(real),np.inf)
            integer[i,side]=np.nextafter(float(fixed),np.inf)
    cover=np.maximum(v,integer)
    perday=sorted((float(cover[dates==d].max())for d in np.unique(dates)),reverse=True)
    reached=cover>0
    days=int(np.sum(np.asarray(perday)>0))
    return dict(observed=len(raw),real_upper=v.max(0).tolist(),integer_upper=integer.max(0).tolist(),
        possible_slots=reached.sum(0).tolist(),possible_utc_days=days,third_best_day_max=perday[2],
        two_sides_excluded=bool(np.any(reached.sum(0)==0)),delete_two_excluded=days<3,
        raw_tv_lower_for_two_sides=max(0.,-float(v.max(0).min())/(8*float(w[0]))))

def main(args):
    require(filehash(args.seal)==args.pin,"changed seal")
    seal=json.loads(args.seal.read_text())
    require(filehash(args.view)==seal["input_sha256"],"changed price scores")
    data=load_views(args.states,args.view)
    sys.path.insert(0,str(args.wsp16.resolve()))
    import engine as e
    base=e.simplex(np.r_[data["alpha"],data["beta"]],C)
    law,_=a.candidate(args.law,base)
    results={k:upper(e,data,k,law[1])for k in CLOCKS}
    new(args.out,dict(seal=args.pin,role="fixed retained calibration and measured prices, any ordered nonnegative continuation",clocks=results))
    print([(k,d["possible_slots"],d["possible_utc_days"],d["real_upper"])for k,d in results.items()])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--wsp16",type=Path,default=D.parent)
    for name in ("states","view","seal","law","out"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--pin",required=True)
    main(p.parse_args())

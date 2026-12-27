"""Synthetic reference with arbitrary precision rationals, independent of HIA limbs."""
from fractions import Fraction as F
from math import ceil,floor

Q=2**128
D=2**90
N=147


def exact(h,bank,rem,old,left):
    matrix=[F() for _ in range(N)]
    rhs=F()
    mass=sum(left.values())
    for i,w in left.items():
        state,t,c,k=bank[i]
        rhs-=w*k
        for out,sign in [(t,1),(c,-1)]:
            if 1<=out<=3:
                for j,value in enumerate(h[state],(out-1)*49):
                    matrix[j]+=w*sign*F(value)
    weights=[ceil((x/mass)**2*D) for x in matrix]
    threshold=floor((max(F(),rhs)/mass)**2*D/rem)
    must=max(0,threshold-sum(weights[j] for j in old))
    return matrix,rhs,weights,threshold,must


def check(p,h,bank,rem,old,left):
    g,r,weights,t,must=exact(h,bank,rem,old,left)
    upper=[(s,a,b,F(ceil(k*Q),Q)) for s,a,b,k in bank]
    rb=F(ceil(rem*Q),Q)
    grid,rhs,_,raw,_=exact(h,upper,rb,old,left)
    # Reconstruct the center and the radius as rationals in original units.
    center=[F() for _ in range(N)]
    radius=[F() for _ in range(N)]
    for i,lam in left.items():
        state,tgt,opp,_=bank[i]
        for j in range(N):
            sign=int(tgt==j//49+1)-int(opp==j//49+1)
            if sign:
                x=F(h[state][j%49])
                cut=F(int(x*Q),Q)
                center[j]+=sign*lam*cut
                if x!=cut:
                    radius[j]+=F(lam,Q)
    mass=sum(left.values())
    safe=[ceil(D*((abs(x)+e)/mass)**2) for x,e in zip(center,radius)]
    projected=max(0,raw-sum(safe[j] for j in old))
    if not (g==grid and rhs<=r and raw<=t and projected<=must and
            all(abs(x-y)<=e for x,y,e in zip(center,g,radius)) and
            all(a>=b for a,b in zip(safe,weights))):
        raise AssertionError('conservative direction')
    wanted=([x for j,x in enumerate(safe) if j not in old],projected) if projected else None
    actual=p.derive(left)
    if actual!=wanted:
        raise AssertionError('integer agreement')
    return dict(larger_columns=sum(a>b for a,b in zip(safe,weights)),
                threshold_loss=t-raw,projection_loss=must-projected,
                remaining=projected,active=sum(w>0 for w in left.values()))

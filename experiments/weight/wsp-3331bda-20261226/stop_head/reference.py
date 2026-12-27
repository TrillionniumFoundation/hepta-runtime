"""Exact Fraction control from the three absolute outcomes."""
from fractions import Fraction as F
from itertools import product

S=2**24
U=S*S
CALL=F(1,100)


def absolute(p,c,e):
    def value(reward):
        u=reward-c
        return u-5*max(0,-u-e)-CALL
    stop,win,loss=map(value,(0,1,-1))
    return stop,(1-p)*win+p*loss,p*win+(1-p)*loss


def real(p,c,e,q,mask):
    stop,a,b=absolute(p,c,e)
    scores=(0,*q,a-stop,b-stop)
    legal=sorted([i for i in range(6) if mask & (1<<i)],key=lambda i:(-scores[i],i))
    return scores,legal


def cell(k,l,h):
    return max(F(l),F(2*k-1,2*S)),min(F(h),F(2*k+1,2*S))


def vertices(e,p,c):
    a,b=cell(c,0,2)
    l,h=cell(e,-1,3)
    # Rectangle vertices plus intersections of all hinge lines with its four edges.
    points=set(product((a,b),(l,h)))
    for k in (-1,0,1):
        for x in (a,b):
            if l<=x-k<=h:
                points.add((x,x-k))
        for y in (l,h):
            if a<=y+k<=b:
                points.add((y+k,y))
    yield from ((r,x,y) for r in cell(p,0,1) for x,y in points)


def integer(x):
    if x.denominator!=1:
        raise AssertionError('grid')
    return x.numerator


def solve(e,p,c,q,mask):
    qs=tuple(F(x,U) for x in q)
    v,legal=real(F(p,S),F(c,S),F(e,S),qs,mask)
    values=tuple(integer(x*U) for x in v)
    a,b=legal[:2]
    # One worst-case assignment of all three independent relative continuation values
    # is adverse for every competing comparison against a at once.
    qs=tuple(x+F(-1 if j==a else 1,2*U) for j,x in enumerate(qs,1))
    gaps=[]
    for pr,cost,eta in vertices(e,p,c):
        x,other=real(pr,cost,eta,qs,mask)
        for j in other:
            if j!=a:
                gaps.append((x[a]-x[j],j))
    d,k=min(gaps)
    return dict(action=a,runner_up=b,scores=values,gap=values[a]-values[b],
                worst_gap4=integer(d*4*U),worst_rival=k,robust=d>0 or (d==0 and a<k))

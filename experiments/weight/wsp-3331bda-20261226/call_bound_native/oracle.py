"""Independent exact integer test, using unscaled binomial coefficients."""
from math import comb,prod
from functools import cache
D=1<<40
N=512
C=tuple(comb(N,i) for i in range(N+1))
DEN=D**N


def prefix(p,q,k):
    # Numerator of P[Bin(n,p/D) <= k-1]. No factorial scaling.
    if not k:
        return 0
    t=r=1
    for i in range(1,k):
        t*=p
        r=r*q+C[i]*t
    return r*q**(N-k+1)


def compare(k,j,m):
    if j<21:
        w=k[j]
        if w<=N//2:
            upper=DEN-prefix(m,D-m,w)
        else:
            upper=prefix(D-m,m,N-w+1)
        return upper*(800<<j)<=DEN
    bins=[(4*D>>h,k[h]-(k[h-1] if h else 0)) for h in range(21)]
    bins.append((0,N-k[-1]))
    total=0
    for i in range(13):
        t=prod((((1<<i)-1)*m+x)**r for x,r in bins if r)
        total+=t<<((12-i)*N)
    return total>26000*(4096*m)**N


def solve(counts):
    @cache
    def last(row,j):
        lo,hi=0,6*D if j==21 else D
        while hi>lo+1:
            m=(lo+hi)//2
            if compare(row,j,m):
                lo=m
            else:
                hi=m
        return lo
    return [[last(tuple(row),j) for j in range(22)] for row in counts]


def audit(counts,points):
    if len(counts)!=4 or len(points)!=4:
        return False
    for row,claim in zip(counts,points):
        if len(row)!=21 or len(claim)!=22 or sorted(row)!=list(row) or not 0<=row[0]<=row[-1]<=512:
            return False
        for j,v in enumerate(claim):
            if not 0<=v<(6 if j==21 else 1)*D:
                return False
            if (v and not compare(row,j,v)) or compare(row,j,v+1):
                return False
    return True

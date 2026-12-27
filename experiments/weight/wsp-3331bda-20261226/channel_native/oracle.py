"""Exact-rational control, independent of the HIA ABI and fixed-point solver."""
from fractions import Fraction as F
from common import N,D,G,Q,R,L,S,V,C,MIN_GAIN,bits
K=range(7)


def solve(a,b):
    augmented=[x+y for x,y in zip(a,b,strict=True)]
    for i in K:
        pivot=max(range(i,7),key=lambda r:abs(augmented[r][i]))
        augmented[i],augmented[pivot]=augmented[pivot],augmented[i]
        scale=augmented[i][i]
        assert scale
        line=[v/scale for v in augmented[i]]
        for j in K:
            if j==i:
                continue
            c=augmented[j][i]
            augmented[j]=[u-c*v for u,v in zip(augmented[j],line,strict=True)]
        augmented[i]=line
    return [r[7:] for r in augmented]


def exact(samples):
    points=[[F(v,D) for v in row] for row,y in samples]
    labels=[y for row,y in samples]
    count=[labels.count(i) for i in K]
    pi=[F(v+1,39) for v in count]
    mean=[sum(p[i] for p in points)/N for i in K]
    X=[[p[i]-mean[i] for i in K] for p in points]
    Y=[[int(y==j)-F(count[j],N) for j in K] for y in labels]
    def covariance(t):
        return [[sum(X[n][i]*t[n][j] for n in range(N))/N for j in K] for i in K]
    A=covariance(X)
    B=covariance(Y)
    for i in K:
        A[i][i]+=F(1,16)
    m=solve(A,B)
    right=[[v-sum(r)/7 for v in r] for r in m]
    projected=[[r[j]-sum(u[j] for u in right)/7 for j in K] for r in right]
    assert projected==m
    direction=[[row[j]-sum(mu*t[j] for mu,t in zip(mean,projected,strict=True)) for j in K]
              for row in projected]
    s=min([F(1)]+[-7*pi[j]/(8*d) for row in direction for j,d in enumerate(row) if d<0])
    result=[[pi[j]+s*v for j,v in enumerate(row)] for row in direction]
    assert all(sum(r)==1 and all(v>=pi[j]/8 for j,v in enumerate(r)) for r in result)
    return A,B,m,direction,s,result,pi,mean


def brier(rows,examples):
    return sum((sum(F(p[i],D)*rows[i][j] for i in K)-int(y==j))**2
               for p,y in examples for j in K)/len(examples)


def audit(plan,samples,examples):
    A,B,m,d,s,result,pi,mu=exact(samples)
    lo,high,used=plan['s']
    assert F(lo,S)<=s<=F(high,S)
    assert F(used,S)<=s and 0<=used<=lo
    assert [p*L for p in mu]==plan['px'] and [v*39 for v in pi]==plan['count']
    M=plan['M']
    residual=[]
    for j in K:
        terms=[]
        for i in K:
            actual=sum(A[i][k]*M[k][j] for k in K)-B[i][j]*Q
            x=16*abs(actual)
            terms.append(-(-x.numerator//x.denominator))
        residual.append(sum(terms))
    assert residual==plan['norms']
    assert plan['err']==4*max(residual)+1
    matrix_error=direction_error=channel_error=0
    stored=[[F(v,G) for v in line] for line in plan['q']]
    for i,row in enumerate(stored):
        assert sum(row)==1
        for j,v in enumerate(row):
            assert v>=pi[j]/8
            dx=abs(M[i][j]-Q*m[i][j])
            dd=abs(plan['d'][i][j]-Q*d[i][j])
            dt=abs(v-result[i][j])*Q
            assert dx<=residual[j] and dd<=plan['err'] and dt<=plan['bound'][i][j]
            matrix_error=max(matrix_error,dx)
            direction_error=max(direction_error,dd)
            channel_error=max(channel_error,dt)
    assert plan['limit']==max(max(r) for r in plan['bound'])
    original=[[F(i==j) for j in K] for i in K]
    exact_scores=[brier(mat,examples) for mat in (original,[pi]*7,stored,result)]
    expected=exact_scores[0]-exact_scores[2]>=F(1,100) and exact_scores[2]<=exact_scores[1]
    return dict(matrix_error=float(matrix_error/Q),direction_error=float(direction_error/Q),
        output_error=float(channel_error/Q),upper=plan['limit']/Q,
        true_scale=[s.numerator,s.denominator],s=float(s),width=(high-lo)/S,
        ideal_scores=list(map(float,exact_scores)),score_pass=expected)

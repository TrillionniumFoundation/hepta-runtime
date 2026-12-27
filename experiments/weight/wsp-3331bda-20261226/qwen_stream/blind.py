"""Does a verified rank-one projector determine unread columns? Partial observation only."""
from projection import ALPHA,SCALE,MODES,orient,sign,update,solve,F,derive,unit_round,f32
import itertools


def preprocess(records,hidden):
    # Data boundary for the solver. No edited value of an unobserved column crosses it.
    return [[(x,None if j in hidden else y) for j,(x,y) in enumerate(row)] for row in records]


def predict(A,X,mode):
    norm,dots=derive(A,X)
    result=[]
    for i,row in enumerate(X):
        for j,x in enumerate(row):
            n=A[i]*dots[j]*ALPHA
            d=norm
            if mode=='product32':
                n,d=f32(n,d),1
            n+=d*x
            if mode!='real':
                n,d=f32(n,d),1
            u=unit_round(n,d,16)+(32768 if n<0 else 0)
            assert u&32640!=32640
            result.append(u)
    return result


def ratios(boxes):
    n=len(boxes[0])
    columns=next(s for line in boxes if all(s:=list(map(sign,line))))
    arcs=[[None]*n for _ in range(n)]
    for i,line in enumerate(boxes):
        s,mags=orient(line,columns)
        assert s is not None
        if s:
            update(arcs,mags,i)
    for k in (26,34,44,0):
        z=1<<k
        narrowed=[[(x*(z-1),y*z,False,r) for x,y,p,r in line] for line in arcs] if k else arcs
        weights,_=solve(narrowed)
        if weights:
            break
    assert weights
    b=[s*w for s,w in zip(columns,weights,strict=True)]
    lo=[];hi=[]
    for line in boxes:
        low=max(F(v[0] if w>0 else v[1])/w for v,w in zip(line,b,strict=True))
        high=min(F(v[1] if w>0 else v[0])/w for v,w in zip(line,b,strict=True))
        assert low<=high
        lo.append(float(low/SCALE));hi.append(float(high/SCALE))
    return list(map(float,b)),lo,hi,k


def distance(a,b):
    return sum(p!=q for p,q in zip(a,b,strict=True))


def score(info,predictions,labels):
    # Labels used only for reporting. The minimax lower bound needs no labels.
    pairs={}
    for i,j in itertools.combinations(predictions,2):
        pairs[i+'/'+j]={m:distance(predictions[i][m],predictions[j][m]) for m in MODES}
    bound={m:max(((r[m]+1)//2 for r in pairs.values()),default=0) for m in MODES}
    misses={i:{m:distance(x,labels) for m,x in p.items()} for i,p in predictions.items()}
    return dict(info,pair_differences=pairs,guaranteed_worst_case_errors=bound,unseen_misses=misses)



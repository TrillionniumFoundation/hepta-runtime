"""Reconstruct a direction witness, never an original activation. No model gradients."""
from geometry import (HERE,LAYERS,metadata,rows,Cells,Ref,value,orient,sign,update,solve,lower_code,unit32,
                      F,math,encode,sha,digest,Path,json,sys,zlib,MODES,BEFORE,AFTER)
from math import fsum,sqrt
from release import W,H
import hashlib,struct
SCALE=1<<150
ALPHA=6


def mat_dot(u,v):
    return fsum(a*b for a,b in zip(u,v,strict=True))


def cholesky(G,d):
    """Solve a small dense positive-definite system with a lower triangular factor."""
    n=len(d)
    l=[]
    for i in range(n):
        row=[]
        for j in range(i):
            s=fsum(row[k]*l[j][k] for k in range(j))
            row.append((G[i][j]-s)/l[j][j])
        q=G[i][i]-mat_dot(row,row)
        if not q>0:
            raise ArithmeticError('nonpositive normal equation')
        l.append(row+[sqrt(q)])
    x=[]
    for i in range(n):
        x.append((d[i]-mat_dot(x,l[i][:-1]))/l[i][i])
    for i in reversed(range(n)):
        x[i]=(x[i]-fsum(l[j][i]*x[j] for j in range(i+1,n)))/l[i][i]
    return x


def alpha_bounds(X,boxes):
    """A conservative necessary gain interval for projections, over every column."""
    low=F(0);high=None
    fail=[]
    for j in range(len(X[0])):
        amin=amax=bmin=bmax=0
        for row,delta in zip(X,boxes,strict=True):
            x=row[j]
            a,b,_,_=delta[j]
            amin+=max(a,-b,0)**2
            amax+=max(a*a,b*b)
            bmin+=min(-x*a,-x*b)
            bmax+=max(-x*a,-x*b)
        if amin>0 and bmax<=0:
            fail.append(j)
        if bmax>0:
            low=max(low,F(amin,bmax))
        if bmin>0:
            v=F(amax,bmin)
            high=v if high is None else min(high,v)
    flags=[a for a in (1,6) if fail or low>a or (high is not None and high<a)]
    return dict(lower=float(low),upper=None if high is None else float(high),bad=fail,excluded=flags)


def impossible_pair_limits(edges):
    """Find disjoint 2-edge conflicts with forced nonzero signs at all four corners."""
    used=set()
    pairs=[]
    for i,line in enumerate(edges):
        for j in range(i):
            u,v=edges[i][j],edges[j][i]
            if u is None or v is None:
                continue
            a,b,s,r=u
            c,d,t,q=v
            if a*c>b*d or (a*c==b*d and not s and not t):
                continue
            cells={(r,i),(r,j),(q,i),(q,j)}
            if cells&used:
                continue
            used|=cells
            pairs.append([r,q,i,j])
    return pairs


def magnitudes(v):
    a,b,c,d=v
    if a>=0:
        return v
    if b<=0:
        return -b,-a,d,c
    return 0,max(-a,b),False,(c if -a>b else d if -a<b else c and d)


def contradictions(boxes,limit=8):
    """Dropping whole rows from absolute-value cycles yields a rigorous Hamming lower bound."""
    banned=set()
    n=len(boxes[0])
    paths=[]
    for _ in range(limit):
        arcs=[[None]*n for _ in range(n)]
        for r,row in enumerate(boxes):
            if r not in banned:
                update(arcs,[magnitudes(d) for d in row],r)
        if not paths:
            pairs=impossible_pair_limits(arcs)
        _,proof=solve(arcs)
        if not proof:
            break
        paths.append(proof)
        banned.update(r for r,_,_ in proof['edges'])
    return dict(disjoint_cycles=paths,disjoint_pairs=pairs,lower=max(len(paths),len(pairs)))


def to_int(a):
    rational=[float(x).as_integer_ratio() for x in a]
    scale=max(d for _,d in rational)
    vec=[u*(scale//d) for u,d in rational]
    g=math.gcd(*vec)
    if g<=0:
        raise ArithmeticError('zero direction')
    return [u//g for u in vec]


def derive(A,X):
    """Integers representing the exact projected increments divided by sum(A_i**2)."""
    norm=sum(a*a for a in A)
    assert norm>0
    dots=[-sum(x*a for x,a in zip(col,A,strict=True)) for col in zip(*X,strict=True)]
    return norm,dots


def certify(A,X,boxes):
    norm,dots=derive(A,X)
    missed=ties=total=0
    margin=None
    bound=None
    for i,row in enumerate(boxes):
        for j,(l,u,c,d) in enumerate(row):
            inc=A[i]*dots[j]
            x=inc*ALPHA
            lower=x-l*norm
            upper=u*norm-x
            total+=1
            if lower<0 or upper<0 or lower==0 and c or upper==0 and d:
                missed+=1
                continue
            slack=min(lower,upper)
            ties+=int(not slack)
            if inc and (bound is None or slack*bound<margin*abs(inc)):
                margin,bound=slack,abs(inc)
    return dict(missed=missed,ties=ties,checked=total,
        direction_sha=sha(encode(A)),gain_radius=0 if missed or bound is None else float(F(margin,bound)))


def rounded(v,d):
    # Integer nearest, exact midpoint to even.
    q,r=divmod(v,d)
    return q+int(2*r>d or (2*r==d and q%2))


def compress(A,X,boxes):
    # A scale-free, deterministic finite coding family. Exhaust the width instead of assuming monotonicity.
    peak=max(map(abs,A))
    trials=[]
    for k in range(2,peak.bit_length()+3):
        high=(1<<(k-1))-1
        v=[rounded(a*high,peak) for a in A]
        trial=certify(v,X,boxes)
        trials.append(trial['missed'])
        if not trials[-1]:
            # Emit and independently sign-extend the fixed-width code.
            packed=0
            for u in v:
                packed=(packed<<k)|(u%(1<<k))
            blob=packed.to_bytes((k*len(v)+7)//8,'big')
            raw=int.from_bytes(blob,'big')
            decoded=[]
            for _ in v:
                raw,q=divmod(raw,1<<k)
                decoded.append(q-(1<<k) if q>high else q)
            decoded.reverse()
            assert raw==0 and decoded==v
            return dict(bits=k,bytes=len(blob),misses=trials,code_sha=sha(blob),
                        reproved=certify(decoded,X,boxes)),decoded
    return dict(misses=trials),A


def unit_round(n,d,k):
    # Direct rational-to-float rounding. k=16 for BF16, k=0 for binary32.
    q=abs(n)
    m=lower_code(q//d)>>k
    z=(unit32(m<<k)+unit32((m+1)<<k))*d
    return m+int(2*q>z or (2*q==z and m&1))


def f32(n,d):
    y=unit32(unit_round(n,d,0))
    return -y if n<0 else y


def replay(A,root,j,cols,modes):
    # No NPZ or edited bytes supplied. Decode projected increments directly from A and the original.
    dots=[0]*len(cols)
    before=hashlib.sha256()
    norm=sum(x*x for x in A)
    span=root/f'span-{LAYERS[j]}'
    with span.open('rb') as f:
        for a in A:
            row=f.read(2*W)
            before.update(row)
            for h,c in enumerate(cols):
                dots[h]-=a*value(struct.unpack_from('<H',row,2*c)[0])
        assert not f.read(1) and before.hexdigest()==BEFORE[j]
    out={}
    for mode in modes:
        after=hashlib.sha256()
        with span.open('rb') as f:
            for a in A:
                row=bytearray(f.read(2*W))
                for col,b in zip(cols,dots,strict=True):
                    x=value(struct.unpack_from('<H',row,2*col)[0])
                    n=a*b*ALPHA
                    d=norm
                    if mode=='product32':
                        n,d=f32(n,d),1
                    n+=x*d
                    if mode!='real':
                        n,d=f32(n,d),1
                    code=unit_round(n,d,16)+(32768 if n<0 else 0)
                    assert code&32640!=32640
                    struct.pack_into('<H',row,2*col,code)
                after.update(row)
            assert not f.read(1) and after.hexdigest()==AFTER[j]
        out[mode]=after.hexdigest()
    return out


def validate(A,X,boxes):
    status=certify(A,X,boxes)
    if status['missed'] or status['ties']:
        return status
    for k,t in enumerate(A):
        if t:
            break
    for i in range(len(A)):
        if i!=k:
            other=A.copy()
            other[i]+=1
            new=certify(other,X,boxes)
            if not new['missed']:
                assert A[k]*other[i]!=other[k]*A[i]
                status['nonparallel_sha']=new['direction_sha']
                break
    return status


def equation(a,b,columns):
    norm=mat_dot(a,a)
    return [mat_dot(a,x)+v*norm/ALPHA for x,v in zip(columns,b,strict=True)]


def newton(X,b,lo,hi,steps=15):
    """Projected constrained correction in row coordinates. Acceptance is never numerical."""
    cols=list(zip(*X,strict=True))
    a=[(x+y)*.5 for x,y in zip(lo,hi,strict=True)]
    yield a
    width=[(y-x)*.5 for x,y in zip(lo,hi,strict=True)]
    fixed=set()
    m=len(cols)
    for _ in range(steps):
        r=equation(a,b,cols)
        # Linearize X^T a + b ||a||²/alpha = 0, scale by half widths, freeze active bounds.
        jac=[[0. if i in fixed else width[i]*(x+2.*b[j]*a[i]/ALPHA)
              for i,x in enumerate(col)] for j,col in enumerate(cols)]
        gram=[[mat_dot(jac[i],jac[j]) for j in range(i+1)] for i in range(m)]
        try:
            coeff=cholesky(gram,[-x for x in r])
        except ArithmeticError:
            return
        step=[v*mat_dot(row,coeff) for v,row in zip(width,zip(*jac,strict=True),strict=True)]
        nex=[]
        moved=False
        for i,(p,s) in enumerate(zip(a,step,strict=True)):
            k=p+s
            if k<lo[i]+width[i]*.001:
                fixed.add(i)
                k=lo[i]+width[i]*.001
            if k>hi[i]-width[i]*.001:
                fixed.add(i)
                k=hi[i]-width[i]*.001
            moved|=p!=k
            nex.append(k)
        if not moved:
            break
        a=nex
        yield a


def reconstruct(X,boxes,on_success=None):
    out=dict(necessary=alpha_bounds(X,boxes))
    n=len(X[0])
    columns=None
    for row in boxes:
        signs=list(map(sign,row))
        if all(signs):
            columns=signs
            break
    if not columns:
        return dict(out,verdict='no anchor')
    arcs=[[None]*n for _ in range(n)]
    for i,row in enumerate(boxes):
        s,m=orient(row,columns)
        if s is None:
            return dict(out,verdict='sign conflict')
        if s:
            update(arcs,m,i)
    solution,proof=solve(arcs)
    if not solution:
        return dict(out,verdict='ratio conflict',proof=proof,lower_bound=contradictions(boxes))
    best=None
    for k in (26,34,44,0):
        if k:
            z=1<<k
            reduced=[[(u*(z-1),v*z,False,r) for u,v,op,r in line] for line in arcs]
            weights,_=solve(reduced)
            if not weights:
                continue
        else:
            weights=solution
        b=[s*w for s,w in zip(columns,weights,strict=True)]
        lo=[];hi=[]
        for row in boxes:
            # signed interval for a_i across all columns
            lower=max(F(q[0] if v>0 else q[1])/v for q,v in zip(row,b,strict=True))
            upper=min(F(q[1] if v>0 else q[0])/v for q,v in zip(row,b,strict=True))
            assert lower<=upper
            lo.append(float(lower/SCALE));hi.append(float(upper/SCALE))
        scaled=[[x/SCALE for x in line] for line in X]
        for step,candidate in enumerate(newton(scaled,list(map(float,b)),lo,hi)):
            A=to_int(candidate)
            result=validate(A,X,boxes)
            result.update(step=step,slack_bits=k)
            if step==0:
                result['initial_missed']=result['missed']
                initial=result['missed']
            else:
                result['initial_missed']=initial
            if best is None or (result['missed'],result['ties'])<(best['missed'],best['ties']):
                best=result
            if not best['missed']:
                if on_success:
                    out['encoding']=on_success(A,X,boxes)
                return dict(out,verdict='projector',witness=best)
    return dict(out,verdict='inconclusive',best=best)


def intersection(intervals):
    if any(b is None for b in intervals):
        return None
    lo=max(b[0] for b in intervals)
    hi=min(b[1] for b in intervals)
    p=any(b[2] and b[0]==lo for b in intervals)
    q=any(b[3] and b[1]==hi for b in intervals)
    if lo>hi or (lo==hi and (p or q)):
        return None
    return lo,hi,p,q


def projection(data,mode,cells,on_success=None):
    X=[[value(x) for x,y in line] for line in data]
    modes=MODES if mode=='common' else (mode,)
    boxes=[[intersection([cells.delta(x,y,m) for m in modes]) for x,y in line] for line in data]
    if any(cell is None for line in boxes for cell in line):
        return dict(verdict='empty cell')
    return reconstruct(X,boxes,on_success)


def run(root,reply):
    cells=Cells(Ref)
    cols=metadata(root)
    results={}
    for j,k in enumerate(LAYERS):
        data=list(rows(root,j,cols[j]))
        res={}
        for mode in ('common',)+MODES:
            def success(A,X,boxes):
                code,direction=compress(A,X,boxes)
                code['replay']=replay(direction,root,j,cols[j],MODES if mode=='common' else (mode,))
                code['mask_bits']=(math.comb(W,64)-1).bit_length()
                return code
            res[mode]=projection(data,mode,cells,success)
            print(k,mode,res[mode]['verdict'],res[mode].get('best',{}).get('missed'),flush=True)
            if mode=='common' and res[mode]['verdict']=='projector':
                break
        results[str(k)]=res
    out=dict(layers=results,bases=BEFORE,targets=AFTER,
             files={f:digest(HERE/f) for f in ('tiles.py','geometry.py','release.py','projection.py')})
    data=encode(out)
    reply.write_bytes(zlib.compress(data,9))
    print(json.dumps(dict(result=sha(data),bytes=len(data))))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    run(Path(sys.argv[1]),Path(sys.argv[2]))

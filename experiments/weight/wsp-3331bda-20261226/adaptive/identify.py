"""Nonlinear single-coordinate diagnosis on a damaged E6 dense head.

Only the harness owns the teacher. All successful proposals re-run the exact
forward pass at each calibration precision before any Runtime edit.
"""
import math,struct,operator
from collections import Counter
from kernels import bits,value,MIN,CAP,ERR

SIZE={'w1':4080,'b1':48,'w2':192,'b2':4}
OFFSET={k:sum(list(SIZE.values())[:i]) for i,k in enumerate(SIZE)}
GRID=1<<20
PAD=1.e-12

def dot(u,v):
    return math.fsum(map(operator.mul,u,v))

def evaluate(w,x):
    assert len(w)==4324 and len(x)==85
    a=[dot(w[j*85:j*85+85],x)+w[4080+j] for j in range(48)]
    h=list(map(math.tanh,a))
    z=[dot(w[4128+j*48:4176+j*48],h)+w[4320+j] for j in range(4)]
    return a,h,z

def pick(z,mask):
    b=math.tanh(z[3]*.5)
    scores=(0.,*z[:3],-b,b)
    return max((i for i,m in enumerate(mask) if m),key=scores.__getitem__)

def cast(vec,p):
    fmt='<4'+p
    return struct.unpack(fmt,struct.pack(fmt,*vec))

def bin_edges(v,p):
    ui='<H' if p=='e' else '<I'
    f='<'+p
    assert math.isfinite(v)
    u=struct.unpack(ui,struct.pack(f,abs(v)))[0]
    adj=lambda delta:struct.unpack(f,struct.pack(ui,u+delta))[0]
    below,above=(adj(-1) if u else -adj(1)),adj(1)
    if not math.isfinite(above):
        raise ValueError('saturated observation')
    left,right=(abs(v)+below)/2,(abs(v)+above)/2
    return (-right,-left) if v<0 else (left,right)

def project(t,lo,hi):
    if not t:
        return (-math.inf,math.inf) if lo<=0<=hi else (math.inf,-math.inf)
    return (lo/t,hi/t) if t>0 else (hi/t,lo/t)

def integer_box(ops,features,bounds):
    a,b=-CAP,CAP
    for t,(u,v) in zip(features,bounds,strict=True):
        lower,upper=project(t,u,v)
        if lower>CAP/GRID or upper< -CAP/GRID or lower>upper:
            return
        left=math.ceil(max(-CAP,GRID*lower))
        right=math.floor(min(CAP,GRID*upper))
        pair=ops.meet(a,b,left,right)
        if pair<0:
            return
        low,high=divmod(pair,262144)
        a,b=low-CAP,high-CAP
    for start,end in ((-CAP,-MIN),(MIN,CAP)):
        pair=ops.meet(a,b,start,end)
        if pair>=0:
            low,high=divmod(pair,262144)
            yield low-CAP,high-CAP

def candidates(ops,w,x,cache,observations):
    ids=sorted(set(i for i,p in observations))
    if all(cast(cache[i][2],p)==ref for (i,p),ref in observations.items()):
        return []
    gaps={}
    for i in ids:
        gaps[i]=[]
        for j,z in enumerate(cache[i][2]):
            edges=[bin_edges(v[j],p) for (k,p),v in observations.items() if k==i]
            lo,hi=max(b[0] for b in edges),min(b[1] for b in edges)
            if lo>hi:
                return []
            gaps[i].append((lo-z-PAD,hi-z+PAD))
    possible=[]
    def emit(k,j,vals,bounds):
        for lo,hi in integer_box(ops,vals,bounds):
            possible.append((k,j,lo,hi))
    changed=[j for j in range(4) if any(not gaps[i][j][0]<=0<=gaps[i][j][1] for i in ids)]
    if len(changed)==1:
        j=changed[0]
        bounds=[gaps[i][j] for i in ids]
        for col in range(48):
            emit('w2',48*j+col,(cache[i][1][col] for i in ids),bounds)
        emit('b2',j,[1.]*len(ids),bounds)
    for j in range(48):
        out=[w[4128+48*k+j] for k in range(4)]
        if not any(out):
            continue
        bounds=[]
        for i in ids:
            a,h,_=cache[i]
            interval=[project(c,*g) for c,g in zip(out,gaps[i],strict=True)]
            l,u=max(t[0] for t in interval),min(t[1] for t in interval)
            if l>u:
                break
            hl,hu=h[j]+l-PAD,h[j]+u+PAD
            if hl>=1 or hu<=-1:
                break
            bounds.append((-math.inf if hl<=-1 else math.atanh(hl)-a[j]-PAD,
                           math.inf if hu>=1 else math.atanh(hu)-a[j]+PAD))
        else:
            for col in range(85):
                emit('w1',85*j+col,(x[i][col] for i in ids),bounds)
            emit('b1',j,[1.]*len(ids),bounds)
    return possible

def grid_sample(boxes,n):
    m=min(4096,n)
    index=0
    start=0
    for k,j,a,b in boxes:
        stop=start+b-a+1
        while index<m and (r:=index*(n-1)//(m-1))<stop:
            yield k,j,(a+r-start)/GRID
            index+=1
        start=stop
    assert index==m and start==n

def effect(w,x,row,p):
    k,j,d=p
    a,h,z=row
    if k in ('w1','b1'):
        r=j//85 if k=='w1' else j
        amp=x[j%85] if k=='w1' else 1.
        inc=math.tanh(a[r]+amp*d)-h[r]
        return cast([v+inc*w[4128+i*48+r] for i,v in enumerate(z)],'f')
    u=z.copy()
    if k=='w2':
        u[j//48]+=d*h[j%48]
    else:
        u[j]+=d
    return cast(u,'f')

def plan(ops,w,x,teacher,mode):
    assert len(x)==64 and mode in ('half','same','new','full')
    cache=[evaluate(w,row) for row in x]
    precision='f' if mode=='full' else 'e'
    obs={(i,precision):teacher(i,precision) for i in range(32)}
    log=dict(history=[],count=[])
    while True:
        boxes=candidates(ops,w,x,cache,obs)
        n=sum(b-a+1 for k,j,a,b in boxes)
        log['count'].append(n)
        state=ops.next(n,len(log['history']))
        if state==0 or state==2 and mode in ('half','full'):
            return None,log
        if state==1:
            (k,j,a,b),=boxes
            assert a==b
            loc=OFFSET[k]+j
            new=ops.add(bits(w[loc]),a,n,1)
            if new==ERR:
                log['outside']=True
                return None,log
            assert new==bits(w[loc]+a/GRID)
            q=list(w)
            q[loc]=value(new)
            if any(cast(evaluate(q,x[i])[2],p)!=target for (i,p),target in obs.items()):
                log['mismatch']=True
                return None,log
            return (k,j,a,new),log
        assert state==2 and len(log['history'])<2
        grid=list(grid_sample(boxes,n))
        scores=[]
        for i in range(64 if mode=='new' else 32):
            if (i,'f') not in obs:
                freq=Counter(effect(w,x[i],cache[i],p) for p in grid).values()
                rank=ops.rank(len(grid),max(freq),sum(v*v for v in freq),i)
                assert rank>=0
                scores.append(rank)
        idx=min(scores)%64
        log['history'].append(idx)
        obs[idx,'f']=teacher(idx,'f')

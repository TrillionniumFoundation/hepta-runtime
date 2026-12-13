"""Offline host for WSP16. All native statuses, edits, payoffs and choices checked."""
import ctypes as c
import hashlib,json
from fractions import Fraction
from contextlib import contextmanager
from pathlib import Path
import numpy as np

H,P,C,L,Q=2**24,2**26,2**20,2**14,2**32
MISS=-(2**62)
D=Path(__file__).resolve().parent
I=np.dtype("<i8")
def require(x,what):
    if not x:raise ValueError(what)

def digest(x):return hashlib.sha256(x).hexdigest()
def bind(root):
    manifest=json.loads((root/"build.json").read_text())
    funcs={}
    for name in ["patch","cuts","action","settle","risk","choose16","witness"]:
        row=manifest[name]
        src=D/"code"/f"{name}.hepta"
        path=root/f"libwsp16_{name}.so"
        require(digest(src.read_bytes())==row["source_sha256"] and
                digest(path.read_bytes())==row["artifact_sha256"],"build mismatch")
        fn=getattr(c.CDLL(str(path.resolve())),name)
        fn.argtypes=[c.c_void_p,c.c_uint64]*2
        fn.restype=c.c_uint64
        funcs[name]=fn
    def call(name,x,y,expect=0):
        x=np.ascontiguousarray(x,dtype=I)
        require(y.dtype==I and y.flags.c_contiguous and y.flags.writeable and
                not np.shares_memory(x,y),"disjoint mutable output required")
        ret=funcs[name](x.ctypes.data,x.nbytes,y.ctypes.data,y.nbytes)
        require(ret==expect,f"{name} returned {ret}, expected {expect}")
        return y
    return call

def simplex(x,scale):
    x=np.asarray(x,dtype=float)
    require(x.min()>=0 and np.max(np.abs(x.sum(-1)-1))<1.e-12,"probability law")
    m=x*scale
    q=np.floor(m).astype(I)
    k=(scale-q.sum(-1))[...,None]
    require(np.all((k>=0)&(k<=q.shape[-1])),"normalization")
    # Deterministic largest remainders, lower index breaks ties.
    rank=np.argsort(np.argsort(q-m,kind="stable"),kind="stable")
    return q+(rank<k)

def even(x,scale):
    q,r=np.divmod(x,scale)
    return q+((2*r>scale)|((2*r==scale)&(q%2==1)))

def native_cuts(call,law,h,p):
    n=len(h)
    inp=np.c_[h.reshape(n,14),p]
    res=call("cuts",np.r_[law.ravel(),inp.ravel()],np.empty((n,9),dtype=I))
    raw=even((h*p[:,None]).sum(2),P)
    require(np.array_equal(raw,res[:,:2]),"raw projection")
    def f(a):
        off=h@a[1:]
        c,p=(raw*a[0]+off).T
        cc,pc=(h[:,:,-1]*a[0]+off).T
        cp,pp=(h[:,:,0]*a[0]+off).T
        return np.stack([c,p,p-c,cc,pc-cc,pp,pp-cp],axis=1)
    x,y=map(f,law)
    k=res[:,2:]
    require((np.abs(k)>=1).all()and(np.abs(k)<=L+1).all(),"cut outside")
    # A linear predicate is certified by the lattice endpoints and both sides of its only change.
    for u in [0,L,np.abs(k)-1,np.minimum(np.abs(k),L)]:
        require(np.array_equal((L-u)*x+u*y>0,truth(k,u)),"bad breakpoint")
    return raw,k

def truth(k,u):return np.where(k>0,u>=k,u< -k)
def both_count(t):return int(np.sum(t[:,3]&~t[:,4]&t[:,5]&t[:,6]))

@contextmanager
def preview(call,law,u):
    original=law[0]*L
    words=original.copy()
    header=np.r_[law.ravel(),0,u,8,1601]
    call("patch",header,words)
    try:
        require(np.array_equal(words,(L-u)*law[0]+u*law[1]),"unexpected edit")
        yield words
    finally:
        header[16:18]=[u,0]
        call("patch",header,words)
        require(words.tobytes()==original.tobytes(),"rollback failed")

def follow(signs):
    # WAIT and then Call take tie priority.
    n=len(signs)//4
    ref=np.zeros((n,4,2),I)
    left=np.full(n,2,dtype=I)
    for j in range(4):
        ref[:,j,1]=left
        a=np.where(left,signs[np.arange(j,n*4,4),left-1],0)
        ref[:,j,0]=a
        left-=np.abs(a)
    return ref.reshape(-1,2)

class Panel:
    """No trained weights or live endpoints. Inputs are frozen, precomputed observations."""
    def __init__(self,call,idx,adv,prob,times,pay):
        self.call=call
        self.idx=np.asarray(idx,dtype=I)
        self.adv=np.asarray(adv)
        self.prob=np.asarray(prob)
        self.pay=pay
        self.n=len(times)
        self.ep=self.n//4
        require(4<=self.n<=4092,"panel outside native range")
        dates=times//86400000
        require(self.n%4==0 and
                (dates.reshape(self.ep,4)==dates[::4,None]).all(),"invalid episode dates")
        require((np.diff(idx)>0).all()and idx[0]>=0 and idx[-1]<self.n,"invalid observations")
        self.order=np.argsort(dates[::4],kind="stable")
        self.dates=dates[::4][self.order]
        self.rewards=np.empty((12,self.ep,4,3),I)
        for j in range(12):
            x,cost=pay[:,j//4,:].T
            fee=(0.,.1,.25,.5)[j%4]
            for side,sgn in enumerate((1,-1)):
                r=sgn*x-cost-fee
                ok=np.isfinite(r)
                require(not np.any(np.isinf(r)) and np.max(np.abs(r[ok]),initial=0)<=128,"reward bounds")
                # Convert binary64 inputs as exact rationals and fees as exact decimals.
                fixed=np.full(self.n,MISS,I)
                f=Fraction(str(fee))
                for i in np.flatnonzero(ok):
                    fixed[i]=round((sgn*Fraction(float(x[i]))-Fraction(float(cost[i]))-f)*Q)
                self.rewards[j,:,:,side+1]=fixed.reshape(self.ep,4)
        self.h=np.rint(H*self.adv).astype(I).reshape(-1,2,7)
        self.p=np.repeat(simplex(self.prob,P),2,axis=0)
        self.dayidx=np.r_[0,1+np.flatnonzero(np.diff(self.dates))]
        self.cache={}
        self.base=None
        self.previews=0
        self.policies=0
        self.float_diff=0

    def line(self,law):
        self.law=law
        raw,self.cuts=native_cuts(self.call,law,self.h,self.p)
        self.tape=np.zeros((self.n,2,2,8),I)
        self.tape[self.idx]=np.concatenate([raw[:,:,None],self.h],axis=2).reshape(-1,2,2,8)
        return np.unique(np.r_[0,np.abs(self.cuts.ravel()),L+1])

    def actions(self,words,u):
        predicted=truth(self.cuts,u)
        y=self.call("action",np.r_[words,self.tape.ravel()],np.empty((self.n,2),I))
        signs=np.zeros((self.n,2),I)
        c,p,pc=predicted[:,:3].T
        signs[self.idx]=np.where(c|p,np.where(pc,-1,1),0).reshape(-1,2)
        require(np.array_equal(y,follow(signs)),"policy disagrees with cuts")
        return y[:,0],both_count(predicted)

    def float_actions(self,coef):
        # Independent binary64 reference for the same controller before projection rounding.
        q=coef[0]*self.prob+coef[1:]
        values=(self.adv*q[:,None,None,:]).sum(-1)
        signs=np.zeros((self.n,2),I)
        signs[self.idx]=np.where(values.max(-1)>0,np.where(values[:,:,1]>values[:,:,0],-1,1),0)
        return follow(signs)[:,0]

    def settle(self,act):
        self.rewards[:,:,:,0]=act.reshape(self.ep,4)
        val=np.empty((12,self.ep,4),I)
        chunk=12 if self.ep<=833 else 6
        for k in range(0,12,chunk):
            self.call("settle",self.rewards[k:k+chunk],val[k:k+chunk])
        # NumPy uses Euclidean floor division and rounds both signs without taking absolute values.
        a,c,p=self.rewards.transpose(3,2,0,1)
        r=np.where(a==0,0,np.where(a>0,c,p))
        missing=r==MISS
        cash=np.where(missing,0,r).sum(0)
        lo=hi=0
        for j in reversed(range(4)):
            lo=np.where(missing[j],-4*Q,np.clip(r[j]+even(15*lo,16),-4*Q,4*Q))
            hi=np.where(missing[j],4*Q,np.clip(r[j]+even(15*hi,16),-4*Q,4*Q))
        require(np.array_equal(val,np.stack([cash,missing.sum(0),lo,hi],axis=2)),"NDU discrepancy")
        if self.base is None:self.base=val.copy()
        # Pair the lower bound with the unchanged policy's upper bound on the same episodes.
        metric=np.stack([cash,lo,lo-self.base[:,:,3]],axis=1)[:,:,self.order]
        inp=np.empty((12,3,self.ep,2),I)
        inp[:,:,:,0]=self.dates
        inp[:,:,:,1]=metric
        out=self.call("risk",inp,np.empty((12,3,3),I))
        daily=np.add.reduceat(metric,self.dayidx,axis=2)
        robust=metric.sum(2)-np.maximum(0,np.sort(daily,axis=2)[:,:,-2:]).sum(2)
        require(np.array_equal(metric.sum(2),out[:,:,0]) and np.array_equal(robust,out[:,:,1])
                and np.all(out[:,:,2]==len(self.dayidx)),"day deletion discrepancy")
        counts=missing.sum((0,2))
        ok=(counts==0)&(robust[:,0]>8*self.ep)&(robust[:,1]>8*self.ep)
        return dict(missing=int(counts.sum()),worst=int(counts.max()),complete=int(np.sum(counts==0)),
            robust=int(ok.sum()),gain=int(np.sum(ok&(robust[:,2]>8*self.ep))),
            r_cash=int(robust[:,0].min()),r_ndu=int(robust[:,1].min()),r_gain=int(robust[:,2].min()),
            worst_lo=int(lo.sum(1).min()),worst_hi=int(hi.sum(1).min()),
            hash=digest(act.astype("i1").tobytes()))

    def eval(self,u):
        require(self.base is not None or u==0,"base must precede every candidate")
        with preview(self.call,self.law,u)as words:
            act,reach=self.actions(words,u)
            discrepancy=int(np.count_nonzero(act!=self.float_actions(words/(C*L))))
            key=act.astype("i1").tobytes()
            if key not in self.cache:
                self.cache[key]=self.settle(act)
                self.policies+=1
            self.previews+=1
            self.float_diff+=discrepancy
            return dict(u=int(u),ep=self.ep,observed=len(self.h),reach=reach,
                        call=int(np.sum(act==1)),put=int(np.sum(act==-1)),
                        float_diff=discrepancy,**self.cache[key])

def choose(call,records):
    keys="ep reach observed call put missing r_cash r_ndu r_gain".split()
    x=np.array([[r[k]for k in keys]for r in records],I)
    indices=[]
    for j in range(0,len(x),14000):
        local=call("choose16",x[j:j+14000],np.empty(4,I))
        indices.extend(j+int(v)for v in local[::2] if v>=0)
    # Keep global order for stable ties, including the two winners of one batch.
    indices=sorted(set(indices))or [0]
    out=call("choose16",x[indices],np.empty(4,I))
    for j in (0,2):
        if out[j]>=0:out[j]=indices[out[j]]
    ep,reach,observed,ca,pu,miss,cash,u,d=x.T
    target=(ca>0)&(pu>0)&(10*reach>=9*observed)
    valid=target&(miss==0)&(np.minimum(cash,np.minimum(u,d))>8*ep)
    def winner(mask):
        if not mask.any():return [-1,-(1<<61)]
        v=np.argmax(np.where(mask,u,-(1<<61)))
        return [int(v),int(u[v])]
    require(out.tolist()==winner(valid)+winner(target),"native selection disagrees")
    return out.tolist(),target,valid

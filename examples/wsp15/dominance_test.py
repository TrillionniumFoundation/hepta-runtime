"""Integer upper bounds for the two-sided controller. No execution outcomes used."""
from pathlib import Path
import sys, json, hashlib, ctypes as c
import numpy as np
from fractions import Fraction as F
libdir=Path(sys.argv[1]).resolve()
lib=c.CDLL(str(libdir/'libwsp15_dominance.so'))
fn=lib.dominance
fn.argtypes=[c.c_void_p,c.c_uint64]*2
fn.restype=c.c_uint64
S=1<<28
def call(x):
    x=np.ascontiguousarray(x,dtype='<i8')
    out=np.zeros((len(x),2),dtype='<i8')
    ret=fn(x.ctypes.data,x.nbytes,out.ctypes.data,out.nbytes)
    return ret,out
def run(x):
    parts=[]
    for block in np.array_split(x,(len(x)+2047)//2048):
        ret,y=call(block)
        assert ret==0
        for row,v in zip(block,y):
            # Check interval sums against arbitrary precision reference integers.
            limits=[(int(a)*int(b),int(a)*int(d),int(c)*int(b),int(c)*int(d)) for a,c,b,d in row]
            assert (sum(map(min,limits)),sum(map(max,limits)))==tuple(v)
        parts.append(y)
    return np.vstack(parts)
rng=np.random.default_rng(895215)
x=np.zeros((4100,7,4),dtype='<i8')
p=rng.dirichlet(np.ones(7),size=len(x))*S
x[:,:,0]=np.floor(p);x[:,:,1]=np.ceil(p)
x[:,:,2:]=np.sort(rng.integers(-8*S,8*S+1,(len(x),7,2)),axis=2)
x[0,:,0:2]=[0,S];x[0,:,2:4]=[-8*S,8*S]
assert np.all(run(x)[0]==[-56*S*S,56*S*S])
for j,v in [(0,-1),(1,S+1),(2,-8*S-1),(3,8*S+1)]:
    z=x[:2].copy();z[-1,-1,j]=v
    assert call(z)[0]!=0
assert call(x[:2049])[0]!=0 and call(np.zeros((1,7,4),dtype=np.int64))[0]!=0
print('Verified 4100 affine bounds and 6 rejection paths.')
if len(sys.argv)==2:sys.exit(0)
path=Path(sys.argv[2])
assert hashlib.sha256(path.read_bytes()).hexdigest()=='d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a'
a=np.load(path)
beta=list(map(F,a['beta']));al=F(float(a['alpha']));G=F(15,16)
v=a['V'];m=list(map(F,a['M']))
def bound(q):
    return [int(q*S//1),int(-((-q*S)//1))]
def pack(k,r,cost,sign):
    prob=beta.copy();prob[-1 if sign==1 else 0]+=al
    # Enclose the stored mass including a possible last-place normalization residual.
    residual=abs(1-sum(prob));assert residual<F(1,10**13)
    out=[]
    for x,y in zip(prob,m):
        lo=bound(x-residual)[0];hi=bound(x+residual)[1]
        gain=min(4,max(-4,sign*y-cost-F(1,10)+G*F(v[k,r-1])))-G*F(v[k,r])
        out.append([lo,hi,*bound(gain)])
    return out
meta={}
for panel in ('universal','T','A','W','X','Y','Z'):
    rows=list(zip(a[panel+'_ix'],a[panel+'_cost'])) if panel!='universal' else [(k,0.) for k in range(4)]
    batch=np.asarray([pack(int(i%4),r,F(cost),sg) for i,cost in rows for r in (1,2) for sg in (1,-1)],dtype='<i8')
    y=run(batch).reshape(-1,2,2)
    assert (y[:,0,1]<0).all()
    meta[panel]=dict(states=len(y),call_excluded=int((y[:,0,1]<0).sum()),call_upper_q56=int(y[:,0,1].max()),call_upper=int(y[:,0,1].max())/S**2,put_above_wait=int((y[:,1,0]>0).sum()),put_ambiguous=int(((y[:,1,0]<=0)&(y[:,1,1]>=0)).sum()),max_width=int((y[:,:,1]-y[:,:,0]).max())/S**2)
print(json.dumps(meta,indent=2))
if len(sys.argv)>3:Path(sys.argv[3]).write_text(json.dumps(meta,indent=2)+'\n')

"""Read-only fit inputs, integer HIA sufficient statistics and discrete proposal."""
from pathlib import Path
import ctypes as ct
import numpy as np

P, U, I = ct.c_void_p, ct.c_uint64, ct.c_int64
ELF = ct.CDLL(str(Path(__file__).resolve().parent/'target/locate.so'))
moment,locate=ELF.w20_moment,ELF.w20_locate
moment.restype=locate.restype=ct.c_uint32
moment.argtypes=[P,U]*3+[I]
locate.argtypes=[P,U]*4+[I]

def packet(*args):
    ans=[]
    for i,v in enumerate(args):
        if (v.dtype!=np.dtype('<i8') or not v.flags.c_contiguous or not v.flags.writeable
            or v.nbytes>1<<20 or any(np.shares_memory(v,w) for w in args[:i])):
            raise ValueError('disjoint contiguous little-endian i64 buffers required')
        ans.extend([v.ctypes.data,v.nbytes])
    return ans

def pack(x,q,lim):
    if x.dtype!=np.float64 or not np.isfinite(x).all() or np.max(np.abs(x))*q>lim:
        raise ValueError('nonfinite or out of range')
    return np.ascontiguousarray(np.rint(x*q),dtype='<i8')

def dots(x,z,batch=168):
    if (x.ndim!=2 or x.shape!=(len(z),768) or z.shape!=(len(z),) or
        not 1<=len(z)<=1024 or not 1<=batch<=168):
        raise ValueError('shape')
    g=np.zeros(768,dtype='<i8')
    for start in range(0,len(z),batch):
        end=min(len(z),start+batch)
        if moment(*packet(x[start:end],z[start:end],g),start):
            raise ValueError('invalid stat input')
    if not np.array_equal(g,x.T@z):
        raise ArithmeticError('moment cross-check failed')
    return g

def plan(g,a,t):
    if g.shape!=(768,) or a.shape!=(768,) or type(t)!=int or t not in range(1,12):
        raise ValueError('malformed candidate request')
    tmp=np.empty(1536,dtype='<i8')
    out=np.empty((7,3),dtype='<i8')
    if locate(*packet(g,a,tmp,out),t):
        raise ValueError('invalid state or coordinate scale')
    target=np.where(g<0,t*2048,-t*2048)
    gain=g*(a-target)
    idx=np.argsort(-gain,kind='stable')[:7]
    ix=idx[gain[idx]>0]
    ref=np.zeros_like(out)
    ref[:,0]=-1
    ref[:len(ix)]=np.stack([ix,target[ix],gain[ix]],axis=1)
    if not np.array_equal(ref,out):raise ArithmeticError('unverified proposal')
    return out[out[:,0]>=0]

def encode(H,w,A):
    if (H.ndim!=3 or H.shape[1:]!=(7,768) or not 1<=len(H)<=146 or w.shape!=(768,)
        or A.shape!=(768,) or H.dtype!=np.float64 or w.dtype!=np.float64
        or not np.isfinite(H).all() or not np.isfinite(w).all()):
        raise ValueError('invalid circuit')
    X=(H-H.mean(1,keepdims=True)).reshape(-1,768)
    return pack(X,4096,32768),pack(X@w,4096,32768),pack(A,65536,4096)

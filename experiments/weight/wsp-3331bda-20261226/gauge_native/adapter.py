"""In-memory adapter. No checkpoint reads, mutation of user buffers or external I/O."""
from build import ROOT,API,I,sha,binding,require
from emit import MAXN
from pathlib import Path
from struct import pack
from dataclasses import dataclass
import ctypes as C
import json,oracle

W=C.c_uint32
P=C.POINTER(W)
SZ=C.c_size_t
RECORD=9
ERRORS={-1:'layout',-2:'nonfinite',-3:'energy',-4:'zero',-5:'choice',-6:'inexact',
        -7:'readback',-8:'canonical',-9:'veto',-10:'partial',-11:'restoration'}


class Rejected(ValueError):
    def __init__(self,rc,rollback):
        self.code=rc
        self.rollback=rollback
        self.reason=ERRORS[rc]
        super().__init__(self.reason)


@dataclass(frozen=True)
class Result:
    a:bytes
    b:bytes
    k:tuple
    receipt:dict


def matrix(raw):
    v=memoryview(raw)
    require(v.c_contiguous,'C contiguous arrays required')
    if v.itemsize==1 and v.ndim==1:
        return v.tobytes(),None
    require(v.ndim in (1,2) and v.itemsize==4 and
            v.format in ('f','I','<f','<I','=f','=I','@f','@I'),'FP32 or uint32 only')
    return v.tobytes(),v.shape if v.ndim==2 else None


def layout(a,b,rank,transpose):
    require(type(rank) is int and 1<=rank<=65536 and type(transpose) is bool,'rank or layout')
    aa,sa=matrix(a)
    bb,sb=matrix(b)
    n,m=len(aa)//(4*rank),len(bb)//(4*rank)
    require(1<=n<=MAXN and 1<=m<=MAXN and len(aa)==4*rank*n and len(bb)==4*rank*m,'lengths')
    require(sa is None or tuple(sa)==(rank,n),'A shape')
    require(sb is None or tuple(sb)==((rank,m) if transpose else (m,rank)),'B shape')
    return aa,bb,n,m


def bind(a,b,r,t):
    return sha(b'gn-1'+pack('<QQQ?',r,len(a),len(b),t)+a+b)


def verify(a,b,rank,result,*,b_transposed=False):
    """Full independent bit-for-bit check. Caller supplies the trusted origin."""
    x,y,n,m=layout(a,b,rank,b_transposed)
    rec=result.receipt
    require(rec['base']==bind(x,y,rank,b_transposed) and
            rec['candidate']==bind(result.a,result.b,rank,b_transposed),'buffer mismatch')
    require(rec['shape']==[rank,n,m] and rec['transposed']==b_transposed,'layout mismatch')
    ca,cb,k=oracle.batch(x,y,rank,b_transposed)
    require(ca==result.a and cb==result.b and tuple(k)==result.k,'incorrect result')
    require(rec['restored']==rec['base'] and rec['words']==rank*(n+m),'restoration mismatch')
    return True


class Gauge:
    def __init__(self,folder=ROOT):
        folder=Path(folder).resolve()
        record=json.loads((folder/'hia.json').read_bytes())
        require(record['program']!='translated-only','not a native build')
        self._start(folder,folder/'gauge.so',record,'hia-native')

    def _start(self,folder,lib,meta,mode):
        require(all(meta[k]==v for k,v in binding().items()),'source digest')
        require(sha(lib.read_bytes())==meta['binary'],'binary digest')
        loop=folder/'loop.so'
        info=json.loads((folder/'loop.json').read_bytes())
        require(info['binary']==sha(loop.read_bytes()) and info['source']==sha((ROOT/'loop.c').read_bytes())
                and info['build']==meta['build'],'loop digest')
        self.api=API(C.CDLL(str(lib)))
        self.fn=C.CDLL(str(loop)).gn_batch
        self.fn.argtypes=[C.POINTER(API),P,SZ,P,SZ,P,SZ,C.POINTER(I),SZ,SZ,SZ,SZ,C.c_int,C.c_int]
        self.fn.restype=C.c_int
        self.mode=mode
        self.meta=meta
        self.shim=info

    def balance(self,a,b,rank,*,b_transposed=False,check=True):
        """A[rank,n], B[m,rank] or transposed B[rank,m]. All words little endian."""
        require(type(check) is bool,'check flag')
        x,y,n,m=layout(a,b,rank,b_transposed)
        out=self._run(x,y,rank,n,m,b_transposed,0)
        if check:
            verify(x,y,rank,out,b_transposed=b_transposed)
        return out

    def restore(self,a,b,rank,result,*,b_transposed=False):
        """Verify supplied candidate, repeat native inverse readback, return original bytes."""
        x,y,n,m=layout(a,b,rank,b_transposed)
        verify(x,y,rank,result,b_transposed=b_transposed)
        fresh,old=self._run(x,y,rank,n,m,b_transposed,0,return_undo=True)
        require(fresh.a==result.a and fresh.b==result.b and fresh.k==result.k,'candidate drift')
        return old[:len(x)],old[len(x):]

    def _run(self,a,b,r,n,m,t,fault,return_undo=False):
        raw=a+b
        count=r*(n+m)
        require(count*4==len(raw) and len(a)==4*r*n,'byte count')
        arr=W*count
        src=arr.from_buffer_copy(raw)
        dest=arr()
        undo=arr()
        trace=(I*(r*RECORD))()
        rc=self.fn(C.byref(self.api),src,count,dest,count,undo,count,trace,len(trace),r,n,m,t,fault)
        require(bytes(src)==raw,'immutable source guard')
        if rc:
            require(rc in ERRORS,'unknown code')
            if rc!=-1:
                require(bytes(dest)==bytes(undo)==raw and not any(trace),'uncertain rollback')
            raise Rejected(rc,rc!=-1)
        require(not fault and bytes(undo)==raw,'invalid success')
        rows=[trace[i:i+RECORD] for i in range(0,len(trace),RECORD)]
        for k,hi,lo,order,w,read,restored,canonical,done in rows:
            require(-144<=k<=144 and 0<=hi<289 and 0<=lo<289 and order in (-1,0,1),'decision metadata')
            require(w==read==restored==n+m and canonical==0 and done==1,'partial trace')
        candidate=bytes(dest)
        x,y=candidate[:len(a)],candidate[len(a):]
        k=tuple(z[0] for z in rows)
        origin=bind(a,b,r,t)
        audit=dict(base=origin,candidate=bind(x,y,r,t),restored=origin,words=count,shape=[r,n,m],
                   transposed=t,trace=sha(bytes(trace)),mode=self.mode,program=self.meta['program'])
        result=Result(x,y,k,audit)
        return (result,bytes(undo)) if return_undo else result

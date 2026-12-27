"""Signed integer and rational checks. No native recurrence helper is called."""
from pathlib import Path
from fractions import Fraction as F
from itertools import chain
from tempfile import TemporaryDirectory
import ctypes as C
import subprocess

Q=2**32
LO=-2**63
HI=2**63-1
S=C.c_size_t
L=C.c_int64
A=C.POINTER(L)
ROOT=Path(__file__).resolve().parent


class Wide:
    def __init__(self):
        with TemporaryDirectory(dir=ROOT) as tmp:
            target=Path(tmp)/'compare.so'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                            str(ROOT/'wide.c'),'-o',str(target)],check=True)
            self.lib=C.CDLL(str(target))
        self.lib.wide_products.argtypes=[S,A,A,C.POINTER(C.c_uint8)]
        self.lib.wide_products.restype=None
        self.lib.wide_recur.argtypes=[S,A,L,L,L,A,A,C.POINTER(C.c_int8)]
        self.lib.wide_recur.restype=C.c_int

    def products(self,pairs):
        n=len(pairs)
        data=(L*(n*2))(*chain.from_iterable(pairs))
        result=(L*n)()
        flags=(C.c_uint8*n)()
        self.lib.wide_products(n,data,result,flags)
        return [v if keep else None for v,keep in zip(result,flags)]

    def path(self,path):
        events,t,lo,hi=path
        n=len(events)
        data=(L*(n*2))(*chain.from_iterable(events))
        v=(L*(n+1))()
        c=(L*n)()
        directions=(C.c_int8*n)()
        status=self.lib.wide_recur(n,data,t,lo,hi,v,c,directions)
        return status,list(v),list(c),list(directions)


def product(a,b):
    raw=round(F(a*b,Q))
    return raw if LO<=raw<=HI else None


def values(path):
    events,t,lo,hi=path
    v=[t]
    c=[]
    directions=[]
    residuals=[]
    shifts=[]
    for x,d in reversed(events):
        k=round(F(d*v[-1],Q))
        z=x+k
        out=min(hi,max(lo,z))
        directions.append(int(z>hi)-int(z<lo))
        shifts.append(out-z)
        residuals.append(Q*k-d*v[-1])
        v.append(out)
        c.append(k)
    return dict(values=v[::-1],root=v[-1],projection_count=sum(abs(j) for j in directions),
                continuations=c[::-1],projections=directions[::-1],
                adjustments=shifts[::-1],rounding_residuals=residuals[::-1])


def decomposition(before,after,reference):
    a,b=values(before),values(after)
    factors={'terminal':F(after[1]-before[1]),'discount':F(),'rounding':F(),
             'projection':F(),'instant':F()}
    for i in reversed(range(len(before[0]))):
        p,d=before[0][i]
        q,e=after[0][i]
        ref=d if reference=='before' else e
        for name in factors:
            factors[name]*=F(ref,Q)
        left,right=a['values'][i+1],b['values'][i+1]
        factors['discount']+=F(e*right-d*left-ref*(right-left),Q)
        factors['projection']+=b['adjustments'][i]-a['adjustments'][i]
        factors['rounding']+=F(b['rounding_residuals'][i]-a['rounding_residuals'][i],Q)
        factors['instant']+=q-p
    return factors

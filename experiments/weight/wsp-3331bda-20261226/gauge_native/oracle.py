"""Independent arithmetic. Binary32 -> binary64 is exact, including subnormals."""
from struct import Struct
from math import isfinite,ldexp
from array import array
import sys

WORD=Struct('<I')
VALUE=Struct('<f')
if sys.byteorder!='little' or array('I').itemsize!=4:
    raise RuntimeError('little-endian uint32 platform required')


def real(w):
    return VALUE.unpack(WORD.pack(w))[0]


def units(w):
    z=real(w)
    if not isfinite(z):
        raise ValueError('nonfinite')
    p,q=z.as_integer_ratio()
    # Exact binary32 is always an integer multiple of 2^-149.
    return (p<<149)//q


def shifted(w,k):
    x=real(w)
    if not isfinite(x):
        raise ValueError('nonfinite')
    y=ldexp(x,k)
    try:
        raw=VALUE.pack(y)
    except OverflowError as exc:
        raise ValueError('inexact') from exc
    if VALUE.unpack(raw)[0]!=y:
        raise ValueError('inexact')
    return WORD.unpack(raw)[0]


def energy(q):
    return sum(units(w)**2 for w in q)


def optimum(u,v):
    x,y=energy(u),energy(v)
    if not x or not y:
        raise ValueError('zero')
    # A deliberately wider exhaustive minimization than the HIA search.
    return min(range(-160,161),key=lambda t:(x<<(320+2*t))+(y<<(320-2*t)))


def batch(a,b,rank,transpose=False):
    aa=array('I',a)
    bb=array('I',b)
    n,m=len(aa)//rank,len(bb)//rank
    if min(n,m)<1 or n*rank!=len(aa) or m*rank!=len(bb):
        raise ValueError('layout')
    ka=[]
    for i in range(rank):
        sx=slice(i*n,(i+1)*n)
        sy=slice(i*m,(i+1)*m) if transpose else slice(i,None,rank)
        k=optimum(aa[sx],bb[sy])
        ka.append(k)
        aa[sx]=array('I',(shifted(w,k) for w in aa[sx]))
        bb[sy]=array('I',(shifted(w,-k) for w in bb[sy]))
    return aa.tobytes(),bb.tobytes(),ka

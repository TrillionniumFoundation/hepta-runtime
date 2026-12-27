"""Single-file C ABI loader, host scheduler and optional rational verifier."""
import ctypes
from fractions import Fraction as F
from hashlib import sha256
import json
from math import isqrt,lcm
from operator import index
import os
from pathlib import Path
import struct
import sys

C=7
D=1<<24
N=32
L=N*D
Q=1<<27
G=1<<23
S=1<<22
K=1<<8
BAD=-(1<<60)
UNIT0=D*Q*K
UNIT1=L*Q
ROOT2=isqrt(7*Q*Q)+1
TRAIN=isqrt(7*(20*Q//D)**2)+1
MAX_RADIUS=2*L
MAX_EPS=1<<43
I=range(7)
SIGNS=(-1,1)
EXPORTS=dict(cg_edge=3,cg_box=16,cg_radius=4,cg_center=16,cg_scale=5,cg_winner=15)
HIA_SHA='ceee100df36221ad86ae42300e90dc35e7d504512fb0f16ae5ff61a4f2268e5b'

def check(ok,msg):
    if not ok:
        raise ValueError(msg)

def integer(v):
    if type(v)!=int or v==BAD:
        raise ArithmeticError('integer kernel rejected its domain')
    return v

def load_kernel(path):
    """The caller selects a trusted shared library compiled from guard.hia."""
    lib=ctypes.CDLL(str(Path(path).resolve(strict=True)))
    for symbol,n in EXPORTS.items():
        fn=getattr(lib,symbol)
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
        setattr(lib,symbol[3:],fn)
    return lib

def compile_kernel(folder):
    """Compile only the pinned HIA file. The target directory must be private."""
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    source=Path(__file__).with_name('guard.hia').read_bytes()
    check(sha256(source).hexdigest()==HIA_SHA,'HIA source')
    program=assemble_program(source)
    lib=Path(folder)/'guard.so'
    check(not lib.exists(),'use a fresh build folder')
    compile_program_machine(emit_program_machine(program),program=program,output=lib,
                            linker='ld',timeout_seconds=90)
    return load_kernel(lib),dict(source=HIA_SHA,program=program.sha256,binary=sha256(lib.read_bytes()).hexdigest())

def pack(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def ratios(row):
    """Exact binary inputs, interpreted as nonnegative weights. No float sums."""
    if isinstance(row,(bytes,bytearray,memoryview)):
        buf=memoryview(row).cast('B')
        check(buf.nbytes in (28,56),'expected 7 little-endian FP32 or FP64 words')
        row=struct.unpack('<7f' if buf.nbytes==28 else '<7d',buf)
    check(len(row)==7,'seven entries')
    pairs=[]
    for v in row:
        if type(v)==bool:
            raise ValueError('boolean weight')
        if isinstance(v,(int,F)):
            p,q=v.numerator,v.denominator
        elif hasattr(v,'as_integer_ratio'):
            try:
                p,q=map(index,v.as_integer_ratio())
            except (OverflowError,ValueError) as e:
                raise ValueError('nonfinite weight') from e
        else:
            p,q=index(v),1
        check(p>=0 and q>0,'negative weight')
        pairs.append((p,q))
    d=lcm(*(b for a,b in pairs))
    nums=tuple(a*(d//b) for a,b in pairs)
    check(sum(nums)>0,'zero mass')
    return nums,sum(nums)

def encode(weights,den,k):
    qr=[divmod(x*k,den) for x in weights]
    out=[x for x,r in qr]
    for i in sorted(I,key=lambda j:(-qr[j][1],j))[:k-sum(out)]:
        out[i]+=1
    differences=[weights[j]*k-den*out[j] for j in I]
    check(sum(differences)==0 and max(map(abs,differences))<den,'normalization')
    return out,differences

def ceil_sqrt(num,den=1):
    u=isqrt(num)//den
    return u+int((u*den)**2<num)

def vector(v,lo,hi):
    check(len(v)==7 and all(type(x)==int and lo<=x<=hi for x in v),'numeric vector')
    return tuple(v)

def matrix(m,lo,hi):
    check(len(m)==7,'matrix')
    return tuple(vector(v,lo,hi) for v in m)

def nearest(x,d):
    return (1 if x>=0 else -1)*((abs(x)+d//2)//d)

def derived(g,plan):
    """Verify redundant plan fields before crossing the scalar ABI."""
    check(sum(g.count)==39 and sum(g.px)==L,'counts')
    check(g.extra in (0,648) and type(g.extra)==int,'training quantization')
    err=4*max(g.norms)+1+g.extra
    check(err==plan['err'] and err<=16385 and plan['grid_err']==err-g.extra,'direction budget')
    centered=[[7*v-sum(row) for v in row] for row in g.m]
    off=[sum(g.px[i]*centered[i][j] for i in I) for j in I]
    direction=[[nearest(L*centered[i][j]-off[j],7*L) for j in I] for i in I]
    check(direction==[list(r) for r in matrix(plan['d'],-6*Q,6*Q)],'direction')
    scale=[S]*3
    for row in direction:
        for j,h in enumerate(row):
            for mode in range(3):
                den=max(1,-312*(h+(err if mode==1 else -err)))
                num=7*S*Q*g.count[j]-(312*S*(Q//G) if mode==2 else 0)
                scale[mode]=min(scale[mode],(num+(den-1 if mode==1 else 0))//den)
    check(all(type(v)==int for v in plan['s']) and scale==list(plan['s']),'scale')
    g.lo,g.hi,used=scale
    check(0<=used<=g.lo<=g.hi<=S,'interval')
    den=39*S*(Q//G)
    for i,row in enumerate(direction):
        raw=[g.count[j]*S*Q+39*used*row[j] for j in I]
        v=[x//den for x in raw]
        check(0<=G-sum(v)<=7 and min(raw)>=0,'rounding')
        for j in sorted(I,key=lambda j:(-(raw[j]%den),j))[:G-sum(v)]:
            v[j]+=1
        check(tuple(v)==g.q[i] and sum(v)==G and
              all(312*v[j]>=g.count[j]*G for j in I),'stored table')
        for j,h in enumerate(row):
            check(g.b[i][j]==Q//G+err+(abs(h)*(g.hi-used)+S-1)//S,'vertex bound')
    check(type(plan['limit'])==int and max(map(max,g.b))==plan['limit'],'budget')

def columns(m):
    return tuple(zip(*m,strict=True))

class Gate:
    """One plan, many inference rows. Absent records the plan must be trusted."""
    def __init__(self,ops,plan,records=None):
        self.ops=ops
        self.q=matrix(plan['q'],1,G-1)
        self.b=matrix(plan['bound'],0,Q//512)
        self.px=vector(plan['px'],0,L)
        self.count=vector(plan['count'],1,33)
        self.m=matrix(plan['M'],-3*Q,3*Q)
        self.norms=vector(plan['norms'],0,4096)
        self.extra=plan['input_extra']
        derived(self,plan)
        self.mcols=columns(self.m)
        self.edges=tuple(tuple(tuple(integer(ops.edge(self.q[i][j],self.b[i][j],side))
                               for i in I) for j in I) for side in SIGNS)
        self.truth=None if records is None else certify(self,plan,records)

    def _finish(self,intervals,scale):
        lo,hi=intervals
        j=integer(self.ops.winner(*lo,*hi,scale))
        check(-1<=j<7,'invalid output')
        return j,tuple(lo),tuple(hi),scale

    def _first(self,raw,total):
        n,d=encode(raw,total,D)
        tv=(K*sum(max(0,v) for v in d)+total-1)//total
        intervals=[[integer(self.ops.box(*n,*edge,tv,side)) for edge in mat]
                   for side,mat in zip(SIGNS,self.edges,strict=True)]
        return self._finish(intervals,UNIT0)

    def _second(self,raw,total):
        code,d=encode(raw,total,L)
        x=[code[i]-self.px[i] for i in I]
        r=ceil_sqrt(sum(v*v for v in x))
        e=ceil_sqrt(Q*Q*sum(v*v for v in d),total)
        eps=[integer(self.ops.radius(r,n,int(bool(self.extra)),e)) for n in self.norms]
        intervals=[]
        for side in SIGNS:
            values=[]
            for j,col in enumerate(self.mcols):
                z=integer(self.ops.center(*x,*col,eps[j],side))
                values.append(integer(self.ops.scale(z,self.count[j],self.lo,self.hi,side)))
            intervals.append(values)
        return self._finish(intervals,UNIT1)

    def fast(self,row):
        return self._first(*ratios(row))[0]

    def intervals(self,row):
        """Return both (label, lower[7], upper[7], denominator) bundles for audit."""
        inputs=ratios(row)
        return self._first(*inputs),self._second(*inputs)

    def exact(self,row):
        check(self.truth is not None,'exact fallback requires training records')
        a,total=ratios(row)
        return tuple(sum(a[i]*self.truth[i][j] for i in I)/total for j in I)

    def decide(self,row):
        a,total=ratios(row)
        for name,call in (('column',self._first),('moment',self._second)):
            j,lo,hi,d=call(a,total)
            if j>=0:
                return dict(label=j,stage=name,strict=True)
        if self.truth is None:
            return dict(label=-1,stage='reject',strict=False)
        s=tuple(sum(a[i]*self.truth[i][j] for i in I) for j in I)
        j=max(I,key=s.__getitem__)
        return dict(label=j,stage='exact',strict=s.count(s[j])==1)

def equations(rows,labels):
    mu=[sum(r[j] for r in rows)/N for j in I]
    x=[[r[j]-mu[j] for j in I] for r in rows]
    a=[[sum(r[i]*r[j] for r in x)/N+F(i==j,16) for j in I] for i in I]
    b=[[sum(x[k][i]*int(labels[k]==j) for k in range(N))/N for j in I] for i in I]
    return mu,a,b

def ideal(rows,labels):
    mu,a,b=equations(rows,labels)
    # Eliminate without pivot swaps. A is positive definite.
    v=[r+t for r,t in zip(a,b,strict=True)]
    for k in I:
        check(v[k][k]>0,'unusable pivot')
        line=[u/v[k][k] for u in v[k]]
        for i in I:
            if i!=k:
                v[i]=[u-v[i][k]*t for u,t in zip(v[i],line,strict=True)]
        v[k]=line
    m=[line[7:] for line in v]
    check(all(sum(t)==0 for t in m+list(columns(m))),'exact centering')
    pi=[F(labels.count(j)+1,39) for j in I]
    off=[sum(mu[i]*m[i][j] for i in I) for j in I]
    h=[[r[j]-off[j] for j in I] for r in m]
    s=min([F(1)]+[-7*pi[j]/(8*r[j]) for r in h for j in I if r[j]<0])
    return s,tuple(tuple(pi[j]+s*r[j] for j in I) for r in h)

def certify(g,plan,records):
    """Verify both proof premises against independent original training records."""
    records=list(records)
    check(len(records)==N,'training count')
    rows=[]
    labels=[]
    coded=[]
    outside=False
    for row,y in records:
        check(type(y)==int and 0<=y<7,'training label')
        raw,total=ratios(row)
        n,e=encode(raw,total,D)
        outside|=any(e)
        rows.append([F(v,total) for v in raw])
        coded.append((n,y))
        labels.append(y)
    check(sha256(pack(coded)).hexdigest()==plan['examples'],'training rows')
    check(tuple(labels.count(j)+1 for j in I)==g.count and outside==bool(g.extra),'training summary')
    mu,a,b=equations([[F(n,D) for n in x] for x,y in coded],labels)
    check(tuple(z*L for z in mu)==g.px,'training mean')
    for j in I:
        res=[abs(sum(a[i][k]*g.m[k][j] for k in I)-Q*b[i][j])*16 for i in I]
        check(sum(-(-v.numerator//v.denominator) for v in res)==g.norms[j],'grid residual')
    s,t=ideal(rows,labels)
    check(g.lo<=S*s<=g.hi,'exact scale')
    check(all(Q*abs(t[i][j]-F(g.q[i][j],G))<=g.b[i][j] for i in I for j in I),
          'exact enclosure')
    return t

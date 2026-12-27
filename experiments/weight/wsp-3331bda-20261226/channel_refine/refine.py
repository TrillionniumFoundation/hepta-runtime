"""Third integer gate. Training-side refinement and host scheduling only."""
import ctypes
from hashlib import sha256
from math import isqrt
from operator import index
import os
from pathlib import Path
import sys
sys.path.append(str(Path(__file__).resolve().parents[1]/'channel_guard'))
import guard

I=range(7)
N=32
P=1<<136
L=N*P
R=L*L
B=1<<28
D=B**4
U=B*B
BAD=-(1<<60)
KERNEL_SHA='8fc07c41edc2b23eee66ab3061c78d77ef6826c52d0a70007e48bc6d8eb7aac7'
ABI={'rf_dot':15,'rf_carry':1,'rf_digit':1,'rf_pack':2,'rf_best':14,'rf_prove':6}
check=guard.check
integer=guard.integer

def load_kernel(path):
    ops=ctypes.CDLL(str(Path(path).resolve(strict=True)))
    for key,n in ABI.items():
        f=getattr(ops,key)
        f.argtypes=[ctypes.c_int64]*n
        f.restype=ctypes.c_int64
        setattr(ops,key[3:],f)
    return ops

def compile_kernel(folder):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    raw=Path(__file__).with_name('refine.hia').read_bytes()
    check(sha256(raw).hexdigest()==KERNEL_SHA,'unexpected refinement source')
    p=assemble_program(raw)
    lib=Path(folder)/'tier.so'
    check(not lib.exists(),'fresh build directory required')
    compile_program_machine(emit_program_machine(p),program=p,output=lib,
                            linker='ld',timeout_seconds=90)
    return load_kernel(lib),dict(source=KERNEL_SHA,program=p.sha256,binary=sha256(lib.read_bytes()).hexdigest())

def table(fn):
    return [[fn(i,j) for j in I] for i in I]

def product(a,b):
    return table(lambda i,j:sum(a[i][k]*b[k][j] for k in I))

def plus(a,b):
    return table(lambda i,j:a[i][j]+b[i][j])

def scale(a,factor,den):
    return table(lambda i,j:guard.nearest(factor*a[i][j],den))

def residual(a,b,z):
    u=product(a,z)
    return table(lambda i,j:b[i][j]*P-u[i][j])

def moments(plan,records):
    records=list(records)
    check(len(records)==N,'32 training examples')
    x=[]
    labels=[]
    outside=False
    coded=[]
    for row,y in records:
        y=index(y)
        check(0<=y<7,'label')
        n,d=guard.ratios(row)
        v,e=guard.encode(n,d,P)
        outside|=any(e)
        x.append(v)
        labels.append(y)
        coded.append((guard.encode(n,d,guard.D)[0],y))
    count=tuple(labels.count(j)+1 for j in I)
    check(guard.sha256(guard.pack(coded)).hexdigest()==plan['examples'] and
          count==guard.vector(plan['count'],1,33),'grid provenance')
    sx=[sum(row[i] for row in x) for i in I]
    a=table(lambda i,j:N*sum(row[i]*row[j] for row in x)-sx[i]*sx[j]+int(i==j)*R//16)
    b=table(lambda i,j:P*(N*sum(x[k][i] for k in range(N) if labels[k]==j)-sx[i]*(count[j]-1)))
    check(sum(sx)==L and all(sum(row)==R//16 for row in a) and
          all(sum(row)==0 for row in b),'moments')
    return a,b,sx,count,outside

def refine(a,b,warm):
    z=scale(warm,P//guard.Q,1)
    initial=residual(a,b,z)
    corr=scale(initial,3,R)
    power=table(lambda i,j:P*int(i==j)-guard.nearest(3*a[i][j]*P,R))
    for k in range(9):
        corr=plus(corr,scale(product(power,corr),1,P))
        if k<8:
            power=scale(product(power,power),1,P)
    z=plus(z,corr)
    r=residual(a,b,z)
    def radius(v):
        return tuple(guard.ceil_sqrt(256*sum(v[i][j]**2 for i in I),R) for j in I)
    return z,radius(r),radius(initial)

def enclosure(z,norm,sx,count,offgrid):
    # A posteriori column error and shift of the exact original sample means.
    e=[guard.ceil_sqrt(2*(v+int(offgrid)*guard.ceil_sqrt(2800))**2)
       +int(offgrid)*guard.ceil_sqrt(28)+1 for v in norm]
    mu=[sum(sx[i]*z[i][j] for i in I) for j in I]
    h=table(lambda i,j:guard.nearest(L*z[i][j]-mu[j],L))
    def cap(high):
        s=P
        for row in h:
            for j in I:
                low=row[j]+(e[j] if high else -e[j])
                if low>=0:
                    continue
                den=-312*low
                num=7*P*P*count[j]
                s=min(s,(num+(den-1 if high else 0))//den)
        return s
    slo,shi=cap(False),cap(True)
    check(0<=slo<=shi<=P,'scale order')
    den=39*P*P
    def entry(i,j,high):
        direction=h[i][j]+(e[j] if high else -e[j])
        s=shi if (direction>=0)==high else slo
        value=(count[j]*P*P+39*s*direction)*D
        q=(value+(den-1 if high else 0))//den
        return max(0,min(q,D))
    lo,hi=[table(lambda i,j:entry(i,j,high)) for high in (False,True)]
    check(all(lo[i][j]<=hi[i][j] for i in I for j in I),'enclosure')
    return lo,hi,(slo,shi),e

def digits(values):
    check(len(values)==7 and all(type(v)==int and 0<=v<=D for v in values),'digit range')
    return tuple(tuple((v//B**k)%B if k<3 else v//B**k for v in values) for k in range(4))

def dot(ops,x,y):
    carry=0
    top=[]
    for k in range(7):
        for a in range(max(0,k-3),min(3,k)+1):
            carry=integer(ops.dot(carry,*x[a],*y[k-a]))
        if k>=4:
            top.append(integer(ops.digit(carry)))
        carry=integer(ops.carry(carry))
    return integer(ops.pack(carry,top[2])),integer(ops.pack(top[1],top[0]))

class Tier3:
    def __init__(self,ops,plan,records):
        self.ops=ops
        a,b,sx,count,offgrid=moments(plan,records)
        z,norm,initial=refine(a,b,guard.matrix(plan['M'],-3*guard.Q,3*guard.Q))
        check(max(norm)<1<<22,'residual too large')
        lo,hi,scales,e=enclosure(z,norm,sx,count,offgrid)
        self.lo,self.hi=lo,hi
        self.scales=scales
        self.enclosures=tuple(tuple(digits(col) for col in zip(*mat)) for mat in (lo,hi))
        self.audit=dict(input_rounded=offgrid,initial_units=max(initial),residual_units=max(norm),
                        direction_units=max(e),scale_units=scales[1]-scales[0],
                        vertex_units=max(h-l for v,w in zip(lo,hi) for l,h in zip(v,w)))

    def _decide(self,row,full):
        n,den=guard.ratios(row)
        x,rems=guard.encode(n,den,D)
        t=(sum(max(0,v) for v in rems)+den-1)//den
        u=digits(x)
        lower=[dot(self.ops,u,coeff) for coeff in self.enclosures[0]]
        j=integer(self.ops.best(*(v for p in lower for v in p)))
        check(0<=j<7,'index')
        upper=[dot(self.ops,u,coeff) if full or k!=j else (0,0)
               for k,coeff in enumerate(self.enclosures[1])]
        others=[(0,0) if k==j else upper[k] for k in I]
        k=integer(self.ops.best(*(v for p in others for v in p)))
        check(k!=j and 0<=k<7,'rival')
        z=integer(self.ops.prove(j,*lower[j],*upper[k],t))
        check(z in (-1,j),'decision')
        if not full:
            return z
        lo=[max(0,a*U+b-t) for a,b in lower]
        hi=[min(D,a*U+b+t+1) for a,b in upper]
        return z,lo,hi,D

    def fast(self,row):
        return self._decide(row,False)

    def intervals(self,row):
        return self._decide(row,True)

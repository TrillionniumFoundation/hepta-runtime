"""Seven-class mixture planner for separate quadratic and logarithmic loss budgets."""
import ctypes as ct
from dataclasses import dataclass,field
from fractions import Fraction as F
import json,math,operator,platform,struct,sys
from pathlib import Path
from importlib.util import spec_from_file_location,module_from_spec
HERE=Path(__file__).resolve().parent
spec=spec_from_file_location('_mixture_build',HERE/'build.py')
build=module_from_spec(spec)
spec.loader.exec_module(build)
I,sha,require=build.I,build.sha,build.require
D=1<<20
U=1<<40
C=7


def integer(z):
    require(not isinstance(z,bool),'integer required')
    return operator.index(z)


def dose(k):
    k=integer(k)
    require(0<=k<=D,'dose')
    return k


def normalized(row):
    def value(v):
        require(not isinstance(v,(str,bytes,bool)),'numeric mass required')
        if hasattr(v,'as_integer_ratio'):
            a,b=v.as_integer_ratio()
            return F(int(a),int(b))
        return F(v)
    data=tuple(value(v) for v in row)
    require(len(data)==C and min(data)>0,'seven positive masses required')
    total=sum(data)
    return tuple(v/total for v in data)


def ceildiv(a,b):
    return -((-a)//b)


def limits(room,minimum):
    if room is not None:
        room=integer(room)
        require(room>=0,'negative Brier room')
    minimum=1 if minimum is None else integer(minimum)
    require(0<=minimum<=U,'invalid ratio floor')
    return room,max(1,minimum)


@dataclass(frozen=True,slots=True,init=False)
class Direction:
    p:tuple
    q:tuple
    _polynomial:tuple=field(repr=False)
    _labels:tuple=field(repr=False)

    def __init__(self,base,proposed):
        p,q=normalized(base),normalized(proposed)
        m=math.lcm(*(x.denominator for x in p+q))
        v=[x.numerator*(m//x.denominator) for x in p]
        t=[x.numerator*(m//x.denominator)-w for x,w in zip(q,v)]
        a=sum(z*z for z in t)
        dot=sum(z*w for z,w in zip(t,v))
        lines=tuple((2*D*(dot-m*z),D*z,w) for z,w in zip(t,v))
        b=max(line[0] for line in lines)
        rel=max(F(-z,w) for _,z,w in lines)
        require((a==b==rel==0) or (a>0 and b>0 and 0<rel<D),'direction invariant')
        object.__setattr__(self,'p',p)
        object.__setattr__(self,'q',q)
        object.__setattr__(self,'_labels',lines)
        object.__setattr__(self,'_polynomial',(a,b,m*m,rel.numerator,rel.denominator))

    def output(self,k):
        k=dose(k)
        return tuple(((D-k)*u+k*v)/D for u,v in zip(self.p,self.q))

    def quote(self,k,target=None):
        k=dose(k)
        a,b,m,x,y=self._polynomial
        if target is not None:
            t=integer(target)
            require(0<=t<C,'class')
            b,z,y=self._labels[t]
            x=-z
        return ceildiv(k*(a*k+b),m),U-ceildiv(k*x,y)

    def _row(self,room,minimum):
        a,b,m,x,y=self._polynomial
        greatest=(a*D+b)*D
        budget=greatest if room is None else min(greatest,room*m)
        ratio=(U-minimum)*y
        width=max(1,(max(greatest,x*D,ratio).bit_length()+15)//16)
        require(width<1<<32,'integer width')
        return struct.pack('<I',width)+b''.join(z.to_bytes(2*width,'little') for z in (a,b,budget,x,ratio))


def direct(direction,k):
    """Independent seven-label certificate. Use only the two probabilities and the dose."""
    p=direction.p
    z=direction.output(k)
    require(sum(z)==1 and min(z)>0,'non-interior output')
    before=sum(x*x for x in p)
    after=sum(x*x for x in z)
    table=[]
    for u,v in zip(p,z):
        loss=U*((after-2*v+1)-(before-2*u+1))
        ratio=U*v/u
        table.append((math.ceil(loss),math.floor(ratio)))
    return table


def flags(cost,ratio,room,minimum):
    return int(room is not None and cost>room)+2*int(ratio<minimum)


def certify(direction,brier_room,ratio_floor,k):
    """Check both endpoints independently of normalized integer coefficients."""
    k=dose(k)
    room,minimum=limits(brier_room,ratio_floor)
    def examine(j):
        outcomes=direct(direction,j)
        charges=(max(x for x,y in outcomes),min(y for x,y in outcomes))
        require(charges==direction.quote(j),'worst quote')
        require(all(direction.quote(j,i)==v for i,v in enumerate(outcomes)),'label quote')
        return flags(*charges,room,minimum)
    require(examine(k)==0,'infeasible dose')
    following=-1 if k==D else examine(k+1)
    require(following!=0,'nonmaximal dose')
    return following


def load_info(folder,name,source,filename):
    meta=json.loads((folder/name).read_bytes())
    require(meta['build']==sha((HERE/'build.py').read_bytes()) and
            meta['binary']==sha((folder/filename).read_bytes()) and
            meta['source']==sha((HERE/source).read_bytes()),'build metadata')
    return meta


class Planner:
    def __init__(self,folder=HERE):
        path=Path(folder).resolve()
        meta=load_info(path,'hia.json','mixture.hia','mix_hia.so')
        require(meta['architecture']=='x86_64' and meta['checks']==7320,'HIA checks')
        self._start(path,path/'mix_hia.so',meta,'native')

    def _start(self,path,library,metadata,mode):
        require(platform.machine()=='x86_64' and sys.byteorder=='little','little-endian x86_64 only')
        loop=load_info(path,'loop.json','loop.c','mix_loop.so')
        self.origin=dict(mode=mode,hia=metadata,driver=loop,python=sha(Path(__file__).read_bytes()))
        self.ops=build.Kernel(ct.CDLL(str(library)))
        self.lib=ct.CDLL(str(path/'mix_loop.so'))
        self.engine=self.lib.mix_many
        ptr=ct.POINTER(I)
        self.engine.argtypes=[ct.POINTER(build.Kernel),ct.c_char_p,ct.c_size_t,ct.c_size_t,ptr,ptr,ct.c_size_t]
        self.engine.restype=ct.c_int

    def _run(self,payload,n,proposed=None):
        out=(I*(n*4))()
        values=None
        if proposed is not None:
            require(len(proposed)==n,'dose count')
            values=(I*n)(*(dose(v) for v in proposed))
        code=self.engine(ct.byref(self.ops),payload,len(payload),n,values,out,n*4)
        require(code==0,'native rejection '+str(code))
        return [tuple(out[4*j:4*j+4]) for j in range(n)]

    @staticmethod
    def _pack(requests):
        rows=[(z,*limits(b,r)) for z,b,r in requests]
        require(rows and all(type(z) is Direction for z,b,r in rows),'direction rows')
        return rows,b''.join(z._row(b,r) for z,b,r in rows)

    def inspect(self,requests,proposed=None,deep=False):
        rows,raw=self._pack(requests)
        result=self._run(raw,len(rows),proposed)
        for row,item in zip(rows,result,strict=True):
            z,b,r=row
            k,reason,steps,words=item
            require(0<=k<=D and words>0 and 0<=steps<=21,'native result')
            require(flags(*z.quote(k),b,r)==0,'host budget')
            next_flag=-1 if k==D else flags(*z.quote(k+1),b,r)
            require(next_flag!=0 and reason==next_flag,'host endpoint')
            if deep:
                require(certify(z,b,r,k)==reason,'direct check')
        return result

    def batch(self,requests):
        return [x[0] for x in self.inspect(requests)]

    def choose(self,direction,brier_room=None,ratio_floor=None):
        return self.batch([(direction,brier_room,ratio_floor)])[0]

    def verify(self,requests,doses):
        result=self.inspect(requests,proposed=doses,deep=True)
        require([v[0] for v in result]==list(doses),'different dose')
        return [v[1] for v in result]

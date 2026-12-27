"""In-memory BF16 certificate. The default constructor only accepts a native HIA build."""
from pathlib import Path
from importlib.util import spec_from_file_location,module_from_spec
import ctypes as ct
import json,math,platform,operator,sys

HERE=Path(__file__).resolve().parent
spec=spec_from_file_location('_bf16_radius_build',HERE/'build.py')
build=module_from_spec(spec)
spec.loader.exec_module(build)
sha,require=build.sha,build.require
N=3584*1024
DEN=1<<20
I=ct.c_int64
W=40
Vec=I*W
V=ct.POINTER(I)
P=ct.POINTER(build.API)
B=ct.c_char_p
Z=ct.c_size_t
ERRORS=['ok','domain','nonfinite base','nonfinite direction','nonfinite child','accumulator',
        'rounding environment','nonfinite projected word']


def checked(status):
    if status:
        raise ValueError(ERRORS[status] if 0<status<len(ERRORS) else 'unexpected result')


def number(vector):
    require(all(0<=v<65536 for v in vector),'bad limb')
    return sum(v<<(16*j) for j,v in enumerate(vector))


def digits(value):
    return Vec(*((value>>(16*j))&65535 for j in range(W)))


def buffer(x,count,fmt):
    v=memoryview(x)
    require(v.c_contiguous and v.format in ('B',fmt,'='+fmt,'<'+fmt,'@'+fmt),'expected contiguous little-endian words')
    require(v.nbytes==count*(2 if fmt=='H' else 4),'buffer size')
    return x if type(x) is bytes else v.cast('B').tobytes()


def capacity(r):
    value=float(r)
    require(math.isfinite(value) and value>0,'positive finite radius required')
    p,q=value.as_integer_ratio()
    # Saturation cannot change a comparison against a < 2**616 cost.
    return value,min((p*p<<338)//(q*q),(1<<(16*W))-1)


def bound(program,path,metadata):
    info=json.loads(metadata.read_bytes())
    require(info['source']==sha(program.read_bytes()) and info['binary']==sha(path.read_bytes())
            and info['build']==sha((HERE/'build.py').read_bytes()),'library provenance')
    return info


class Radius:
    """One flat C-order tensor. bytes are raw words. Mutable inputs are snapshotted."""
    def __init__(self,folder=HERE,words=N):
        root=Path(folder).resolve()
        meta=bound(HERE/'radius.hia',root/'radius_hia.so',root/'hia.json')
        require(meta['architecture']==platform.machine()=='x86_64' and meta['checks']==327695,
                'HIA build not qualified')
        self._start(root,root/'radius_hia.so',words,meta,'native')

    def _start(self,root,library,words,meta,mode):
        require(sys.byteorder=='little' and platform.machine()=='x86_64','x86_64 little endian required')
        self.n=operator.index(words)
        require(1<=self.n<=N,'word count')
        cc=bound(HERE/'stream.c',root/'stream.so',root/'stream.json')
        self.origin=dict(mode=mode,hia=meta,stream=cc,python=sha(Path(__file__).read_bytes()))
        self.ops=build.API(ct.CDLL(str(library)))
        self.api=ct.byref(self.ops)
        self.lib=ct.CDLL(str(root/'stream.so'))
        params=dict(rd_parent=[P,Z,B,B,V,V],rd_read=[P,Z,B,B,V,V,V,V],
                    rd_pre=[P,V,V,V,I,V,V],rd_write=[P,Z,B,B,I,ct.c_void_p])
        for name,args in params.items():
            fn=getattr(self.lib,name)
            fn.argtypes=args
            fn.restype=ct.c_int

    def _parent(self,base,dir=None):
        b,d=Vec(),Vec()
        checked(self.lib.rd_parent(self.api,self.n,base,dir,b,d))
        require(number(b)>0,'zero parent')
        if dir is not None:
            require(number(d)>0,'zero direction')
        return b,d

    def _read(self,base,parent,trial):
        s=Vec()
        changes,cmp=I(),I()
        checked(self.lib.rd_read(self.api,self.n,base,trial,parent,s,ct.byref(changes),ct.byref(cmp)))
        total=number(s)
        decision=self.ops.inside(0,0,cmp.value)
        require(cmp.value in (-1,0,1) and decision==int(2500*total<=number(parent)),'distance comparison')
        return total,changes.value,bool(decision)

    def _measure(self,b,parent,c,x):
        scale=number(parent)
        s,changed,ok=self._read(b,parent,c)
        t,count,within=self._read(b,parent,x) if x is not None else (None,None,None)
        return dict(words=self.n,base_sha256=sha(b),candidate_sha256=sha(c),
                    following_sha256=sha(x) if x is not None else None,
                    base_squared=scale,delta_squared=s,following_squared=t,changed=changed,
                    following_changed=count,within=ok,following_within=within,relative_norm=math.sqrt(s/scale),
                    productive=s>0,proven_maximal=False,origin=self.origin)

    def check(self,base,candidate,next_words=None):
        """Report exact comparisons only. No direction, ordering or maximality claim."""
        b=buffer(base,self.n,'H')
        c=buffer(candidate,self.n,'H')
        x=buffer(next_words,self.n,'H') if next_words is not None else None
        parent,_=self._parent(b)
        return self._measure(b,parent,c,x)

    def _project(self,b,d,k):
        data=ct.create_string_buffer(2*self.n)
        checked(self.lib.rd_write(self.api,self.n,b,d,k,data))
        return data.raw

    def _search(self,limit,test):
        lo,hi=0,limit+1
        searches=0
        while hi-lo>1:
            k=self.ops.mid(lo,hi)
            require(lo<k<hi and k==(lo+hi)//2,'invalid midpoint')
            if test(k):
                lo=k
            else:
                hi=k
            searches+=1
        return lo,searches

    def _prepare(self,base,direction,radius):
        b=buffer(base,self.n,'H')
        d=buffer(direction,self.n,'f')
        r,cap=capacity(radius)
        parent,raw=self._parent(b,d)
        B2,T=number(parent),number(raw)
        threshold=digits(cap)
        def fits(k):
            rel,req=I(),I()
            checked(self.lib.rd_pre(self.api,parent,raw,threshold,k,ct.byref(rel),ct.byref(req)))
            decision=self.ops.inside(rel.value,req.value,0)
            require(rel.value in (-1,0,1) and req.value in (-1,0,1),'prebudget order')
            require(decision==int(k*k*T<=cap and 2500*k*k*T<=(B2<<72)),'prebudget')
            return bool(decision)
        limit,steps=self._search(DEN,fits)
        require(fits(limit) and (limit==DEN or not fits(limit+1)),'prebudget ceiling')
        params=dict(direction_sha256=sha(d),raw_squared=T,radius_hex=r.hex(),ceiling=limit,
                    pre_searches=steps,denominator=DEN)
        return b,d,parent,params

    def _certify(self,b,d,parent,params,k,c,x,searches):
        limit=params['ceiling']
        require(0<=k<=limit and (x is not None)==(k<limit),'missing or unexpected following point')
        info=self._measure(b,parent,c,x)
        match=(c==self._project(b,d,k) and (x is None or x==self._project(b,d,k+1)))
        next_status=-1 if x is None else int(info['following_within'])
        require(self.ops.final(k,limit,int(info['within']),next_status,int(match))==1,
                'projection mismatch, overspend or nonmaximal dose')
        require(match and info['within'] and next_status!=1,'certificate disagreement')
        info.update(**params,numerator=k,searches=searches,proven_maximal=True)
        return info

    def verify(self,base,direction,radius,numerator,candidate,next_words=None):
        """Recompute projections at a reported dose and successor. Reject on any mismatch."""
        k=operator.index(numerator)
        require(0<=k<=DEN,'dose outside grid')
        b,d,parent,params=self._prepare(base,direction,radius)
        c=buffer(candidate,self.n,'H')
        x=buffer(next_words,self.n,'H') if next_words is not None else None
        return self._certify(b,d,parent,params,k,c,x,None)

    def solve(self,base,direction,radius):
        """Return candidate bytes, following bytes (or None on cap), and the verified report."""
        b,d,parent,params=self._prepare(base,direction,radius)
        limit=params['ceiling']
        def accepted(k):
            return self._read(b,parent,self._project(b,d,k))[2]
        k,steps=self._search(limit,accepted)
        c=self._project(b,d,k)
        x=self._project(b,d,k+1) if k<limit else None
        return c,x,self._certify(b,d,parent,params,k,c,x,steps)

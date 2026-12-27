"""Stand-alone verifier for aligned dyadic gauges and FP32 affine reductions."""
from pathlib import Path
from dataclasses import dataclass
from contextlib import contextmanager
import json,struct
from build import API,I,C,ROOT,validate,need,sha
from emit import MAX,BIAS

W=C.c_uint32
WORD=C.POINTER(W)
INT=C.POINTER(I)
SIZE=C.c_size_t
REASONS={-1:'nonfinite',-2:'not_dyadic',-3:'lattice',-4:'overflow',-5:'order',
         -6:'unclosed',-7:'schema',-8:'not_member',-9:'scratch'}


class Rejected(ValueError):
    def __init__(self,rc,layer=-1,row=-1):
        self.layer,self.row=layer,row
        self.reason=REASONS[rc]
        super().__init__(self.reason,layer,row)


def encode(bound):
    if bound is None:
        return 0
    l,h=bound
    need(type(l) is type(h) is int and -149<=l<=h<=128,'invalid column envelope')
    return ((h+BIAS)<<10)+l+BIAS


def unpack(z):
    return None if z==0 else ((z&1023)-BIAS,(z>>10)-BIAS)


def domain(bounds):
    values=tuple(encode(b) for b in bounds)
    need(1<=len(values)<=MAX,'width')
    return values


def freeze(x,shape=None):
    mem=memoryview(x)
    need(mem.c_contiguous,'contiguous storage')
    if mem.itemsize==1:
        need(mem.ndim==1,'packed bytes expected')
    else:
        need(mem.itemsize==4 and mem.format in ('I','<I','=I','f','<f','=f','@I','@f'),'FP32 or uint32')
        if shape is None:
            need(mem.ndim in (1,2),'matrix')
        else:
            need(mem.ndim==1 or tuple(mem.shape)==shape,'shape')
    raw=mem.tobytes()
    if shape is not None:
        count=1
        for v in shape:
            count*=v
        need(len(raw)==4*count,'word count')
    return raw


def words(raw):
    return (W*(len(raw)//4)).from_buffer_copy(raw)


def digest(x):
    return sha(json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode())


@dataclass(frozen=True)
class Pair:
    old:object
    new:object
    dst:tuple
    old_bias:object=None
    new_bias:object=None
    relu:bool=False


@dataclass(frozen=True)
class Certificate:
    inputs:tuple
    outputs:tuple
    exact_rows:tuple
    independent:bool
    layout:str
    traces:tuple
    version:str='dyadic-affine-v1'


class Guard:
    def __init__(self,folder=ROOT):
        folder=Path(folder).resolve()
        info,lib=validate(folder)
        self._load(folder,info,lib)

    def _load(self,folder,info,lib):
        self.meta=info
        self.api=API(C.CDLL(str(lib)))
        path=folder/'layer.so'
        local=json.loads((folder/'layer.json').read_bytes())
        need(sha(path.read_bytes())==local['binary'] and sha((ROOT/'layer.c').read_bytes())==local['source']
             and local['build']==info['build'],'loop metadata')
        self.loop=local
        self.dll=C.CDLL(str(path))
        self.inspect=self.dll.gc_profile
        self.inspect.argtypes=[C.POINTER(API),WORD,SIZE,SIZE,INT,SIZE,C.c_int]
        self.inspect.restype=C.c_int
        self.layer=self.dll.gc_layer
        self.layer.argtypes=[C.POINTER(API),WORD,WORD,SIZE,WORD,WORD,SIZE,INT,INT,SIZE,INT,SIZE,
                             C.c_int,C.c_int,INT,SIZE]
        self.layer.restype=C.c_int

    def _profile(self,x,width,initial):
        need(type(width) is int and 1<=width<=MAX,'width')
        if memoryview(x).ndim==2:
            need(memoryview(x).shape[1]==width,'sample columns')
        raw=freeze(x)
        need(len(raw)>0 and len(raw)%(4*width)==0,'panel')
        buf=(I*width)(*(initial or ()))
        rc=self.inspect(C.byref(self.api),words(raw),len(raw)//4,width,buf,width,int(initial is not None))
        if rc:
            raise Rejected(rc)
        return tuple(map(unpack,buf))

    def profile(self,x,width):
        return self._profile(x,width,None)

    def contains(self,x,bounds):
        env=domain(bounds)
        self._profile(x,len(env),env)
        return True

    def certify(self,pairs,bounds,*,independent=False):
        need(type(independent) is bool,'mode')
        pairs=tuple(pairs)
        need(bool(pairs),'empty computation')
        initial=env=domain(bounds)
        src=(0,)*len(env)
        spec=[]
        traces=[]
        count=[]
        for depth,layer in enumerate(pairs):
            need(isinstance(layer,Pair) and type(layer.relu) is bool,'layer')
            dst=tuple(layer.dst)
            n,m=len(src),len(dst)
            need(1<=m<=MAX and all(type(i) is int and -276<=i<=276 for i in dst),'potentials')
            old,new=(freeze(v,(m,n)) for v in (layer.old,layer.new))
            need((layer.old_bias is None)==(layer.new_bias is None),'bias pair')
            if layer.old_bias is None:
                u=v=None
                bias=0
                bias_digest=None
            else:
                a,b=(freeze(v,(m,)) for v in (layer.old_bias,layer.new_bias))
                u,v=words(a),words(b)
                bias=m
                bias_digest=(sha(a),sha(b))
            spec.append([n,m,layer.relu,dst,sha(old),sha(new),bias_digest])
            out=(I*(4*m))()
            rc=self.layer(C.byref(self.api),words(old),words(new),m*n,u,v,bias,
                          (I*n)(*env),(I*n)(*src),n,(I*m)(*dst),m,
                          int(independent),int(depth+1==len(pairs)),out,len(out))
            if rc:
                row=next((i for i in range(m) if out[4*i]<0),-1)
                raise Rejected(rc,depth,row)
            traces.append(sha(bytes(out)))
            env=tuple(out[0::4])
            need(domain(map(unpack,env))==env and all(j in (0,1) for j in out[1::4]),'bad result')
            count.append(sum(out[1::4]))
            src=dst
        exact=all(s==p[1] for s,p in zip(count,spec,strict=True))
        need(not any(src) and (not independent or exact),'incomplete')
        return Certificate(tuple(map(unpack,initial)),tuple(map(unpack,env)),tuple(count),exact,
                           digest(spec),tuple(traces))

    def verify(self,record,pairs,x,*,independent=False):
        """For untrusted receipts rederive the entire certificate, then check input membership."""
        need(type(record) is Certificate,'certificate type')
        fresh=self.certify(pairs,record.inputs,independent=independent)
        need(record==fresh,'mismatched certificate')
        return self.contains(x,fresh.inputs)


@contextmanager
def engine(folder=ROOT,translated=False):
    if translated:
        from portable import fallback
        with fallback() as components:
            obj=Guard.__new__(Guard)
            obj._load(*components)
            yield obj
    else:
        yield Guard(folder)

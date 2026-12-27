"""Composition with the sealed affine guard. No changes to its code or buffers."""
from pathlib import Path
from contextlib import contextmanager
from dataclasses import dataclass
import sys
sys.dont_write_bytecode=True
from build_flush import ROOT,API,C,I,sha,need,verify,json
from emit_flush import MAX

UP=ROOT.parent/'gauge_certificate'
PINS={
 'guard.py':'7528d7a6ad35c70959bb51b369b8216504f4f47f8426f5ab5313d08ce73896c2',
 'layer.c':'ae2ac56b5ae75e5ff302b416095a8efaf2c4f844be13cbf029926b2a5c04e6c5',
 'certificate.hia':'d870e92cae392d38f26fea20e8999cbf2d2a7567e010b3ee0455e30220d84edc',
 'emit.py':'9ba385fcbb182730ccb08bd6ff56bd709d4fe5169280d88c199361b26c0e6911',
 'build.py':'73c07bb95f76f4e2b396d10c9e9531f431897a8e9d217378e650b3df8a90221c'}
for filename,pin in PINS.items():
    need(sha((UP/filename).read_bytes())==pin,'guard version')
sys.path.insert(0,str(UP))
from guard import Guard,Pair,Certificate,Rejected,freeze,words,domain,engine,digest,WORD,INT,SIZE
import guard
need(Path(guard.__file__).resolve().parent==UP,'wrong guard module')

CODES={-1:'nonfinite',-8:'not_member',-11:'input_subnormal',-12:'weight_subnormal',
       -13:'partial_risk',-7:'schema',-32768:'invalid_record'}


class Refused(ValueError):
    def __init__(self,rc,layer=-1,row=-1):
        self.reason=CODES[rc]
        self.layer=layer
        self.row=row
        super().__init__(self.reason,layer,row)


@dataclass(frozen=True)
class Robust:
    graph:Certificate
    scope:str='zero-or-normal-v1'


class _Audited:
    """One isolated traversal of the original verifier with additional row checks."""
    def __init__(self,g):
        self.api=g.base.api
        self.g=g
        self.depth=0

    def layer(self,api,a,b,n,u,v,bias,env,src,width,dst,m,strict,final,out,length):
        g=self.g
        rc=g.base.layer(api,a,b,n,u,v,bias,env,src,width,dst,m,strict,final,out,length)
        if rc:
            return rc
        row=I(-1)
        rc=g.protect(C.byref(g.api),a,b,n,u,v,bias,dst,m,out,length,C.byref(row))
        if rc:
            raise Refused(rc,self.depth,row.value)
        self.depth+=1
        return 0


class Flush:
    def __init__(self,folder=ROOT,prior=UP):
        folder=Path(folder).resolve()
        rec,lib=verify(folder)
        self._start(Guard(prior),folder,rec,lib)

    def _start(self,base,folder,rec,lib):
        self.base=base
        self.folder=folder
        self.rec=rec
        self.api=API(C.CDLL(str(lib)))
        path=folder/'group.so'
        info=json.loads((folder/'group.json').read_bytes())
        need(info['source']==sha((ROOT/'group.c').read_bytes()) and info['binary']==sha(path.read_bytes()),'group')
        self.loop=info
        self.dll=C.CDLL(str(path))
        self.inspect=self.dll.gf_scan
        self.inspect.argtypes=[C.POINTER(API),WORD,SIZE,INT,SIZE,C.c_int,C.c_int,INT]
        self.inspect.restype=C.c_int
        self.protect=self.dll.gf_layer
        self.protect.argtypes=[C.POINTER(API),WORD,WORD,SIZE,WORD,WORD,SIZE,INT,SIZE,INT,SIZE,INT]
        self.protect.restype=C.c_int

    def profile(self,x,width):
        return self.base.profile(x,width)

    def scan(self,x,bounds,*,robust=True,method='auto'):
        methods={'word':0,'group':1,'auto':2}
        need(type(robust) is bool and method in methods,'policy')
        env=domain(bounds)
        width=len(env)
        if memoryview(x).ndim==2:
            need(memoryview(x).shape[1]==width,'columns')
        data=freeze(x)
        n=len(data)//4
        need(1<=n<=MAX and len(data)%(4*width)==0,'shape')
        calls=I(0)
        rc=self.inspect(C.byref(self.api),words(data),n,(I*width)(*env),width,int(robust),
                        methods[method],C.byref(calls))
        if rc:
            raise Refused(rc)
        need(0<calls.value<=n,'coverage')
        return calls.value

    def certify(self,pairs,bounds,*,independent=False):
        proxy=_Audited(self)
        rec=Guard.certify(proxy,pairs,bounds,independent=independent)
        need(proxy.depth==len(rec.traces),'missing rows')
        return Robust(rec)

    def contains(self,x,record):
        need(type(record) is Robust and record.scope=='zero-or-normal-v1','scope')
        self.scan(x,record.graph.inputs)
        return True

    def verify(self,pairs,x,record,*,independent=False):
        need(type(record) is Robust,'scope')
        fresh=self.certify(pairs,record.graph.inputs,independent=independent)
        need(record==fresh,'certificate mismatch')
        return self.contains(x,fresh)


@contextmanager
def runtime(folder=ROOT,prior=UP,translated=False):
    if not translated:
        yield Flush(folder,prior)
    else:
        from portable_flush import fallback
        with engine(prior,True) as base,fallback() as extra:
            obj=Flush.__new__(Flush)
            obj._start(base,*extra)
            yield obj

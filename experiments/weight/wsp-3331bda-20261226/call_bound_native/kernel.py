"""A caller fixes the trusted counts independently of the proposed brackets."""
from build import ROOT,API,I,C,sha,need,validate,bind
from emit import D
from contextlib import contextmanager
from pathlib import Path
import json

SCHEMA='grid-brackets-v1'
POINTER=C.POINTER(I)
SIZE=C.c_size_t


def raw(x):
    return json.dumps(x,separators=(',',':'),sort_keys=True,allow_nan=False).encode()


def decode(b):
    need(type(b) is bytes and 0<len(b)<16384,'size')
    v=json.loads(b)
    need(raw(v)==b,'noncanonical')
    return v


def source(counts):
    return raw(dict(counts=counts,n=512,grid=D))


def propose(pin,points):
    return raw(dict(schema=SCHEMA,source=pin,points=points))


def values(rows,width):
    need(type(rows) is list and len(rows)==4,'rows')
    buf=[]
    for r in rows:
        need(type(r) is list and len(r)==width,'row columns')
        for x in r:
            need(type(x) is int and 0<=x<=6*D,'word')
            buf.append(x)
    return (I*len(buf))(*buf)


class Bound:
    def __init__(self,out,info,path):
        self.api=API(C.CDLL(str(path)))
        self.meta=info
        src=ROOT/'traverse.c'
        self.receipt=json.loads((out/'traverse.json').read_bytes())
        p=out/'traverse.so'
        need(self.receipt==dict(binary=sha(p.read_bytes()),source=sha(src.read_bytes()),build=bind()['build']),
             'traversal pin')
        self.lib=C.CDLL(str(p))
        self._test=self.lib.audit
        self._test.argtypes=[C.POINTER(API),POINTER,SIZE,POINTER,SIZE,POINTER,SIZE,C.c_int]
        self._test.restype=I
        self._point=self.lib.point
        self._point.argtypes=[C.POINTER(API),POINTER,SIZE,C.c_int,I,C.c_int]
        self._point.restype=I

    def point(self,counts,j,m,words=5):
        need(type(j) is int and 0<=j<=21 and type(m) is int and 0<m<=(6 if j==21 else 1)*D,
             'coordinate')
        need(type(words) is int and 2<=words<=5,'precision')
        v=values([counts]*4,21)
        rc=self._point(C.byref(self.api),v,21,j,m,words)
        need(rc in (0,1,2),'statistic refused')
        return rc

    def _check(self,c,p,words=5):
        t=(I*180)()
        rc=self._test(C.byref(self.api),c,len(c),p,len(p),t,len(t),words)
        return rc,t

    def verify(self,counts,certificate,*,expected):
        need(type(counts) is bytes and sha(counts)==expected,'trusted source mismatch')
        x=decode(counts)
        y=decode(certificate)
        need(type(x) is dict and set(x)=={'counts','n','grid'} and type(x['n']) is int and
             type(x['grid']) is int and x['n']==512 and x['grid']==D,'protocol')
        need(type(y) is dict and set(y)=={'schema','source','points'} and
             y['schema']==SCHEMA and y['source']==expected,'proposal')
        k,p=values(x['counts'],21),values(y['points'],22)
        rc,t=self._check(k,p)
        if rc!=1:
            raise ValueError({-1:'length',-2:'record',-3:'bracket',-4:'arithmetic',
                              -5:'inconclusive'}.get(rc,'gate'))
        need(list(t[176:178])==[88,176],'coverage')
        want=[u for v in p for u in (1 if v else 3,0)]
        need(t[:176]==want,'endpoint trace')
        return dict(schema=SCHEMA,counts=expected,proposal=sha(certificate),
                    slots=t[176],endpoints=t[177],zero_sentinels=want.count(3),
                    blocks=t[178],outward_truncations=t[179],trace=sha(raw(want)))


@contextmanager
def engine(folder=ROOT,translated=False):
    if translated:
        from translate import fallback
        with fallback() as run:
            yield Bound(*run)
    else:
        out=Path(folder).resolve()
        yield Bound(out,*validate(out))

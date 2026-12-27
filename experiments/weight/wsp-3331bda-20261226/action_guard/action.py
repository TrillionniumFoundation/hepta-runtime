"""Frozen binary64 adapter. HIA evaluates every represented action and legal rival."""
import ctypes as C
from collections import Counter
from itertools import islice
from pathlib import Path
from struct import pack,unpack_from
from build import verify,require,sha
from emit import D,S,K,W,ROW,OBS,OUT,ROOT,NAMES,LIMIT

U=C.c_uint64
P=C.c_void_p
STATUS={1:'certified',2:'disproved',3:'ambiguous'}


class Refused(ValueError):
    def __init__(self,code):
        self.status=code&0xffffffff
        self.abi=code>>32
        cause={1:'native batch count',2:'native layout',3:'nonfinite or domain, target, mask, or bias input',
               4:'nonfinite or inconsistent observed readback'}
        super().__init__('native refusal',self.abi,self.status,
                         'borrowed buffer' if self.abi else cause.get(self.status,'unexpected gate'))


def _real(a,shape):
    size=8
    for n in shape:
        size*=n
    if type(a) in (bytes,bytearray):
        require(len(a)==size,'raw binary64 length')
        return bytes(a)
    try:
        view=memoryview(a)
    except TypeError:
        parts=tuple(islice(a,shape[0]+1))
        require(len(parts)==shape[0],'sequence shape')
        if len(shape)==1:
            require(all(type(v) is float for v in parts),'binary64 expected')
            return pack('<%dd'%len(parts),*parts)
        return b''.join(_real(row,shape[1:]) for row in parts)
    require(view.shape==shape and view.format in ('d','<d','=d','@d') and
            view.nbytes==size,'binary64 shape or endian')
    return view.tobytes(order='C')


def _bytes(values):
    if type(values) in (bytes,bytearray):
        return bytes(values)
    fields=tuple(values)
    require(all(type(f) is int and 0<=f<=255 for f in fields),'byte required')
    return bytes(fields)


def _encode(weights,hidden,masks,targets,bias=None,observed=None):
    m,t=_bytes(masks),_bytes(targets)
    n=len(m)
    require(1<=n==len(t),'target count')
    w=_real(weights,(4,D))
    b=bytes(32) if bias is None else _real(bias,(4,))
    x=_real(hidden,(n,D))
    z=b'' if observed is None else _real(observed,(n,5))
    w=b''.join(w[j*8*D:(j+1)*8*D]+b[j*8:(j+1)*8] for j in range(4))
    one=pack('<d',1.)
    data=b''.join(x[i*8*D:(i+1)*8*D]+one+bytes((m[i],t[i])) for i in range(n))
    pin=sha(pack('<8sQB',b'ACTF64V1',n,int(bool(z)))+w+data+z)
    return w,data,z,n,pin


def _row(raw,i,mask,target):
    fields=unpack_from('<20Q4B',raw,i*OUT)
    code,rival,m,t=fields[-4:]
    require((m,t)==(mask,target) and 0<m<64 and t<6 and (m>>t)&1,'target readback')
    pairs=[(lo-K,hi-K) for lo,hi in zip(fields[:20:2],fields[1:20:2])]
    affine,a=pairs[:4],pairs[4:]
    require(all(-K<lo<=hi<K for lo,hi in pairs) and a[0]==(0,0) and a[1:4]==affine[:3]
            and a[4]==(-a[5][1],-a[5][0]),'interval readback')
    others=[j for j in range(6) if j!=t and (m>>j)&1]
    hardest=max(others,key=lambda j:a[j][1],default=None)
    require(rival==(255 if hardest is None else hardest),'rival')
    gap=upper=None
    expect=1
    if hardest is not None:
        gap=a[t][0]-a[hardest][1]
        upper=a[t][1]-max(a[j][0] for j in others)
        expect=1 if gap>0 else (2 if upper<0 else 3)
    require(code==expect,'classification')
    return dict(affine=affine,actions=a,mask=m,target=t,rival=hardest,gap_units=gap,
                gap_upper_units=upper,status=STATUS[code])


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        p=Path(folder).resolve()
        self.receipt=verify(p)
        if expected_binary is not None:
            require(expected_binary==self.receipt['binary'],'binary identity')
        self.lib=C.CDLL(str(p/'actions.so'))
        self._call=getattr(self.lib,NAMES[0])
        self._call.argtypes=[P,U,P,U,P,U,U,P,U]
        self._call.restype=U

    def _run(self,w,x,z,n):
        out=C.create_string_buffer(n*OUT)
        rc=self._call(w,len(w),x,len(x),z,len(z),n,out,n*OUT)
        if rc:
            raise Refused(rc)
        return out.raw

    def evaluate(self,weights,hidden,masks,targets,bias=None,*,observed=None,expected_input=None):
        w,x,z,n,pin=_encode(weights,hidden,masks,targets,bias,observed)
        if expected_input is not None:
            require(expected_input==pin,'input digest')
        result=b''.join(self._run(w,x[i*ROW:(i+LIMIT)*ROW],z[i*OBS:(i+LIMIT)*OBS],min(n-i,LIMIT))
                        for i in range(0,n,LIMIT))
        rows=[_row(result,i,*x[(i+1)*ROW-2:(i+1)*ROW]) for i in range(n)]
        counts=Counter(r['status'] for r in rows)
        first=next((i for i,r in enumerate(rows) if r['status']!='certified'),None)
        gap=min((r['gap_units'] for r in rows if r['gap_units'] is not None),default=None)
        summary=dict(rows=n,complete=first is None,first_failure=first,min_gap_units=gap,scale=S,
                     observed=bool(z),input_sha256=pin,output_sha256=sha(result),
                     program=self.receipt['program'],**{s:counts[s] for s in STATUS.values()})
        return summary,rows

    def certify(self,weights,hidden,masks,targets,bias=None,*,observed=None,expected_input=None):
        return self.evaluate(weights,hidden,masks,targets,bias,observed=observed,
                             expected_input=expected_input)[0]

"""Checked host adapter. Every input integer is passed to the native program."""
from pathlib import Path
from dataclasses import dataclass
from hashlib import sha256
from math import comb
from struct import pack,unpack_from
from itertools import islice
import ctypes as C
from build import sha,require,verify
from emit import N,TOTAL,MAX,WORK,OUT,HALF,ROW,LIMIT,ROOT,NAMES

TOP=1<<96
U=C.c_uint64
P=C.c_void_p


class Refused(ValueError):
    def __init__(self,code):
        self.status=code&0xffffffff
        self.abi=code>>32
        super().__init__('native refusal',self.abi,self.status)


@dataclass(frozen=True)
class _Panel:
    items:tuple
    digest:str
    x:bytes
    y:bytes


def _encode(rows):
    values=tuple(islice(rows,LIMIT+1))
    require(1<=len(values)<=LIMIT,'row count')
    pin=sha256(pack('<8sII',b'TRIPLES1',N,len(values)))
    data=bytearray()
    inputs=[]
    for row in values:
        parts=tuple(islice(row,3))
        require(len(parts)==2,'row format')
        q=tuple(islice(parts[0],N+1))
        r=parts[1]
        require(len(q)==N,'row width')
        fields=q+(r,)
        require(all(type(v) is int and 0<=v<=TOP for v in fields),'integer domain')
        wire=b''.join(v.to_bytes(13,'little') for v in fields)
        inputs.append((q,r))
        pin.update(wire)
        data+=wire
        data+=bytes(sorted(range(N),key=q.__getitem__))
    return _Panel(tuple(inputs),pin.hexdigest(),bytes(data[:ROW*HALF]),bytes(data[ROW*HALF:]))


def rank(i,j,k):
    require(0<=i<j<k<N,'triple')
    return TOTAL-comb(N-i,3)+comb(N-i-1,2)-comb(N-j,2)+k-j-1


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        p=Path(folder).resolve()
        self.receipt=verify(p)
        if expected_binary is not None:
            require(expected_binary==self.receipt['binary'],'binary identity')
        self.lib=C.CDLL(str(p/'triples.so'))
        self._call=getattr(self.lib,NAMES[0])
        self._call.argtypes=[P,U,P,U,U,P,U,P,U]
        self._call.restype=U

    def _run(self,panel):
        tmp=C.create_string_buffer(WORK)
        out=C.create_string_buffer(OUT)
        rc=self._call(panel.x,len(panel.x),panel.y,len(panel.y),len(panel.items),tmp,WORK,out,OUT)
        if rc:
            raise Refused(rc)
        return out.raw

    def enumerate(self,rows,*,expected_input=None):
        panel=_encode(rows)
        if expected_input is not None:
            require(panel.digest==expected_input,'input digest')
        data=self._run(panel)
        m,total,covered,remaining,i,j,k,t=unpack_from('<8I',data)
        mask=data[32:]
        require(m==len(panel.items) and total==len(mask)==TOTAL and covered+remaining==total and
                mask.count(1)==covered and mask.count(0)==remaining,'mask readback')
        example=None
        if remaining:
            require(t==mask.index(0)==rank(i,j,k),'witness index')
            require(all(q[i]+q[j]+q[k]>=r for q,r in panel.items),'invalid survivor')
            example=[i,j,k]
        else:
            require((i,j,k,t)==(0xffffffff,)*4,'unexpected witness')
        return dict(rows=m,total=total,covered=covered,remaining=remaining,complete=remaining==0,
                    example=example,input_sha256=panel.digest,mask_sha256=sha(mask),
                    program=self.receipt['program']),mask

    def certify(self,rows,*,expected_input=None):
        return self.enumerate(rows,expected_input=expected_input)[0]

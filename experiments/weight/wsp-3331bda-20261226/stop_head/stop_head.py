"""Q24 stop-relative argmax. The caller owns units, calibration and legality."""
from fractions import Fraction
from itertools import islice
from pathlib import Path
from struct import Struct, pack
import ctypes as C
import math
from heademit import ROOT,S,UNIT,F,R,MAX,IH,OH,NAMES,TERMINAL
from headbuild import require,verify

INPUT=Struct('<IIIQQQ')
OUTPUT=Struct('<IIIIQQQQ')
CAP=min((MAX-4)//IH, MAX//OH)
ZERO=(0,0,0)


def scale(x, unit=S):
    require(type(x) in (int,float,Fraction) and (type(x)!=float or math.isfinite(x)), 'finite value')
    require(type(unit) is int and unit>0, 'positive integer unit')
    if type(x) is int:
        return x*unit
    return round(Fraction(x)*unit)


def _int(x,lo,hi):
    require(type(x) is int and lo<=x<=hi, 'integer range')
    return x


def _row(it):
    items=tuple(islice(it,5))
    if len(items)==2:
        items+=ZERO,TERMINAL
    require(len(items)==4,'row')
    p,c,q,mask=items
    _int(p,0,S)
    _int(c,0,2*S)
    _int(mask,0,63)
    require(mask & TERMINAL == TERMINAL,'terminal actions must be legal')
    q=tuple(_int(x,-F,F) for x in islice(q,4))
    require(len(q)==3,'three relative continuation values')
    return p,c,q,mask


def _pack(eta,rows):
    require(1<=len(rows)<=CAP, 'block length')
    return pack('<I',_int(eta,-S,3*S)+S)+b''.join(
        INPUT.pack(p,c,m,q[0]+F,q[1]+F,q[2]+F) for p,c,q,m in rows)


def encode(eta,rows):
    """Encode one bounded block of rows."""
    return _pack(eta,list(map(_row,islice(rows,CAP+1))))


def _nominal(p,x,g):
    a,b,c=max(0,x+g),max(0,x-g),max(0,x)
    def expected(s):
        return (2*s-g)*g - 5*((g-s)*a+s*b-g*c)
    return expected(g-p),expected(p)


def _adversary(eta,p,c,q,mask,winner):
    # Independent exact integer readback at vertices and hinge knots.
    low=max(0,2*c-1)-min(6*S,2*eta+1)
    high=min(4*S,2*c+1)-max(-2*S,2*eta-1)
    knots={low,high}|{x for x in (-2*S,0,2*S) if low<=x<=high}
    possible=[]
    for belief in (max(0,2*p-1),min(2*S,2*p+1)):
        for x in knots:
            v=(0,4*q[0],4*q[1],4*q[2],*_nominal(belief,x,2*S))
            for j in range(6):
                if (mask>>j)&1 and j!=winner:
                    diff=v[winner]-v[j]-2*(1<=winner<=3)-2*(1<=j<=3)
                    possible.append((diff,j))
    return min(possible)


class Rejected(ValueError):
    def __init__(self,code):
        self.abi=code>>32
        self.status=code & 0xffffffff
        super().__init__('native refusal',self.abi,self.status)


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None,check_cells=True):
        root=Path(folder).resolve()
        self.receipt=verify(root)
        if expected_binary is not None:
            require(self.receipt['binary']==expected_binary, 'binary identity')
        require(type(check_cells) is bool, 'check_cells')
        self.check_cells=check_cells
        self.lib=C.CDLL(str(root/'head.so'))
        self._call=getattr(self.lib,NAMES[0])
        self._call.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64]
        self._call.restype=C.c_uint64

    def raw(self,frame):
        """Run one encoded input block. Do not interpret a partial failure."""
        require(type(frame) is bytes and 4+IH<=len(frame)<=4+CAP*IH and (len(frame)-4)%IH==0,
                'input frame')
        out=C.create_string_buffer(OH*((len(frame)-4)//IH))
        code=self._call(frame,len(frame),out,len(out))
        if code:
            raise Rejected(code)
        return out.raw

    def _read(self,eta,row,record):
        p,c,q,mask=row
        winner,runner,cert,rival,gap,a,b,worst=record
        t=(a-F,b-F)
        require(t==_nominal(p,c-eta,S), 'terminal readback')
        scores=(0,*q,*t)
        ids=[i for i in range(6) if mask & (1<<i)]
        ids.sort(key=scores.__getitem__, reverse=True)
        require([winner,runner]==ids[:2] and gap==scores[winner]-scores[runner], 'rank readback')
        worst-=R
        require(rival in ids[1:] and 4*gap-88*S<=worst<=4*gap and
                cert==(worst>0 or (worst==0 and winner<rival)), 'certificate readback')
        if self.check_cells:
            require((worst,rival)==_adversary(eta,p,c,q,mask,winner), 'worst gap')
        return dict(action=winner,runner_up=runner,gap=gap,scores=scores,robust=bool(cert),
                    worst_gap4=worst,worst_rival=rival)

    def batch(self,eta,rows):
        _int(eta,-S,3*S)
        it=iter(rows)
        outputs=[]
        while True:
            block=list(map(_row,islice(it,CAP)))
            if not block:
                break
            data=self.raw(_pack(eta,block))
            outputs.extend(self._read(eta,row,z) for row,z in zip(block,OUTPUT.iter_unpack(data)))
        require(outputs, 'empty batch')
        return outputs

    def decide(self,eta,p,c,q=ZERO,mask=TERMINAL):
        return self.batch(eta,[(p,c,q,mask)])[0]

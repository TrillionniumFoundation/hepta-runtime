"""Exact linear-inequality reference, independent of the HIA bit-order method.

No fixture or payload is evaluated at import. The native runner never calls it.
"""
from fractions import Fraction as F
import math
import struct

MAGIC_IN=int.from_bytes(b'HWSBGI01','little')
MAGIC_OUT=int.from_bytes(b'HWSBGO01','little')
MAX_N=21417
NONE=(1<<64)-1


def input_wire(rows, *, overrides=None, tail=b''):
    h=[MAGIC_IN,1,len(rows),len(rows),48,64,0,0]
    for k,v in (overrides or {}).items():h[k]=v
    return struct.pack('<8Q',*h)+b''.join(struct.pack('<6Q',*r) for r in rows)+tail


def float_word(word):
    return struct.unpack('<d',struct.pack('<Q',word))[0]


def exact_word(value):
    if value==0:return 0
    candidate=float(value)
    if not math.isfinite(candidate) or F.from_float(candidate)!=value:
        raise ValueError('endpoint must be one exactly representable finite word')
    return struct.unpack('<Q',struct.pack('<d',candidate))[0]


def interval_row(mask, teacher, words):
    # Generic affine-score elimination, not the three HIA specialized branches.
    fixed=[F.from_float(float_word(w)) for w in words]
    slopes=[0,0,0,0,-1,1];constants=fixed+[F(0),F(0)]
    lo,hi,lop,hip=F(-1),F(1),False,False
    for j in range(6):
        if j==teacher or not mask&(1<<j):continue
        coefficient=slopes[teacher]-slopes[j]
        intercept=constants[teacher]-constants[j]
        strict=j<teacher
        if coefficient==0:
            if intercept<0 or (strict and intercept==0):return (0,0,4,1)
            continue
        endpoint=-intercept/coefficient
        if coefficient>0:
            if endpoint>lo:lo,lop=endpoint,strict
            elif endpoint==lo:lop=lop or strict
        else:
            if endpoint<hi:hi,hip=endpoint,strict
            elif endpoint==hi:hip=hip or strict
    empty=lo>hi or (lo==hi and (lop or hip))
    flags=int(lop)+2*int(hip)+4*int(empty)
    return exact_word(lo),exact_word(hi),flags,2 if empty else 0


def expected(wire, output_bytes):
    if type(wire) is not bytes or type(output_bytes) is not int or not 0<=output_bytes<=1<<20:
        raise ValueError('bounded immutable fixture inputs')
    untouched=b'\xa5'*output_bytes
    if len(wire)<64:return 1,untouched
    h=struct.unpack_from('<8Q',wire)
    if (h[0],h[1],h[4],h[5],h[6],h[7])!=(MAGIC_IN,1,48,64,0,0):return 2,untouched
    n=h[2]
    if not 1<=n<=MAX_N or n!=h[3]:return 3,untouched
    if len(wire)!=64+48*n or output_bytes!=64+32*n:return 1,untouched
    rows=[]
    for i in range(n):
        mask,teacher,*words=struct.unpack_from('<6Q',wire,64+48*i)
        if not 1<=mask<=63:return 16*(i+1)+4,untouched
        if teacher>5:return 16*(i+1)+5,untouched
        if not mask&(1<<teacher):return 16*(i+1)+6,untouched
        values=[float_word(w) for w in words]
        if not all(math.isfinite(v) for v in values):return 16*(i+1)+7,untouched
        if values[0]!=0:return 16*(i+1)+8,untouched
        rows.append((mask,teacher,words))
    body=[];empty=0;first=NONE
    for i,(mask,teacher,words) in enumerate(rows):
        record=interval_row(mask,teacher,words)
        if record[3]:
            empty+=1
            if first==NONE:first=i
        body.append(struct.pack('<4Q',*record))
    header=struct.pack('<8Q',MAGIC_OUT,1,n,n-empty,empty,first,32,1)
    return 0,header+b''.join(body)

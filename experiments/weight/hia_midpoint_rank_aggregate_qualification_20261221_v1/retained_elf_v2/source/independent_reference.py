"""SOURCE_ONLY independent exact references for the two proposed new entries.

No production/generator helper is imported. Fraction is used for the cut's
real-number definition; direct sets/intervals are used for allowed aggregation.
These functions have not been called. They are not an execution qualification.
"""
from fractions import Fraction
import struct

SIGN=1<<63
MAG=SIGN-1
LIMIT=(1023+508)<<52
ONE=0x3FF0000000000000
MAXR=0xFEFFFFFE
EMPTY=1
NONE=(1<<64)-1
CUT_IN=0x3156363254554348
CUT_OUT=0x3152363254554348
H26_IN=0x0031563632504648
AG_IN=0x3137343152474148
AG_OUT=0x3152343152474148

def _real(word):
    sign=-1 if word&SIGN else 1
    exponent=(word>>52)&2047
    mantissa=word&((1<<52)-1)
    if exponent:
        mantissa|=1<<52
        shift=exponent-1075
    else:
        shift=-1074
    if shift>=0:
        return Fraction(sign*(mantissa<<shift),1)
    return Fraction(sign*mantissa,1<<(-shift))

def _integer(value):
    if value.denominator!=1:
        raise ValueError("dyadic scaling was not integral")
    return value.numerator

def _slot(integer):
    if not 0<=integer<1<<1664:
        raise ValueError("reference magnitude outside26 limbs")
    return integer.to_bytes(208,"little")

def cut_reference(raw, output_before, work_before):
    """Return full low status/output/work; input is never changed."""
    if (type(raw) is not bytes or type(output_before) is not bytes or
        type(work_before) is not bytes or
        (len(raw),len(output_before),len(work_before))!=(64,544,1040)):
        return 1,output_before,work_before
    magic,version,size,mode,t,aux,lo,hi=struct.unpack("<8Q",raw)
    if (magic,version,size)!=(CUT_IN,1,64) or mode not in (0,1):
        return 2,output_before,work_before
    if t&MAG>=LIMIT:
        return 3,output_before,work_before
    if (mode==0 and aux&MAG>ONE) or (mode==1 and aux&MAG>=LIMIT):
        return 4,output_before,work_before
    if not 0<=lo<=hi<=MAXR:
        return 5,output_before,work_before
    output=bytearray(544)
    if mode==0 and aux&MAG==0:
        winning=(hi<<32)|lo if _real(t)<=0 else EMPTY
        output[:64]=struct.pack("<8Q",CUT_OUT,1,1,1,0,winning,0,0)
        return 0,bytes(output),bytes(1040)
    previous=(SIGN|1) if t&MAG==0 else (t+1 if t&SIGN else t-1)
    midpoint=(_real(previous)+_real(t))/2
    closed=(t&1)==0
    m=_integer(abs(midpoint)*(1<<1075))
    it=_integer(abs(_real(t))*(1<<1074))
    c=0
    if mode==0:
        h=_real(aux)
        numerator=_integer(midpoint*(1<<1075))
        denominator=_integer(2*abs(h)*(1<<1074))
        le=h<0
        if le:
            numerator=-numerator
    else:
        c=_integer(2*abs(_real(aux))*(1<<1074))
        numerator=_integer((midpoint-_real(aux))*(1<<1075))
        denominator=1<<1075
        le=False
    negative=int(numerator<0)
    magnitude=abs(numerator)
    if magnitude.bit_length()>1584 or not 0<denominator<=1<<1075:
        raise ValueError("reference precondition capacity contradiction")
    control=negative|(int(closed)<<1)|(int(le)<<2)
    output[:64]=struct.pack("<8Q",CUT_OUT,1,1,0,previous,control,
                            magnitude.bit_length(),denominator.bit_length())
    output[64:128]=struct.pack("<8Q",H26_IN,1,480,26,control,lo,hi,0)
    output[128:336]=_slot(magnitude)
    output[336:544]=_slot(denominator)
    work=_slot(m)+_slot(it)+_slot(c)+_slot(magnitude)+_slot(denominator)
    return 0,bytes(output),work

def _unpack_interval(word):
    return None if word==EMPTY else (word&0xFFFFFFFF,word>>32)

def _pack_interval(interval):
    return EMPTY if interval is None else (interval[1]<<32)|interval[0]

def _complement(domain,winning):
    if winning is None:
        return domain
    if winning==domain:
        return None
    if winning[0]==domain[0]:
        return winning[1]+1,domain[1]
    return domain[0],winning[0]-1

def _local(domain,legal,allowed,target,winner,winning):
    if not legal&(1<<target):
        return domain if allowed&(1<<winner) else None
    if winner==255:
        return domain if allowed&(1<<target) else None
    target_in=bool(allowed&(1<<target))
    winner_in=bool(allowed&(1<<winner))
    if target_in and winner_in:
        return domain
    if not target_in and not winner_in:
        return None
    return winning if target_in else _complement(domain,winning)

def _accumulate(domain,intervals):
    lower,upper=domain
    low_witness=high_witness=NONE
    empty=[]
    for state,local in enumerate(intervals):
        if local is None:
            empty.append(state)
        else:
            if local[0]>lower:
                lower,low_witness=local[0],state
            if local[1]<upper:
                upper,high_witness=local[1],state
    first=empty[0] if empty else NONE
    result=None if empty or lower>upper else (lower,upper)
    return (lower,upper,low_witness,high_witness,len(empty),first,
            _pack_interval(result))

def aggregate_reference(raw,output_before,work_before):
    if (type(raw) is not bytes or type(output_before) is not bytes or
        type(work_before) is not bytes or not 64<=len(raw)<=10272 or
        not 192<=len(output_before)<=10400 or len(work_before)!=128):
        return 1,output_before,work_before
    magic,version,size,n,coordinate,lo,hi,reserved=struct.unpack_from("<8Q",raw)
    if ((magic,version,size,reserved)!=(AG_IN,1,len(raw),0) or
        not 1<=n<=319 or not 0<=coordinate<147 or not 0<=lo<=hi<=MAXR):
        return 2,output_before,work_before
    if len(raw)!=64+32*n or len(output_before)!=192+32*n:
        return 3,output_before,work_before
    target=coordinate//49+1
    domain=(lo,hi)
    records=[]
    # Validate all raw rows before constructing any returned writable bytes.
    for i in range(n):
        state,masks,winner,packed=struct.unpack_from("<4Q",raw,64+32*i)
        legal,inner,outer=masks&63,(masks>>8)&63,(masks>>16)&63
        if (state!=i or masks&~0x003F3F3F or not legal or not inner or not outer or
            inner&outer!=inner or outer&legal!=outer):
            return 4,output_before,work_before
        others=legal&~(1<<target)
        winning=_unpack_interval(packed)
        if not others:
            if not legal&(1<<target) or winner!=255 or winning!=domain:
                return 4,output_before,work_before
        else:
            if not 0<=winner<6 or not others&(1<<winner):
                return 4,output_before,work_before
            if not legal&(1<<target):
                if packed!=EMPTY:
                    return 4,output_before,work_before
            elif winning is not None:
                a,b=winning
                if not lo<=a<=b<=hi or (a!=lo and b!=hi):
                    return 4,output_before,work_before
        records.append((legal,inner,outer,winner,winning))
    inner_locals=[];outer_locals=[]
    output=bytearray(len(output_before))
    for i,(legal,inner,outer,winner,winning) in enumerate(records):
        li=_local(domain,legal,inner,target,winner,winning)
        lo_=_local(domain,legal,outer,target,winner,winning)
        if li is not None and (lo_ is None or not lo_[0]<=li[0]<=li[1]<=lo_[1]):
            raise ValueError("reference inner/outer containment contradiction")
        inner_locals.append(li);outer_locals.append(lo_)
        output[192+32*i:192+32*(i+1)]=struct.pack(
            "<4Q",i,_pack_interval(li),_pack_interval(lo_),
            int(li is None)|(int(lo_ is None)<<1))
    inner=_accumulate(domain,inner_locals)
    outer=_accumulate(domain,outer_locals)
    header=[AG_OUT,1,1,n,coordinate,_pack_interval(domain),
            *inner,*outer,n,0,0,0]
    assert len(header)==24
    output[:192]=struct.pack("<24Q",*header)
    work=struct.pack("<8Q",*inner[:6],0,0)+struct.pack("<8Q",*outer[:6],0,0)
    return 0,bytes(output),work

"""Finite binary64 words as an exact rational grid. No float arithmetic."""
from fractions import Fraction as F

SIGN=1<<63
MAX=0x7fefffffffffffff
FRAC=(1<<52)-1

def require(ok, message):
    if not ok:
        raise ValueError(message)

def value(bits):
    require(type(bits) is int and 0<=bits<1<<64, "uint64 word")
    exponent=(bits>>52)&2047
    require(exponent!=2047, "finite binary64 word")
    mantissa=bits&FRAC
    if exponent:
        mantissa|=1<<52
        power=exponent-1023-52
    else:
        power=-1074
    v=F(mantissa<<power) if power>=0 else F(mantissa,1<<(-power))
    return -v if bits&SIGN else v

def _floor_positive(x):
    require(type(x) is F and x>=0, "nonnegative Fraction")
    if x>=value(MAX):
        return MAX
    if not x:
        return 0
    n,d=x.numerator,x.denominator
    e=n.bit_length()-d.bit_length()
    if e>=0:
        if n<d<<e:e-=1
    elif n<<(-e)<d:
        e-=1
    if e < -1022:
        return (n<<1074)//d
    shift=e-52
    m=n//(d<<shift) if shift>=0 else (n<<(-shift))//d
    require((1<<52)<=m<(1<<53), "normal significand range")
    return ((e+1023)<<52)|(m-(1<<52))

def floor_word(x):
    require(type(x) is F, "Fraction grid endpoint")
    if x>=0:
        return _floor_positive(x)
    y=-x
    bits=_floor_positive(y)
    if value(bits)!=y:
        if bits==MAX:
            return None
        bits+=1
    return bits|SIGN

def ceil_word(x):
    require(type(x) is F, "Fraction grid endpoint")
    if x<=0:
        return _floor_positive(-x)|SIGN if x else 0
    bits=_floor_positive(x)
    if value(bits)!=x:
        return None if bits==MAX else bits+1
    return bits

def next_up(bits):
    value(bits)
    if bits==MAX:
        return None
    if bits&SIGN:
        return 1 if bits==SIGN else bits-1
    return bits+1

def next_down(bits):
    value(bits)
    if bits==(MAX|SIGN):
        return None
    if bits&SIGN:
        return bits+1
    return SIGN|1 if bits==0 else bits-1

def inside(x, lo, hi, lo_closed, hi_closed):
    return ((x>lo or lo_closed and x==lo) and
            (x<hi or hi_closed and x==hi))

def representative(lo, hi, lo_closed, hi_closed, preferred):
    """Closest allowed finite word to preferred. Preserve its signed zero."""
    require(type(lo) is F and type(hi) is F and lo<=hi, "ordered rational interval")
    require(type(lo_closed) is bool and type(hi_closed) is bool, "closure booleans")
    p=value(preferred)
    if inside(p,lo,hi,lo_closed,hi_closed):
        return preferred
    if p<=lo:
        b=ceil_word(lo)
        if b is not None and value(b)==lo and not lo_closed:
            b=next_up(b)
    else:
        b=floor_word(hi)
        if b is not None and value(b)==hi and not hi_closed:
            b=next_down(b)
    return b if b is not None and inside(value(b),lo,hi,lo_closed,hi_closed) else None

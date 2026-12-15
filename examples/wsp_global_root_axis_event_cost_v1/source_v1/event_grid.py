"""All finite binary64 words, including both zeros, in an exact monotone order.

This orders the reference model's stored parameter words. It does not emulate
NumPy matvec or the separately rounded bias addition.
"""
from fractions import Fraction as F
from binary64_grid import value, ceil_word, SIGN, MAX, require

SIZE=2*(MAX+1)
RADIUS=F(1,16)

def rank(bits):
    value(bits)
    return MAX-(bits&(SIGN-1)) if bits&SIGN else MAX+1+bits

def word(key):
    require(type(key) is int and 0<=key<SIZE,"finite-word rank")
    return (SIGN|(MAX-key)) if key<=MAX else key-MAX-1

def first_rank(x,strict=False):
    """First rank with value >= x, or > x if strict; SIZE is an empty suffix."""
    require(type(x) is F and type(strict) is bool,"exact threshold and tie")
    if x==0:
        return rank(1) if strict else rank(SIGN)
    b=ceil_word(x)
    if b is None:return SIZE
    v=value(b)
    require(v>=x,"upward rational grid enclosure")
    k=rank(b)
    return k+1 if strict and v==x else k

def domain(parent):
    b=value(parent)
    lo=first_rank(b-RADIUS)
    hi=first_rank(b+RADIUS,True)-1
    k=rank(parent)
    require(0<=lo<=k<=hi<SIZE,"nonempty closed R=1/16 finite domain")
    require(b-RADIUS<=value(word(lo))<=value(word(hi))<=b+RADIUS,
            "both closed endpoints inside exact box")
    if lo:require(value(word(lo-1))<b-RADIUS,"lower endpoint is first")
    if hi+1<SIZE:require(value(word(hi+1))>b+RADIUS,"upper endpoint is last")
    return {"parent_word_hex":f"{parent:016x}","parent_rank":k,
        "radius_exact":str(RADIUS),"lower_rank":lo,"upper_rank":hi,
        "lower_word_hex":f"{word(lo):016x}","upper_word_hex":f"{word(hi):016x}",
        "lower_value_exact":str(value(word(lo))),"upper_value_exact":str(value(word(hi))),
        "finite_word_count":hi-lo+1,"includes_negative_zero":lo<=rank(SIGN)<=hi,
        "includes_positive_zero":lo<=rank(0)<=hi}

def representative(lo,hi,parent):
    """Nearest original parameter in rank order; original word wins when present."""
    require(type(lo) is int and type(hi) is int and 0<=lo<=hi<SIZE,"rank interval")
    k=rank(parent)
    return word(min(max(k,lo),hi))

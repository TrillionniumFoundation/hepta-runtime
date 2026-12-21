"""SOURCE_ONLY full-finite-rank binary search, independent of target quotient.

No import of the generator, target layout, scalar/limb algorithms or original
Arithmetic. No calls on import. Future qualification explicitly counts calls.
"""
import struct

SIGN = 0x8000000000000000
MAG = 0x7fffffffffffffff
MAX_FINITE_MAG = 0x7fefffffffffffff
MAX_RANK = 2 * MAX_FINITE_MAG
BOUND = 1531 << 52


def exact_units(word):
    e=(word>>52)&2047; frac=word&((1<<52)-1)
    if e==2047: raise ValueError('nonfinite')
    n=frac if e==0 else ((1<<52)|frac) << (e-1)
    return -n if word&SIGN else n


def rank_word(rank):
    if not 0<=rank<=MAX_RANK: raise ValueError('finite numeric rank')
    if rank<MAX_FINITE_MAG:return SIGN|(MAX_FINITE_MAG-rank)
    return rank-MAX_FINITE_MAG


def evaluate(wire, original_output, original_work):
    """Return status/full output/full workspace/reference comparator count."""
    if (len(wire),len(original_output),len(original_work))!=(64,64,832):
        return 1,original_output,original_work,0
    h=struct.unpack('<8Q',wire)
    if h[0]!=0x0031563436414948 or h[1]!=1 or h[2]!=64 or h[5:]!=(0,0,0):
        return 2,original_output,original_work,0
    t,c=h[3:5]
    if (t&MAG)>=BOUND:return 3,original_output,original_work,0
    if (c&MAG)>=BOUND:return 4,original_output,original_work,0
    # Express the predecessor by the full numeric-order rank, independent of
    # the target's conditional raw +/-1 implementation.
    tr=MAX_FINITE_MAG-(t&MAG) if t&SIGN else MAX_FINITE_MAG+t
    p=rank_word(tr-1)
    it,ip,ic=exact_units(t),exact_units(p),exact_units(c)
    n=ip+it-2*ic;closed=(t&1)==0
    lo,hi,calls=0,MAX_RANK,0
    while lo<hi:
        mid=(lo+hi)//2
        lhs=2*exact_units(rank_word(mid));calls+=1
        yes=lhs>=n if closed else lhs>n
        if yes:hi=mid
        else:lo=mid+1
    result=rank_word(lo)
    # Output bookkeeping derived after the independent result search.
    magnitude=abs(n);nb=magnitude.bit_length();k=max(nb-53,1)
    quotient,remainder=divmod(magnitude,1<<k);exact=remainder==0
    flags=int(closed)|(int(n<0)<<1)|(int(n==0)<<2)|(int(exact)<<3)
    out=struct.pack('<8Q',0x0031523436414948,1,1,result,p,flags,nb,(k<<53)|quotient)
    values=(abs(ip+it),abs(it),2*abs(ic),magnitude)
    work=b''.join(x.to_bytes(208,'little') for x in values)
    assert len(work)==832 and calls<=64
    return 0,out,work,calls

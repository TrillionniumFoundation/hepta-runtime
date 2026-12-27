"""Independent rational envelope checks and exact fused/unfused tree enumeration."""
from fractions import Fraction as F
from functools import lru_cache
from itertools import product
from collections import Counter
from array import array
from struct import pack,unpack
import math

SIGN=1<<31
@lru_cache(maxsize=1024)
def pow2(k):
    return F(2)**k


def words(b):
    return array('I',b)


def word(v):
    z=unpack('<I',pack('<f',float(v)))[0]
    if value(z)!=v:
        raise ValueError('unrepresentable')
    return z


def raw(xs):
    return words([word(v) for v in xs]).tobytes()


@lru_cache(maxsize=16384)
def value(w):
    f=unpack('<f',pack('<I',w))[0]
    if not math.isfinite(f):
        raise ValueError('nonfinite')
    return F(f)


def log_up(z):
    m=z.numerator.bit_length()-z.denominator.bit_length()
    return m+int(z>pow2(m))


def bounds(z):
    if not z:
        return None
    q=abs(z)
    n=q.numerator
    return (n&-n).bit_length()-q.denominator.bit_length(),log_up(q)


def enclose(layer,env,src,strict):
    rows=len(layer.dst)
    old,new=words(layer.old),words(layer.new)
    if layer.old_bias is not None:
        bias,b2=words(layer.old_bias),words(layer.new_bias)
    n=len(env)
    out=[]
    count=0
    for j,d in enumerate(layer.dst):
        terms=[]
        for i in range(n+int(layer.old_bias is not None)):
            a,b=(old[j*n+i],new[j*n+i]) if i<n else (bias[j],b2[j])
            e=src[i] if i<n else 0
            u,v=value(a),value(b)
            if (a^b)&SIGN or u*pow2(d-e)!=v:
                raise ValueError('not_dyadic')
            x=env[i] if i<n else (0,0)
            if not u or not x:
                continue
            l,h=bounds(u)
            terms.append((l+x[0],h+x[1]))
        if not terms:
            out.append(None)
            count+=1
            continue
        l=min(low for low,hi in terms)
        top=max(hi for low,hi in terms)
        unit=pow2(top-32)
        total=sum(math.ceil(pow2(hi)/unit) for low,hi in terms)*unit
        q=log_up(total)
        aligned=l+min(d,0)>=-149
        exact=aligned and q-l<=24
        if not aligned and d:
            raise ValueError('lattice')
        upper=q if exact else (q+1 if aligned else max(q,-128)+2)
        if upper+max(0,d)>127:
            raise ValueError('overflow')
        if strict and not exact:
            raise ValueError('order')
        count+=int(exact)
        out.append((max(-149,l),upper))
    return tuple(out),count


def analyze(pairs,env,strict=False):
    src=(0,)*len(env)
    exact=[]
    for layer in pairs:
        env,n=enclose(layer,env,src,strict)
        src=layer.dst
        exact.append(n)
    if any(src):
        raise ValueError('unclosed')
    return env,tuple(exact)


@lru_cache(maxsize=65536)
def round32(q,negative_zero=False):
    if not q:
        return SIGN if negative_zero else 0
    if q<0:
        return round32(-q)|SIGN
    m=q.numerator.bit_length()-q.denominator.bit_length()
    if pow2(m)>q:m-=1
    quantum=pow2(max(-149,m-23))
    rounded=round(q/quantum)*quantum
    if rounded>=pow2(128):
        raise OverflowError('binary32')
    return word(rounded)


def exact_product(a,b):
    p=value(a)*value(b)
    return p,not p and bool((a^b)&SIGN)


def plus(x,y):
    return round32(value(x)+value(y),x==y==SIGN)


def fused(raw,y):
    exact,negative_zero=raw
    return round32(exact+value(y),negative_zero and y==SIGN)


def reductions(paired,extra):
    """Return the joint output counts for equal schedules. +0 is compulsory."""
    raw=[(exact_product(a,b),exact_product(c,d)) for a,b,c,d in paired]
    n=len(raw)
    leaves=[(round32(*a),round32(*b)) for a,b in raw]+[(0,0)]+extra
    @lru_cache(maxsize=None)
    def walk(mask):
        if mask&(mask-1)==0:
            return {leaves[mask.bit_length()-1]:1}
        sub=(mask-1)&mask
        out=Counter()
        while sub:
            other=mask^sub
            if sub<other:
                for (a,b),n1 in walk(sub).items():
                    for (c,d),n2 in walk(other).items():
                        out[plus(a,c),plus(b,d)]+=n1*n2
                for u,v in ((sub,other),(other,sub)):
                    if u&(u-1)==0 and u.bit_length()<=n:
                        p,q=raw[u.bit_length()-1]
                        for (c,d),multiplicity in walk(v).items():
                            out[fused(p,c),fused(q,d)]+=multiplicity
            sub=(sub-1)&mask
        return out
    return walk((1<<len(leaves))-1)


def run_trees(pairs,x):
    outputs=Counter({(tuple(x),tuple(x)):1})
    for layer in pairs:
        old,new=words(layer.old),words(layer.new)
        if layer.old_bias is not None:
            bo,bn=words(layer.old_bias),words(layer.new_bias)
        nexts=Counter()
        for (u,v),mult in outputs.items():
            n=len(u)
            joint=[]
            for j in range(len(layer.dst)):
                prods=[(old[j*n+i],u[i],new[j*n+i],v[i]) for i in range(n)]
                extra=[] if layer.old_bias is None else [(bo[j],bn[j])]
                joint.append(reductions(prods,extra))
            for pair in product(*(r.items() for r in joint)):
                def post(z):
                    return 0 if layer.relu and z&SIGN else z
                a,b=zip(*(s for s,k in pair))
                dest=tuple(post(z) for z in a),tuple(post(z) for z in b)
                nexts[dest]+=mult*math.prod(k for s,k in pair)
        outputs=nexts
    return outputs

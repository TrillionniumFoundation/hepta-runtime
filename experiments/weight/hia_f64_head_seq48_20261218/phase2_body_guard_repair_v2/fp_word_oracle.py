"""Independent exact-integer IEEE word oracle; never evaluates host FP math.

Research operations are RNE with gradual underflow. Every NaN is canonical
0x7ff8000000000000. Infinities and signed zeros follow IEEE arithmetic. This
reference is an oracle, not the implementation executed by the native kernel.
"""
QNAN=0x7ff8000000000000
INF=0x7ff0000000000000
SIGN=1<<63

def decode(word,bits=64):
    width,ebits,bias=(52,11,1023) if bits==64 else (23,8,127)
    if type(word) is not int or not 0<=word<1<<bits: raise ValueError('exact unsigned input word')
    sign=word>>(bits-1);frac=word&((1<<width)-1);exp=(word>>width)&((1<<ebits)-1)
    if exp==(1<<ebits)-1: return ('nan' if frac else 'inf',sign,0,0)
    mant=frac if exp==0 else (1<<width)|frac
    power=1-bias-width if exp==0 else exp-bias-width
    return ('finite',sign,mant,power)

def rne_integer(n,shift):
    if shift<=0: return n<<(-shift)
    q,r=divmod(n,1<<shift);half=1<<(shift-1)
    return q+int(r>half or (r==half and (q&1)))

def round64(n,power,zero_sign=0):
    if n==0: return zero_sign<<63
    sign=int(n<0);n=abs(n)
    exponent=n.bit_length()-1+power
    unit=max(exponent-52,-1074)
    mant=rne_integer(n,unit-power)
    if mant==0: return sign<<63
    if mant>=1<<53:
        assert mant==1<<53
        mant>>=1;unit+=1
    exponent=mant.bit_length()-1+unit
    if exponent>1023: return (sign<<63)|INF
    if exponent>=-1022:
        assert mant.bit_length()==53
        return (sign<<63)|((exponent+1023)<<52)|(mant-2**52)
    assert unit==-1074 and mant<1<<52
    return (sign<<63)|mant

def add(a,b):
    ka,sa,ma,pa=decode(a);kb,sb,mb,pb=decode(b)
    if 'nan' in (ka,kb): return QNAN
    if ka=='inf' and kb=='inf': return QNAN if sa!=sb else (sa<<63)|INF
    if ka=='inf': return (sa<<63)|INF
    if kb=='inf': return (sb<<63)|INF
    p=min(pa,pb)
    n=((-ma if sa else ma)<<(pa-p))+((-mb if sb else mb)<<(pb-p))
    # Exact cancellation is +0 under RNE; -0 + -0 alone preserves -0.
    return round64(n,p,int(ma==mb==0 and sa==sb==1))

def mul(a,b):
    ka,sa,ma,pa=decode(a);kb,sb,mb,pb=decode(b);sign=sa^sb
    if 'nan' in (ka,kb): return QNAN
    if ka=='inf' or kb=='inf':
        if (ka=='finite' and ma==0) or (kb=='finite' and mb==0): return QNAN
        return (sign<<63)|INF
    n=ma*mb
    return round64(-n if sign else n,pa+pb,sign)

def widen(a):
    kind,sign,mant,power=decode(a,32)
    if kind=='nan': return QNAN
    if kind=='inf': return (sign<<63)|INF
    return round64(-mant if sign else mant,power,sign)

def exact_dyadic(word):
    kind,sign,mant,power=decode(word)
    if kind!='finite': raise ValueError('finite dyadic required')
    return (-mant if sign else mant),power

def head_row48(f32_weights,f32_bias,hidden64):
    if len(f32_weights)!=48 or len(hidden64)!=48: raise ValueError('fixed 48-term head')
    acc=0
    for w,h in zip(f32_weights,hidden64): acc=add(acc,mul(widen(w),h))
    return add(acc,widen(f32_bias))

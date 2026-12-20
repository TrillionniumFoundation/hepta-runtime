"""Emit clipped sigmoid and both terminal expressions, with explicit diagnostics."""
from belief_layout import *

def append_sigmoid(b, constants):
    hi=int(constants["ln2_hi_hex"],16);lo=int(constants["ln2_lo_hex"],16)
    inv=int(constants["inverse_ln2_hex"],16)
    coeffs=[int(v,16) for v in constants["taylor_coefficients_hex"]]
    if constants["order"]!=16 or len(coeffs)!=17:
        raise ValueError("one frozen degree16 polynomial")
    def band(x,n):
        return b.binary("bit.and",x,b.const(n,"u64"))
    def negate(x):
        return b.binary("bit.xor",x,b.const(SIGN,"u64"))
    def add(x,y):
        return b.op("f64.bits.add.rne",[x,y],"u64")
    def mul(x,y):
        return b.op("f64.bits.mul.rne",[x,y],"u64")
    def store(out,base,delta,value):
        at=base if delta==0 else b.add(base,b.const(delta))
        b.op("buffer.store.u64.le",[out,at,value])

    c=b.fn("b49_emit_sigmoid_record",[("z","u64"),("out","mutbuf"),("base","usize")],["write","trap"])
    magnitude=band(c["z"],MAG);sign=band(c["z"],SIGN)
    a=b.op("select",[b.cmp("gt",magnitude,b.const(CLIP_700,"u64")),
                     b.const(CLIP_700,"u64"),magnitude],"u64")
    clipped=b.binary("bit.or",sign,a)
    # The index is floor(RN(RN(a*invln2)+1/2)), not an integer cast of host FP.
    index_proxy=add(mul(a,b.const(inv,"u64")),b.const(HALF,"u64"))
    exponent=band(b.binary("int.shr.checked",index_proxy,b.const(52,"u64")),2047)
    shift=b.binary("int.sub.checked",b.const(1075,"u64"),exponent)
    significand=b.binary("bit.or",band(index_proxy,FRAC),b.const(1<<52,"u64"))
    n=b.binary("int.shr.checked",significand,shift)
    # For n<=1010, (2^52+n)-2^52 converts the integer exactly using retained RNE.
    encoded_integer=b.binary("bit.or",b.const(TWO52,"u64"),n)
    nf=add(encoded_integer,b.const(TWO52|SIGN,"u64"))
    high=mul(nf,b.const(hi,"u64"))
    residual_hi=add(negate(a),high)
    low=mul(nf,b.const(lo,"u64"))
    residual=add(residual_hi,low)
    polynomial=b.const(coeffs[16],"u64")
    for k in range(15,-1,-1):
        polynomial=add(b.const(coeffs[k],"u64"),mul(residual,polynomial))
    scale_exponent=b.binary("int.sub.checked",b.const(1023,"u64"),n)
    scale=b.binary("int.shl.checked",scale_exponent,b.const(52,"u64"))
    exp_negative_abs=mul(polynomial,scale)
    denominator=add(b.const(ONE,"u64"),exp_negative_abs)
    reciprocal=b.call("b49_reciprocal_one_two_rne",[denominator],"u64")
    negative_probability=mul(exp_negative_abs,reciprocal)
    probability=b.op("select",[b.cmp("ne",sign,b.const(0,"u64")),
                                negative_probability,reciprocal],"u64")
    twice=mul(b.const(TWO,"u64"),probability)
    minus=add(b.const(ONE,"u64"),negate(twice))
    plus=add(twice,b.const(ONE|SIGN,"u64"))
    values=[c["z"],clipped,n,residual,exp_negative_abs,denominator,probability,minus,plus]
    for i,value in enumerate(values):
        store(c["out"],c["base"],i*8,value)
    b.ret(b.const(0,"u32"));b.end()


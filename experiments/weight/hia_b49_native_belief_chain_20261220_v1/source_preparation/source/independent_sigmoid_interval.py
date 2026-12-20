"""Independent rational sigmoid enclosure, without ln2 reduction or native polynomial.

Use the alternating exp(-a/2048) series through degree33, then11 outward-rounded
fixed-point squarings. This is an accuracy oracle, never a model implementation.
"""
from fractions import Fraction as F
from belief_layout import MAG, SIGN, EXP, CLIP_700
from fp_word_oracle import exact_dyadic

PRECISION=192
SCALE=1<<PRECISION

def fraction_of_word(word):
    n,p=exact_dyadic(word)
    return F(n<<p,1) if p>=0 else F(n,1<<-p)

def _floor_scaled(v):
    return (v.numerator*SCALE)//v.denominator

def _ceil_scaled(v):
    n=v.numerator*SCALE
    return (n+v.denominator-1)//v.denominator

def interval_for_clipped_logit(word):
    if type(word) is not int or not 0<=word<1<<64 or word&EXP==EXP:
        raise ValueError("finite exact binary64 logit")
    a_word=min(word&MAG,CLIP_700)
    a=fraction_of_word(a_word)
    x=a/2048
    if not 0<=x<F(1,2):
        raise ValueError("fixed alternating-series range")
    term=F(1);partial=F(1);upper=None
    for k in range(1,34):
        term=term*x/k
        partial=partial-term if k&1 else partial+term
        if k==32:
            upper=partial
    lower=partial
    if not 0<lower<=upper<=1:
        raise ValueError("positive alternating exponential enclosure")
    lo,hi=_floor_scaled(lower),_ceil_scaled(upper)
    for unused in range(11):
        lo=(lo*lo)//SCALE
        hi=(hi*hi+SCALE-1)//SCALE
    if not 0<=lo<=hi<=SCALE:
        raise ValueError("outward exp(-a) interval")
    if word&SIGN:
        p_lo,p_hi=F(lo,SCALE+lo),F(hi,SCALE+hi)
    else:
        p_lo,p_hi=F(SCALE,SCALE+hi),F(SCALE,SCALE+lo)
    return {
        "probability":(p_lo,p_hi),
        "minus_terminal":(1-2*p_hi,1-2*p_lo),
        "plus_terminal":(2*p_lo-1,2*p_hi-1),
        "exp_negative_abs":(F(lo,SCALE),F(hi,SCALE)),
        "precision_bits":PRECISION,"alternating_degree":33,"outward_squarings":11,
    }

def absolute_error_upper(word, interval):
    exact=fraction_of_word(word)
    return max(abs(exact-interval[0]),abs(exact-interval[1]))


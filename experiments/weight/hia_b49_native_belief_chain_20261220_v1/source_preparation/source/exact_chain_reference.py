"""Independent integer IEEE execution reference plus separate transcendental enclosure."""
import json
import struct
from fractions import Fraction as F
import fp_word_oracle as ieee
from emit_constants_once import round_positive_normal, word_fraction
from independent_sigmoid_interval import interval_for_clipped_logit, absolute_error_upper
from belief_layout import *

def constants_from_bytes(raw):
    c=json.loads(raw)
    if c["schema"]!="hepta.b49.sigmoid-constants.v1" or c["order"]!=16:
        raise ValueError("frozen degree16 contract")
    return {**c,"hi":int(c["ln2_hi_hex"],16),"lo":int(c["ln2_lo_hex"],16),
            "inv":int(c["inverse_ln2_hex"],16),
            "coefficients":[int(v,16) for v in c["taylor_coefficients_hex"]]}

def sigmoid_record(z, c):
    if type(z) is not int or not 0<=z<1<<64 or z&EXP==EXP:
        raise ValueError("finite input word")
    sign=z&SIGN;a=min(z&MAG,CLIP_700);clipped=sign|a
    proxy=ieee.add(ieee.mul(a,c["inv"]),HALF)
    exp=(proxy>>52)&2047
    n=((proxy&FRAC)|(1<<52))>>(1075-exp)
    if not 0<=n<=1010:
        raise ValueError("proven range-index bound")
    # Exact rational conversion is deliberately different from the native magic-word conversion.
    nf=0 if n==0 else round_positive_normal(F(n))
    r=ieee.add(ieee.add(a^SIGN,ieee.mul(nf,c["hi"])),ieee.mul(nf,c["lo"]))
    poly=c["coefficients"][16]
    for k in range(15,-1,-1):
        poly=ieee.add(c["coefficients"][k],ieee.mul(r,poly))
    t=ieee.mul(poly,(1023-n)<<52)
    d=ieee.add(ONE,t)
    if not ONE<=d<=TWO:
        raise ValueError("proven reciprocal domain")
    # Direct arbitrary-integer rational division, not the target's53-round bit loop.
    reciprocal=round_positive_normal(1/word_fraction(d))
    neg=ieee.mul(t,reciprocal)
    p=neg if sign else reciprocal
    twice=ieee.mul(TWO,p)
    minus=ieee.add(ONE,twice^SIGN)
    plus=ieee.add(twice,ONE|SIGN)
    return (z,clipped,n,r,t,d,p,minus,plus)

def saved_head_record(weights, hidden49, c):
    if len(weights)!=49 or len(hidden49)!=49 or hidden49[48]!=ONE:
        raise ValueError("fixed saved-H head shape")
    if any(type(w) is not int or not 0<=w<1<<32 or w&0x7f800000==0x7f800000 for w in weights):
        raise ValueError("finite F32 parameter")
    if any(type(w) is not int or not 0<=w<1<<64 or w&MAG>ONE for w in hidden49):
        raise ValueError("finite bounded hidden")
    z=ieee.head_row48(weights[:48],weights[48],hidden49[:48])
    return sigmoid_record(z,c)

def independent_accuracy(record):
    intervals=interval_for_clipped_logit(record[0])
    p_error=absolute_error_upper(record[6],intervals["probability"])
    minus_error=absolute_error_upper(record[7],intervals["minus_terminal"])
    plus_error=absolute_error_upper(record[8],intervals["plus_terminal"])
    return {
        "probability_error_upper":p_error,
        "minus_terminal_error_upper":minus_error,
        "plus_terminal_error_upper":plus_error,
        "passed":p_error<F(1,1<<47) and max(minus_error,plus_error)<F(1,1<<46),
        "independent_series_degree":33,"independent_outward_squarings":11,
    }

def assemble_expected_output(header, records):
    h=struct.unpack_from("<8Q",header)
    if len(records)!=h[2] or len(header)!=HEADER_BYTES:
        raise ValueError("same complete ordered row set")
    out=struct.pack("<8Q",OUT_MAGIC,VERSION,h[2],OUT_ROW_BYTES,h[0],h[6],0,0)
    out+=header[64:96]+header[160:192]
    for record in records:
        if len(record)!=9:
            raise ValueError("complete diagnostic record")
        out+=struct.pack("<9Q",*record)
    return out


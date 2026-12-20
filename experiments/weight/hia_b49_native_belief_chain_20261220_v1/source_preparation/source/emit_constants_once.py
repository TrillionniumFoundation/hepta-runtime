"""Create frozen B49 sigmoid constants with exact rational bounds, once.

Only standard-library integer/rational arithmetic and source-file publication.
No model, native code, solver, training, NumPy, host exp, or floating arithmetic.
"""
from fractions import Fraction as F
from math import factorial
from pathlib import Path
import hashlib, json, os, time

ROOT = Path(__file__).resolve().parent
U = F(1, 1 << 53)
ETA = F(1, 1 << 1075)
LN2_HI = 0x3fe62e42fee00000
LN2_LO = 0x3dea39ef35793c76
INV_LN2 = 0x3ff71547652b82fe
ORDER = 16
SERIES_TERMS = 64

def word_fraction(word):
    sign = -1 if word >> 63 else 1
    e = (word >> 52) & 2047
    f = word & ((1 << 52) - 1)
    if e == 2047:
        raise ValueError("finite word required")
    m, power = (f, -1074) if e == 0 else ((1 << 52) | f, e - 1075)
    return sign * (F(m << power, 1) if power >= 0 else F(m, 1 << -power))

def round_positive_normal(value):
    """Exact nearest/ties-even coefficient conversion, without host float."""
    if not isinstance(value, F) or value <= 0:
        raise ValueError("positive rational")
    n, d = value.numerator, value.denominator
    e = n.bit_length() - d.bit_length()
    below = n < (d << e) if e >= 0 else (n << -e) < d
    if below:
        e -= 1
    shift = 52 - e
    a, b = (n << shift, d) if shift >= 0 else (n, d << -shift)
    q, r = divmod(a, b)
    q += int(2*r > b or (2*r == b and q & 1))
    if q == 1 << 53:
        q >>= 1
        e += 1
    if not (-1022 <= e <= 1023 and 1 << 52 <= q < 1 << 53):
        raise ValueError("normal coefficient domain")
    return ((e + 1023) << 52) | (q - (1 << 52))

def fraction_record(v):
    return {"numerator": str(v.numerator), "denominator": str(v.denominator)}

def derive():
    coeffs = [round_positive_normal(F(1, factorial(k))) for k in range(ORDER+1)]
    coefficient_checks = []
    for k, word in enumerate(coeffs):
        exact = F(1, factorial(k))
        relative = abs(word_fraction(word) - exact) / exact
        assert relative <= U
        coefficient_checks.append({"k": k, "word_hex": "%016x" % word,
                                   "relative_error": fraction_record(relative)})
    # ln(2)=2*atanh(1/3); all terms and the geometric tail are rational.
    lower = sum((F(2, (2*j+1)*3**(2*j+1)) for j in range(SERIES_TERMS)), F(0))
    tail = F(9, 4*(2*SERIES_TERMS+1)*3**(2*SERIES_TERMS+1))
    upper = lower + tail
    hi, lo, inv = map(word_fraction, (LN2_HI, LN2_LO, INV_LN2))
    assert F(69,100) < lower < upper < F(6932,10000)
    inverse_residual = max(abs(inv*lower-1), abs(inv*upper-1))
    assert inverse_residual <= U
    split_error = max(abs(hi+lo-lower), abs(hi+lo-upper))
    high_error = max(abs(hi-lower), abs(hi-upper))
    assert split_error < F(1, 1 << 85)
    # n=floor(RN(RN(a*inv)+1/2)), for 0<=a<=700.
    e_mul = U*700*inv + ETA
    e_add = U*(700*inv + e_mul + F(1,2)) + ETA
    index_error = 700*inverse_residual/lower + e_mul + e_add
    assert index_error < F(1, 1 << 40)
    assert 700*inv + e_mul + F(1,2) + e_add < 1011
    residual_bound = (F(1,2) + index_error)*upper
    assert residual_bound < F(347,1000)
    # n*hi is exactly representable: at most 32+10 significand bits.
    mantissa_hi = (1 << 52) | (LN2_HI & ((1 << 52)-1))
    assert mantissa_hi % (1 << 21) == 0
    assert (mantissa_hi >> 21).bit_length() + (1010).bit_length() <= 53
    high_sub_round = U*(residual_bound + 1010*high_error) + ETA
    low_product_round = U*1010*abs(lo) + ETA
    final_add_round = U*(residual_bound + 1010*split_error
                         + high_sub_round + low_product_round) + ETA
    reduced_error = 1010*split_error + high_sub_round + low_product_round + final_add_round
    assert reduced_error < U
    radius = F(7,20)
    assert residual_bound + reduced_error < radius
    # Horner: 16 products +16 additions, RN coefficients, gradual underflow.
    gamma32 = 32*U/(1-32*U)
    abs_series_bound = 1/(1-radius)
    polynomial_round = gamma32*(1+U)*abs_series_bound + 32*ETA/(1-32*U)
    coefficient_error = U*abs_series_bound
    taylor_tail = abs_series_bound * radius**17 / factorial(17)
    polynomial_relative = (polynomial_round + coefficient_error + taylor_tail)/(1-radius)
    assert polynomial_relative < 128*U
    assert 1-radius-(polynomial_round+coefficient_error+taylor_tail) > F(1,2)
    assert abs_series_bound+polynomial_round+coefficient_error+taylor_tail < 2
    # n=0 has r=-a. In that branch each Horner stage stays in (0,c_k],
    # so the final rounded polynomial is <=c_0=1, not merely <2.
    # For n>=1 the <2 bound gives P*2^-n<1. Thus t is always in (0,1].
    negative_horner_lower_checks=[]
    for k in range(15,-1,-1):
        ck=word_fraction(coeffs[k]);next_ck=word_fraction(coeffs[k+1])
        lower_stage=(ck-radius*next_ck*(1+U)-ETA)*(1-U)-ETA
        assert lower_stage>0
        negative_horner_lower_checks.append({"k":k,"positive_lower_bound":fraction_record(lower_stage)})
    # exp(E_r)<=1/(1-E_r). Binary exponent scaling is exact and normal.
    exp_relative = (1+128*U)/(1-reduced_error)-1
    assert exp_relative < 130*U
    probability_error = exp_relative/(4*(1-exp_relative)) + 4*U
    terminal_error = 2*probability_error + U + ETA
    assert probability_error < F(1, 1 << 47)
    assert terminal_error < F(1, 1 << 46)
    constants = {
        "schema": "hepta.b49.sigmoid-constants.v1",
        "order": ORDER, "ln2_hi_hex": "%016x" % LN2_HI,
        "ln2_lo_hex": "%016x" % LN2_LO, "inverse_ln2_hex": "%016x" % INV_LN2,
        "taylor_coefficients_hex": ["%016x" % v for v in coeffs],
        "reciprocal": "exact_u64_long_division_53_bits_RNE",
        "clip_absolute_hex": "4085e00000000000",
        "maximum_range_index": 1010,
        "probability_absolute_bound": {"numerator":"1","denominator":str(1 << 47)},
        "terminal_absolute_bound": {"numerator":"1","denominator":str(1 << 46)}
    }
    bounds = {name:fraction_record(value) for name,value in [
        ("unit_roundoff",U),("underflow_half_ulp",ETA),
        ("ln2_lower",lower),("ln2_upper",upper),("ln2_tail",tail),
        ("inverse_residual",inverse_residual),("split_error",split_error),
        ("range_index_error",index_error),("exact_reduced_argument_bound",residual_bound),
        ("reduced_argument_rounding_error",reduced_error),
        ("polynomial_relative_bound",polynomial_relative),
        ("exp_relative_bound",exp_relative),("probability_absolute_bound",probability_error),
        ("terminal_absolute_bound",terminal_error)]}
    proof = {
        "schema":"hepta.b49.sigmoid-exact-rational-constant-proof.v1",
        "passed":True,"ln2_series_terms":SERIES_TERMS,
        "coefficient_checks":coefficient_checks,"bounds":bounds,
        "negative_horner_stage_positivity":negative_horner_lower_checks,
        "reciprocal_domain_justification":"n=0: positive Horner stages <=c_k, final P<=1; n>=1: P<2 and exact scale<=1/2; hence 0<t<=1 and RN(1+t) in [1,2].",
        "scope":"Constants and arithmetic inequalities only. Assumes the retained RN64 primitive contract; no native qualification or checkpoint quality.",
        "new_model_native_solver_DP_training_calls":0,
        "new_coefficient_rational_roundings":17
    }
    return constants, proof

def write_new(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()
    with path.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    return {"path":path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def main():
    started=time.monotonic();cpu=time.process_time()
    claim=ROOT/"CONSTANT_PREPARATION_CLAIM.json"
    write_new(claim,{"key":"wsp601614-b49-sigmoid-constant-source-preparation-20261220-v1",
                    "automatic_retry":False,"native_or_model_calls":0})
    constants, proof=derive()
    c=write_new(ROOT/"CONSTANTS_FROZEN.json",constants)
    proof.update(constants=c,CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started)
    p=write_new(ROOT/"CONSTANT_EXACT_BOUND_RESULT.json",proof)
    print(json.dumps({"passed":True,"constants":c,"proof":p,"new_native_or_model_calls":0},sort_keys=True))

if __name__=="__main__":
    main()


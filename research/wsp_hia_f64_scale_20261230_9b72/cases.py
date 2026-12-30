"""Fixed public corpus from the prior unexecuted qualification design."""
from reference import SIGN, FRAC, ONE

def pow2(exponent):
    assert -1022 <= exponent <= 1023
    return (exponent + 1023) << 52

def all_cases():
    fractions = [0,1,2,3,4,5,7,15,(1<<20)-1,1<<20,(1<<32)-1,1<<32,(1<<51)-1,1<<51,FRAC-1,FRAC]
    magnitudes = fractions + [(e<<52)|f for e in [1,2,511,1022,1023,1024,2045,2046] for f in [0,1,FRAC]]
    half, tq = 0x3FE0000000000000, 0x3FE8000000000000
    ks = [0,SIGN,1,2,3,(1<<51)-1,1<<51,FRAC,1<<52,(1<<52)+1]
    ks += [pow2(-p) for p in [1,2,10,11,12,13,51,52,53,54,1021]]
    ks += [half-1,half+1,tq,tq-1,tq+1,ONE-2,ONE-1,ONE,pow2(-1021)-1,pow2(-1021)+1,pow2(-53)+1]
    assert len(magnitudes) == 40 and len(ks) == 32
    for sign in [0,SIGN]:
        for m in magnitudes:
            for k in ks:
                yield "boundary_grid", "", sign|m, k
    state = 0x9B72E7570CA32026
    mask64 = (1<<64)-1
    for i in range(2048):
        state = (6364136223846793005*state+1442695040888963407)&mask64
        w = (state&(SIGN|FRAC))|(((state>>52)%2047)<<52)
        state = (6364136223846793005*state+1442695040888963407)&mask64
        yield "fixed_integer_sequence", str(i), w, state%(ONE+1)
    mx = 0x7FEFFFFFFFFFFFFF
    normal = 1<<52
    named = [
        ("positive_zero",0,ONE),("negative_zero",SIGN,ONE),
        ("one_times_zero",ONE,0),("negative_times_zero",SIGN|ONE,0),
        ("one_times_negative_zero",ONE,SIGN),("two_negative_signs",SIGN|ONE,SIGN),
        ("two_negative_zeros",SIGN,SIGN),("minsub_half_even",1,half),
        ("negative_minsub_half",SIGN|1,half),("three_minsub_half",3,half),
        ("five_minsub_half",5,half),("negative_three_minsub_half",SIGN|3,half),
        ("max_sub_identity",FRAC,ONE),("min_normal_identity",normal,ONE),
        ("promote_subnormal",normal,ONE-1),("max_sub_half",FRAC,half),
        ("min_normal_half",normal,half),("below_underflow_tie",1,half-1),
        ("above_underflow_tie",1,half+1),("normal_carry",ONE+1,ONE-2),
        ("normal_tie_odd",ONE+1,tq),("normal_tie_even",ONE+3,tq),
        ("max_identity",mx,ONE),("extreme_exponents",mx,1),
        ("d106_below",0x3FC0000000000000,3),("d106_above",0x3FC8000000000000,3),
        ("d107_zero",0x3FB8000000000000,3),("max_below_identity",mx,ONE-1),
        ("max_half",mx,half),("negative_max_identity",SIGN|mx,ONE),
        ("two_min_sub",1,1),("max_sub_min_normal",FRAC,normal)]
    assert len(named) == 32
    for name,w,k in named:
        yield "named",name,w,k
    bad_magnitudes = [0x7FF0000000000000,0x7FF0000000000001,0x7FF8000000000000,0x7FFFFFFFFFFFFFFF]
    for sign in [0,SIGN]:
        for m in bad_magnitudes:
            for k in [0,SIGN,half,ONE]:
                yield "invalid","nonfinite_weight",sign|m,k
    bad_ks = [SIGN|1,SIGN|ONE,ONE+1,mx,0x7FF0000000000000,0xFFF0000000000000,0x7FF8000000000000,0xFFF0000000000001]
    for w in [0,SIGN,ONE,SIGN|mx]:
        for k in bad_ks:
            yield "invalid","invalid_scale",w,k

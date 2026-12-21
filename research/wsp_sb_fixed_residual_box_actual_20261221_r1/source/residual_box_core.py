"""Exact support function of the original box; no optimization or data I/O."""
from fractions import Fraction as F
from saved_bytes_io import need,rational
import exact_branch_core as exact

def sum_product(coefficients,values,constant,limits,counts):
    need(len(coefficients)==len(values)==147,'complete147 coordinates')
    total=constant
    for a,q in zip(coefficients,values):
        total=exact.add(total,exact.product(a,q,limits),limits)
        counts['support_function_scalar_products']+=1
    return total

def support_upper(coefficients,constant,center,limits,counts,budget):
    need(len(coefficients)==len(center)==147,'fixed147 physical Q coordinates')
    middle=sum_product(coefficients,center,constant,limits,counts)
    norm=F(0)
    for a in coefficients:norm=exact.add(norm,abs(a),limits)
    upper=exact.add(middle,exact.product(F(1,8),norm,limits),limits)
    # Mathematical extreme point only; not serialized as model parameters.
    corner_total=constant
    for a,q in zip(coefficients,center):
        corner=q+(F(1,8) if a>0 else -F(1,8) if a<0 else F(0))
        corner_total=exact.add(corner_total,exact.product(a,corner,limits),limits)
        counts['independent_box_corner_products']+=1
    need(corner_total==upper,'independent exact corner equals support-function maximum')
    budget()
    return middle,norm,upper

def decision(upper,constant,scale,strict,limits):
    need(scale>=0,'nonnegative unchanged matched multipliers')
    need(not strict or scale>0,'strict matched contribution has positive total weight')
    bare_upper=exact.add(upper,constant,limits)
    gamma=F(1,1<<20)
    gamma_upper=exact.add(bare_upper,-exact.product(gamma,scale,limits),limits)
    bare=bare_upper<0 or (strict and bare_upper==0)
    tightened=gamma_upper<0
    need(not bare or tightened,'bare box exclusion also excludes positive-margin subset')
    return {
        'gamma_box_excluded':tightened,'original_first_index_box_excluded':bare,
        'upper_plus_complete_C':rational(bare_upper),
        'upper_plus_C_minus_gamma_Lambda':rational(gamma_upper),
        'uniform_gamma':rational(gamma),'strict_matched_contribution_available':strict,
        'all_SB_or_root_safe_family_excluded':False,
        'unbounded_fixed_branch_excluded':False,
        'actual_F64_HIA_policy_impossibility_claimed':False,
    }

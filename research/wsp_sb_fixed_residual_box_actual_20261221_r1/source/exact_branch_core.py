"""Exact fixed-branch evidence only; no data or computation on import."""
from fractions import Fraction as F
from math import gcd
from q147_linear import UNIT, Q
from saved_bytes_io import need, rational

def bounded(value, limits):
    need(type(value) is F, 'exact Fraction')
    need(max(abs(value.numerator).bit_length(), value.denominator.bit_length())
         <= limits['maximum_retained_integer_bits'], 'retained rational bit budget')
    return value

def parse(pair, limits):
    need(type(pair) is list and len(pair) == 2 and all(type(x) is str for x in pair),
         'canonical rational pair')
    need(all(len(x)*4 <= limits['maximum_retained_integer_bits']+16 for x in pair),
         'bounded original integer text before conversion')
    n, d = int(pair[0], 16), int(pair[1], 16)
    need(hex(n) == pair[0] and hex(d) == pair[1] and d > 0, 'signed hex / positive denominator')
    need(max(abs(n).bit_length(),d.bit_length()) <= limits['maximum_retained_integer_bits'],
         'bounded original numerator and denominator before reduction')
    value = bounded(F(n, d), limits)
    need(value.numerator == n and value.denominator == d, 'reduced original fraction')
    return value

def product(a, b, limits):
    bounded(a, limits); bounded(b, limits)
    need(abs(a.numerator).bit_length()+abs(b.numerator).bit_length()
         <= limits['maximum_transient_integer_bits']
         and a.denominator.bit_length()+b.denominator.bit_length()
         <= limits['maximum_transient_integer_bits'], 'product transient bound')
    return bounded(a*b, limits)

def add(a, b, limits):
    bounded(a, limits); bounded(b, limits)
    need(max(abs(a.numerator).bit_length()+b.denominator.bit_length(),
             abs(b.numerator).bit_length()+a.denominator.bit_length())+1
         <= limits['maximum_transient_integer_bits']
         and a.denominator.bit_length()+b.denominator.bit_length()
         <= limits['maximum_transient_integer_bits'], 'sum transient bound')
    return bounded(a+b, limits)

def affine(terms, constant):
    out = tuple(terms) + (((147, constant),) if constant else ())
    need(out and all(type(j) is int and 0 <= j < 148 and type(v) is int and v
                     for j, v in out) and [j for j, _ in out] == sorted(set(j for j, _ in out)),
         'nonzero canonical affine integer vector')
    return out

def primitive(vector, limits):
    content = 0
    for _, value in vector:
        need(abs(value).bit_length() <= 4096, 'F64 affine grid coefficient ceiling')
        content = gcd(content, abs(value))
    need(content > 0, 'positive integer content')
    values = tuple((j, v//content) for j, v in vector)
    need(all(v == content*w for (_, v), (_, w) in zip(vector, values)), 'exact positive primitive division')
    def encode(sign):
        data = bytearray()
        for j, v in values:
            v *= sign
            magnitude = abs(v).to_bytes((abs(v).bit_length()+7)//8, 'big')
            need(len(magnitude) <= 512, 'bounded canonical coefficient')
            data.extend(j.to_bytes(2, 'big'))
            data.append(int(v < 0))
            data.extend(len(magnitude).to_bytes(2, 'big'))
            data.extend(magnitude)
        need(0 < len(data) <= limits['canonical_key_single_bytes'], 'canonical key byte ceiling')
        return bytes(data)
    return encode(1), encode(-1), content

def same_scaled(old_vector, new_vector, factor, limits):
    need(type(factor) is F and factor > 0, 'positive proportionality only')
    old, new = dict(old_vector), dict(new_vector)
    for j in sorted(set(old) | set(new)):
        need(F(old.get(j, 0)) == product(factor, F(new.get(j, 0)), limits),
             'full affine proportionality identity, including constant')

def opposing(first, second, limits):
    factor = F(first['content'], second['content'])
    a, b = dict(first['vector']), dict(second['vector'])
    for j in sorted(set(a) | set(b)):
        need(add(F(a.get(j,0)), product(factor,F(b.get(j,0)),limits),limits) == 0,
             'independent full affine cancellation')
    gamma = F(1, 1 << 20)
    upper = -product(gamma, add(F(1),factor,limits),limits)
    need(upper < 0, 'strict positive-margin contradiction')
    return {
        'first': first['descriptor'], 'second': second['descriptor'],
        'positive_second_multiplier': rational(factor),
        'identity': 'r_first + multiplier*r_second == 0',
        'coefficient_grid': 'integer * 2^-1074; coordinate147 is the affine constant',
        'first_affine_integer_terms': [[j,hex(v)] for j,v in first['vector']],
        'second_affine_integer_terms': [[j,hex(v)] for j,v in second['vector']],
        'uniform_margin_upper_bound': rational(upper),
        'uniform_margin_branch_excluded': True,
        'original_first_index_branch_excluded': bool(first['strict'] or second['strict']),
        'both_original_comparisons_weak': not (first['strict'] or second['strict']),
        'full_SB_or_root_family_excluded': False,
    }

def transferred_bound(constant, factor_sum, complete, strict_available, limits):
    bounded(constant,limits); bounded(factor_sum,limits)
    upper = add(constant, -product(F(1,1 << 20),factor_sum,limits),limits)
    margin = complete and upper < 0
    bare = complete and (constant < 0 or (constant == 0 and strict_available))
    return {
        'all_positive_weight_variable_rows_mapped': complete,
        'constant_contribution': rational(constant),
        'positive_scaled_multiplier_sum': rational(factor_sum),
        'uniform_margin_upper_bound': rational(upper),
        'some_positive_weight_mapped_row_is_originally_strict': strict_available,
        'uniform_margin_branch_excluded': margin,
        'original_first_index_branch_excluded': bare,
        'physical_Q_affine_identity_used': True,
        'eta_is_not_used_as_an_actual_unscaled_margin': True,
        'full_SB_or_root_family_excluded': False,
    }

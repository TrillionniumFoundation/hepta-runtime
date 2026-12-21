"""Pure host arithmetic qualification of the proposed HIA construction.

This is a simulator of the intended integer operations, not native evidence.
It is checked against the separately implemented direct-difference reference.
"""
from r4_layout import DIM, SUM_LIMBS, MAX_TERM_SHIFT
from r4_wire import need

MASK = (1 << 64) - 1


def u53_product(a, b, counts):
    need(type(a) is int and type(b) is int and 0 <= a < 1 << 53 and 0 <= b < 1 << 53, 'u53 operands')
    counts['u53_products'] += 1
    mask = (1 << 32) - 1
    a0, a1 = a & mask, a >> 32
    b0, b1 = b & mask, b >> 32
    p00, p01, p10, p11 = a0 * b0, a0 * b1, a1 * b0, a1 * b1
    need(p00 < 1 << 64 and p01 < 1 << 53 and p10 < 1 << 53 and p11 < 1 << 42, 'product range proof')
    t = (p00 >> 32) + p01 + p10
    lo = (p00 & mask) | ((t & mask) << 32)
    hi = p11 + (t >> 32)
    need(t < 1 << 54 and hi < 1 << 42, 'middle/high range proof')
    return lo, hi


def make_term(a, b, shift, counts):
    need(type(shift) is int and 0 <= shift <= MAX_TERM_SHIFT, 'term shift')
    lo, hi = u53_product(a, b, counts)
    out = [0] * SUM_LIMBS
    q, r = divmod(shift, 64)
    if r == 0:
        out[q], out[q + 1] = lo, hi
    else:
        out[q] = (lo << r) & MASK
        out[q + 1] = (lo >> (64 - r)) | ((hi << r) & MASK)
        out[q + 2] = hi >> (64 - r)
    counts['shifted_terms'] += 1
    return out


def wide(accumulator, term, subtract, counts):
    carry = 0
    for index in range(SUM_LIMBS):
        left, right = accumulator[index], term[index]
        if subtract:
            middle = (left - right) & MASK
            value = (middle - carry) & MASK
            carry = int(left < right or middle < carry)
        else:
            middle = (left + right) & MASK
            value = (middle + carry) & MASK
            carry = int(middle < left or value < middle)
        accumulator[index] = value
        counts['wide_limb_iterations'] += 1
    counts['wide_calls'] += 1
    return carry


def parts(word):
    exponent = (word >> 52) & 2047
    need(exponent != 2047, 'finite sparse input')
    fraction = word & ((1 << 52) - 1)
    return ((1 << 52) | fraction, exponent - 1, word >> 63) if exponent else (fraction, 0, word >> 63)


def full196_sparse(reference, candidate, counts):
    need(len(reference) == len(candidate) == DIM, 'full196 sparse calculation')
    accumulator = [0] * SUM_LIMBS
    for a, b in zip(reference, candidate):
        ma, sa, sign_a = parts(a)
        mb, sb, sign_b = parts(b)
        counts['f64_decompositions'] += 2
        for x, y, shift, subtract in ((ma, ma, 2 * sa, False),
                                      (mb, mb, 2 * sb, False),
                                      (ma, mb, sa + sb + 1, sign_a == sign_b)):
            term = make_term(x, y, shift, counts)
            need(wide(accumulator, term, subtract, counts) == 0, 'no overall carry or borrow')
        counts['coordinates'] += 1
    need(accumulator[-1] >> 46 == 0, '4206-bit envelope')
    return b''.join(word.to_bytes(8, 'little') for word in accumulator)


def fresh_counts():
    return {key: 0 for key in ('u53_products', 'shifted_terms', 'wide_calls',
                              'wide_limb_iterations', 'f64_decompositions', 'coordinates')}


def f32_exact_lift(word):
    need(type(word) is int and 0 <= word < 1 << 32, 'one F32 word')
    sign = (word >> 31) << 63
    exponent, fraction = (word >> 23) & 255, word & ((1 << 23) - 1)
    need(exponent != 255, 'finite F32 lift')
    if exponent:
        return sign | ((exponent + 896) << 52) | (fraction << 29)
    if not fraction:
        return sign
    high_bit = fraction.bit_length() - 1
    return sign | ((high_bit + 874) << 52) | ((fraction - (1 << high_bit)) << (52 - high_bit))


def fixed_unit_checks():
    counts = fresh_counts()
    values = [0, 1, (1 << 21) - 1, 1 << 21, (1 << 21) + 1,
              (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
              (1 << 52) - 1, 1 << 52, (1 << 53) - 1]
    shifts = [0, 1, 31, 32, 33, 63, 64, 65, 1074, 2045, 2046, 2047, 2098, 4089, 4090, 4091]
    products = 0
    terms = 0
    for a in values:
        for b in values:
            low, high = u53_product(a, b, counts)
            need((high << 64) | low == a * b, 'independent exact product')
            products += 1
            for shift in shifts:
                words = make_term(a, b, shift, counts)
                actual = int.from_bytes(b''.join(word.to_bytes(8, 'little') for word in words), 'little')
                need(actual == (a * b) << shift, 'independent shifted product')
                terms += 1
    capacity = 1 << (64 * SUM_LIMBS)
    wide_values = [0, 1, (1 << 64) - 1, 1 << 64, (1 << 128) - 1,
                   1 << 2152, (1 << 4206) - 1, capacity - 1]
    operations = 0
    for a in wide_values:
        for b in wide_values:
            aw = [(a >> (64 * i)) & MASK for i in range(SUM_LIMBS)]
            bw = [(b >> (64 * i)) & MASK for i in range(SUM_LIMBS)]
            for subtract in (False, True):
                out = list(aw)
                carry = wide(out, bw, subtract, counts)
                actual = int.from_bytes(b''.join(word.to_bytes(8, 'little') for word in out), 'little')
                exact = a - b if subtract else a + b
                need(actual == exact % capacity and carry == int(exact < 0 or exact >= capacity), 'independent carry/borrow')
                operations += 1
    return {'product_pairs': products, 'shifted_terms_checked': terms,
            'wide_operations_checked': operations, 'counts': counts,
            'native_calls': 0, 'model_calls': 0}

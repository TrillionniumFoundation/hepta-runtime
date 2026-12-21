"""Pure host limb construction; neither native execution nor floating GEMV."""
import struct
from head_layout import *
from head_wire import validate_frame

MASK = (1 << 64)-1
MODULUS = 1 << (64*LIMBS)


def limbs(number):
    return [(number >> (64*i)) & MASK for i in range(LIMBS)]


def number(words):
    return sum(word << (64*i) for i, word in enumerate(words))


def multiply(left, right, counts):
    if not 0 <= left < 1 << 24 or not 0 <= right < 1 << 53:
        raise ValueError('u24 times u53')
    low_part = left * (right & ((1 << 32)-1))
    high_part = left * (right >> 32)
    low = (low_part + ((high_part & ((1 << 32)-1)) << 32)) & MASK
    high = (high_part >> 32) + int(low < low_part)
    counts['u64_small_products'] += 2
    return low, high


def term(low, high, shift, counts):
    if not 0 <= shift <= MAX_PRODUCT_SHIFT or not 0 <= high < 1 << 13:
        raise ValueError('bounded product and shift')
    q, r = divmod(shift, 64)
    out = [0]*LIMBS
    if r == 0:
        out[q], out[q+1] = low, high
    else:
        out[q] = (low << r) & MASK
        out[q+1] = (low >> (64-r)) | ((high << r) & MASK)
        out[q+2] = high >> (64-r)
    counts['shifted_terms'] += 1
    return out


def accumulate(accumulator, right, subtract, counts):
    carry = 0
    for index in range(LIMBS):
        left = accumulator[index]
        if subtract:
            middle = (left-right[index]) & MASK
            value = (middle-carry) & MASK
            carry = int(left < right[index] or middle < carry)
        else:
            middle = (left+right[index]) & MASK
            value = (middle+carry) & MASK
            carry = int(middle < left or value < middle)
        accumulator[index] = value
        counts['wide_limb_steps'] += 1
    counts['wide_calls'] += 1
    return carry


def greater(left, right, counts):
    counts['signed_comparisons'] += 1
    if (left[-1] >> 63) != (right[-1] >> 63):
        return not bool(left[-1] >> 63)
    for index in range(LIMBS-1, -1, -1):
        counts['comparison_limb_steps'] += 1
        if left[index] != right[index]:
            return left[index] > right[index]
    return False


def parts(raw, fraction, exponent):
    e = (raw >> fraction) & ((1 << exponent)-1)
    m = raw & ((1 << fraction)-1)
    if e:
        m |= 1 << fraction
    return m, max(e, 1)-1, raw >> (fraction+exponent)


def q49(qwords, hidden, counts):
    accumulator = [0]*LIMBS
    for q, h in zip(qwords, hidden):
        mq, sq, nq = parts(q, 23, 8)
        mh, sh, nh = parts(h, 52, 11)
        low, high = multiply(mq, mh, counts)
        t = term(low, high, sq+sh, counts)
        accumulate(accumulator, t, nq != nh, counts)
    extension = accumulator[-1] >> (MAX_PARTIAL_BITS-64*(LIMBS-1))
    if extension not in (0, (1 << (64*LIMBS-MAX_PARTIAL_BITS))-1):
        raise ArithmeticError('signed partial envelope')
    counts['Q49_forms'] += 1
    return accumulator


def terminal(raw, counts):
    m, shift, negative = parts(raw, 52, 11)
    t = term(m, 0, shift+149, counts)
    accumulator = [0]*LIMBS
    accumulate(accumulator, t, bool(negative), counts)
    counts['terminal_lifts'] += 1
    return accumulator


def shadow(g, expected, sentinel, counts):
    qwords, rows = validate_frame(g, expected, len(sentinel))
    out = bytearray(len(sentinel))
    out[HEADER_BYTES:OUTPUT_HEADER_BYTES] = g[:HEADER_BYTES]
    all_safe, unsafe, comparisons_total = 1, 0, 0
    for index, row in enumerate(rows):
        learned = [q49(qwords[49*a:49*(a+1)], row['hidden'], counts) for a in range(3)]
        scores = [[0]*LIMBS, *learned, *(terminal(raw, counts) for raw in row['terminal'])]
        best = None
        comparisons = 0
        for action in range(ACTIONS):
            if not row['legal'] & (1 << action):
                continue
            if best is None:
                best = action
            else:
                comparisons += 1
                if greater(scores[action], scores[best], counts):
                    best = action
        safe = int(bool(row['safe'] & (1 << best)))
        all_safe &= safe
        unsafe += not safe
        comparisons_total += comparisons
        base = OUTPUT_HEADER_BYTES + index*OUTPUT_ROW_BYTES
        struct.pack_into('<8Q', out, base, index, row['group_id'], row['legal'], row['safe'], best, safe, comparisons, 0)
        for a, words in enumerate(learned):
            for j, value in enumerate(words):
                struct.pack_into('<Q', out, base+SCORE_AT+a*SLOT_BYTES+8*j, value)
        counts['rows'] += 1
    values = [DONE, VERSION, len(rows), SCALE, LIMBS, OUTPUT_ROW_BYTES, all_safe, len(rows),
              Q_WORDS, len(rows)*H_WORDS, len(rows)*2, len(rows)*Q_WORDS,
              len(rows)*Q_WORDS*2, comparisons_total, unsafe, len(rows)]
    struct.pack_into('<16Q', out, 0, *values)
    counts['completed_frames'] += 1
    return bytes(out)


def fresh_counts():
    return {key: 0 for key in ('u64_small_products', 'shifted_terms', 'wide_limb_steps',
        'wide_calls', 'signed_comparisons', 'comparison_limb_steps', 'Q49_forms',
        'terminal_lifts', 'rows', 'completed_frames')}


def fixed_primitive_checks():
    counts = fresh_counts()
    lefts = [0, 1, (1 << 12)-1, 1 << 12, (1 << 23)-1, 1 << 23, (1 << 24)-1]
    rights = [0, 1, (1 << 21)-1, 1 << 21, (1 << 32)-1, 1 << 32,
              (1 << 52)-1, 1 << 52, (1 << 53)-1]
    shifts = [0, 1, 31, 32, 33, 63, 64, 65, 149, 1022, 1171, 1215, 1216, 1275]
    product_pairs = shifted = 0
    for left in lefts:
        for right in rights:
            low, high = multiply(left, right, counts)
            if low + (high << 64) != left*right:
                raise AssertionError('direct Python product mismatch')
            product_pairs += 1
            for shift in shifts:
                if number(term(low, high, shift, counts)) != left*right << shift:
                    raise AssertionError('direct Python shifted product mismatch')
                shifted += 1
    unsigned = [0, 1, (1 << 64)-1, 1 << 64, (1 << 128)-1, 1 << 1223,
                (1 << 1357)-1, MODULUS-1]
    wide_checked = 0
    for left in unsigned:
        for right in unsigned:
            for subtract in (False, True):
                actual = limbs(left)
                carry = accumulate(actual, limbs(right), subtract, counts)
                exact = left-right if subtract else left+right
                if number(actual) != exact % MODULUS or carry != int(exact < 0 or exact >= MODULUS):
                    raise AssertionError('direct modulo/carry/borrow mismatch')
                wide_checked += 1
    signed = [-(1 << 1407), -(1 << 1357)+1, -(1 << 128), -(1 << 64), -1, 0,
              1, (1 << 64)-1, 1 << 64, (1 << 128)-1, (1 << 1357)-1, (1 << 1407)-1]
    compared = 0
    for left in signed:
        for right in signed:
            if greater(limbs(left % MODULUS), limbs(right % MODULUS), counts) != (left > right):
                raise AssertionError('direct signed comparison mismatch')
            compared += 1
    return {'product_pairs': product_pairs, 'shifted_products': shifted,
            'wide_add_subtract': wide_checked, 'signed_comparisons': compared, 'counts': counts}

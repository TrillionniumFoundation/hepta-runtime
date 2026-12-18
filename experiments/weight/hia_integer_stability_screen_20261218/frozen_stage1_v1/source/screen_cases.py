"""Frozen synthetic integer-predicate controls, not model or dot certificates.

Definitions only on import. Independent exact decoding uses the Python standard
library float.as_integer_ratio rather than duplicating the limb bit decoder.
"""
import struct
MAGIC = int.from_bytes(b'HGAMMA01', 'little')
GAMMA_DENOMINATOR = (1 << 53) - 100
WORKSPACE_BYTES = 4080
ROWS_BASE = 2416
SIGN = 1 << 63
F64_MAX = 0x7fefffffffffffff
F32_MAX = 0x7f7fffff
DECLARED_POSITIVE_CALLS = 14
DECLARED_REFUSAL_CALLS = 68
DECLARED_POSITIVE_ROWS = 9234
ORACLE_CALLS = 0
ORACLE_ROWS = 0


def wire(old, new, rows):
    assert len(old) == len(new) == 147
    return (struct.pack('<8Q', MAGIC, 1, len(rows), 147, 6, 56, WORKSPACE_BYTES, 0)
            + struct.pack('<294Q', *old, *new)
            + b''.join(struct.pack('<7Q', mask, *words) for mask, words in rows))


def exact_units(word, bits):
    value = struct.unpack('<f' if bits == 32 else '<d', struct.pack('<I' if bits == 32 else '<Q', word))[0]
    # as_integer_ratio rejects either infinity and every NaN.
    numerator, denominator = value.as_integer_ratio()
    scale = 149 if bits == 32 else 1074
    assert (1 << scale) % denominator == 0
    return numerator * ((1 << scale) // denominator)


def oracle(old, new, rows):
    global ORACLE_CALLS, ORACLE_ROWS
    ORACLE_CALLS += 1
    parent = [exact_units(w, 32) for w in old]
    candidate = [exact_units(w, 32) for w in new]
    errors = [0] * 6
    for action in range(1, 4):
        sl = slice((action - 1) * 49, action * 49)
        left, right = parent[sl], candidate[sl]
        difference = sum(abs(x - y) for x, y in zip(left, right))
        norm_sum = sum(map(abs, left)) + sum(map(abs, right))
        errors[action] = difference * GAMMA_DENOMINATOR + 100 * norm_sum
    result = bytearray()
    for mask, words in rows:
        ORACLE_ROWS += 1
        assert 0 < mask < 64 and len(words) == 6
        scores = [exact_units(w, 64) for w in words]
        legal = [a for a in range(6) if mask & (1 << a)]
        winner = max(legal, key=scores.__getitem__)
        stable = True
        for action in legal:
            if action == winner:
                continue
            left = (scores[winner] - scores[action]) * GAMMA_DENOMINATOR
            right = (errors[winner] + errors[action]) * (1 << 925)
            stable &= left > right if action < winner else left >= right
        result += bytes((winner, int(stable)))
    return bytes(result) + bytes(WORKSPACE_BYTES)


def power_word(exponent):
    assert -1074 <= exponent <= 1023
    return 1 << (exponent + 1074) if exponent < -1022 else (exponent + 1023) << 52


def fixtures():
    cases = []
    zero = [0] * 147

    def valid(name, old, new, rows):
        cases.append({'name': name, 'raw': wire(old, new, rows),
                      'output_bytes': 2 * len(rows) + WORKSPACE_BYTES,
                      'rows': len(rows), 'expected_status': 0,
                      'expected': oracle(old, new, rows), 'abi_override': None})

    def bad(name, raw, size, status, override=None):
        cases.append({'name': name, 'raw': raw, 'output_bytes': size,
                      'rows': 0, 'expected_status': status, 'abi_override': override})

    zero_rows = [(mask, tuple(SIGN if signs & (1 << a) else 0 for a in range(6)))
                 for signs in range(64) for mask in range(1, 64)]
    valid('all_signed_zero_patterns_all_masks', zero, zero, zero_rows)
    score_vectors = [
        (0, 1, 2, 3, 4, 5),
        (SIGN, SIGN | 1, SIGN | 2, SIGN | 3, SIGN | 4, SIGN | 5),
        tuple(power_word(e) for e in (-1074, -1022, -96, 0, 500, 1023)),
        tuple(power_word(e) | SIGN for e in (-1074, -1022, -96, 0, 500, 1023)),
        (F64_MAX, F64_MAX | SIGN, 0, SIGN, 1, SIGN | 1),
        (0x3ff0000000000000, 0x3fefffffffffffff, 0x3ff0000000000001, 0, SIGN | 1, 1),
        (0x0010000000000000, 0x000fffffffffffff, 0x0010000000000001, 0, SIGN, 1),
        (F64_MAX | SIGN, F64_MAX, 0x800fffffffffffff, 0x000fffffffffffff, 0, SIGN)]
    ordered = [(mask, words) for words in score_vectors for mask in range(1, 64)]
    valid('finite_boundary_score_order_all_masks', zero, zero, ordered)
    same = [0x3f800000 if i % 2 else 0xbf800000 for i in range(147)]
    valid('unchanged_nonzero_rows_retain_roundoff', same, same, [(mask, (0,) * 6) for mask in range(1, 64)])

    # These three F32-unit magnitudes sum exactly to G = 2^53 - 100.
    # D=S=G; E=G*2^53. A real score gap 2^-96 gives exact equality.
    equality_words = [0x0f7fffff, 0x037ffffc, 0x0000001c]
    gap = power_word(-96)
    for action in (1, 2, 3):
        candidate = zero.copy(); candidate[(action - 1) * 49:(action - 1) * 49 + 3] = equality_words
        rows = []
        for winner, loser in ((action, 0), (action, 4), (0, action), (4, action)):
            words = [0] * 6; words[winner] = gap
            rows.append(((1 << winner) | (1 << loser), tuple(words)))
        valid('exact_error_equality_single_head_' + str(action), zero, candidate, rows)
    for left, right in ((1, 2), (1, 3), (2, 3)):
        candidate = zero.copy()
        for action in (left, right):
            candidate[(action - 1) * 49:(action - 1) * 49 + 3] = equality_words
        rows = []
        for winner, loser in ((left, right), (right, left)):
            for negative_translation in (False, True):
                words = [0] * 6
                if negative_translation: words[loser] = power_word(-95) | SIGN
                else: words[winner] = power_word(-95)
                rows.append(((1 << winner) | (1 << loser), tuple(words)))
        valid('exact_error_equality_pair_' + str(left) + str(right), zero, candidate, rows)

    old_max = [F32_MAX] * 147; new_max = [F32_MAX | (1 << 31)] * 147
    extreme_rows = [(mask, score_vectors[4]) for mask in range(1, 64)]
    valid('max_F32_opposite_sign_norms', old_max, new_max, extreme_rows)
    valid('max_F32_unchanged_roundoff', old_max, old_max, extreme_rows)
    categories = [0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x00800000,
                  0x3f800000, 0xbf800000, F32_MAX, F32_MAX | (1 << 31)]
    mixed_old = [categories[i % len(categories)] for i in range(147)]
    mixed_new = [categories[(i * 3 + 1) % len(categories)] for i in range(147)]
    valid('mixed_F32_magnitudes_and_signs', mixed_old, mixed_new,
          [(mask, words) for words in score_vectors[:3] for mask in range(1, 64)])
    # 3 initial + 32*3 limb-boundary + 1 largest exponent = 100 distinct k.
    powers = [1, 52, 53] + [64 * j + d for j in range(1, 33) for d in (-1, 0, 1)] + [2097]
    borrow_rows = []
    for k in powers:
        word = power_word(k - 1074)
        borrow_rows.append((3, (1, word, 0, 0, 0, 0)))
        borrow_rows.append((3, (word | SIGN, 1 | SIGN, 0, 0, 0, 0)))
    valid('all_limb_boundary_borrow_chains', zero, zero, borrow_rows)
    maximum = [F64_MAX | SIGN] * 6; maximum[3] = F64_MAX
    valid('maximum_4096_rows_five_full_comparisons', old_max, new_max, [(63, tuple(maximum))] * 4096)

    base = wire(zero, zero, [(63, (0,) * 6)])
    size = 2 + WORKSPACE_BYTES
    def altered(offset, value, raw=base):
        out = bytearray(raw); struct.pack_into('<Q', out, offset, value); return bytes(out)
    for offset, value, label in [(0, 0, 'magic'), (8, 2, 'version'), (24, 146, 'weights'),
                                  (32, 5, 'actions'), (40, 48, 'row_width'),
                                  (48, 4079, 'workspace'), (56, 1, 'reserved')]:
        bad('reject_header_' + label, altered(offset, value), size, 1)
    for n in (0, 4097, (1 << 64) - 1):
        bad('reject_N_' + str(n), altered(16, n), size, 2)
    for n in (0, 63, 2415, len(base) - 1):
        bad('reject_input_extent_' + str(n), base[:n], size, 2)
    bad('reject_trailing_byte', base + b'\x00', size, 2)
    for n in (0, size - 1, size + 1):
        bad('reject_output_extent_' + str(n), base, n, 2)
    for position in (0, 146, 147, 293):
        for word in (0x7f800000, 0xff800000, 0x7fc00000, 0x7f800001):
            bad('reject_weight_' + str(position) + '_' + hex(word), altered(64 + 8 * position, word), size, 5)
    for position in (146, 293):
        bad('reject_F32_high_word_' + str(position), altered(64 + 8 * position, 1 << 32), size, 5)
    two = wire(zero, zero, [(63, (0,) * 6), (1, (0,) * 6)])
    for action in range(6):
        for word in (0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 0x7ff0000000000001):
            bad('reject_last_row_nonfinite_' + str(action) + '_' + hex(word),
                altered(ROWS_BASE + 56 + 8 + 8 * action, word, two), WORKSPACE_BYTES + 4, 4)
    for mask in (0, 64, (1 << 64) - 1):
        bad('reject_last_row_mask_' + str(mask), altered(ROWS_BASE + 56, mask, two), WORKSPACE_BYTES + 4, 3)
    for override, status in [('alias', 4), ('null_input', 2), ('null_output', 2), ('address_overflow', 3), ('extent_limit', 1)]:
        bad('reject_ABI_' + override, base, size, status << 32, override)
    assert len(cases) == DECLARED_POSITIVE_CALLS + DECLARED_REFUSAL_CALLS
    assert sum(c['expected_status'] == 0 for c in cases) == DECLARED_POSITIVE_CALLS
    assert sum(c['rows'] for c in cases) == DECLARED_POSITIVE_ROWS
    return cases

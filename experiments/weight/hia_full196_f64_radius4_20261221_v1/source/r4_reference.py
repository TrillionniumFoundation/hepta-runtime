"""Prepared independent full196 reference, not yet executed on any fixture.

IEEE decoding follows the already retained F64 grid contract. The reference
squares the complete differences directly with Python integers, independently
of the proposed HIA A^2+B^2-2AB sparse-product arithmetic. It neither parses JSON
nor accepts a partial Q147 vector. No model or compiler is imported.
"""
DIM = 196
GRID_POWER = 1074
SQUARED_GRID_POWER = 2148


def finite_grid(word):
    if type(word) is not int or not 0 <= word < 1 << 64:
        raise ValueError('one exact unsigned F64 word required')
    exponent = (word >> 52) & 2047
    fraction = word & ((1 << 52) - 1)
    if exponent == 2047:
        raise ValueError('finite F64 input required')
    magnitude = fraction if exponent == 0 else ((1 << 52) | fraction) << (exponent - 1)
    return -magnitude if word >> 63 else magnitude


def exact_full196(reference_words, candidate_words):
    if type(reference_words) not in (tuple, list) or type(candidate_words) not in (tuple, list):
        raise ValueError('fixed sequences of words required')
    if len(reference_words) != DIM or len(candidate_words) != DIM:
        raise ValueError('complete original-reference196 and candidate196 required')
    # Prevalidate the entire batch, including the last Belief bias, before sums.
    references = [finite_grid(w) for w in reference_words]
    candidates = [finite_grid(w) for w in candidate_words]
    total = sum((b - a) ** 2 for a, b in zip(references, candidates))
    if total.bit_length() > 4206:
        raise ArithmeticError('full finite-F64 proof envelope violated')
    return {
        'schema': 'hepta.full196-original-reference-f64-r4.exact-reference.v1',
        'checked_parameters': DIM,
        'sum_grid_squared_hex': format(total, 'x'),
        'grid_squared_denominator_power_of_two': SQUARED_GRID_POWER,
        'radius_squared': 16,
        'within_radius4': total <= (16 << SQUARED_GRID_POWER),
        'exact_sum_bytes_le': total.to_bytes(66 * 8, 'little'),
        'source_or_owner_identity_checked': False,
        'non_q_preservation_checked': False,
        'model_or_quality_admission': False,
    }

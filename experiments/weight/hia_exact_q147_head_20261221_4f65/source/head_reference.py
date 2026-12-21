"""Direct Fraction reference; does not import or emulate the HIA arithmetic."""
from fractions import Fraction
import struct
from head_layout import *
from head_wire import Refused, validate_frame


def ieee_fraction(raw, fraction_bits, exponent_bits):
    if type(raw) is not int or not 0 <= raw < 1 << (fraction_bits + exponent_bits + 1):
        raise ValueError('unsigned IEEE word')
    exponent = (raw >> fraction_bits) & ((1 << exponent_bits)-1)
    if exponent == (1 << exponent_bits)-1:
        raise ValueError('finite IEEE word')
    bias = (1 << (exponent_bits-1))-1
    mantissa = raw & ((1 << fraction_bits)-1)
    if exponent:
        mantissa += 1 << fraction_bits
        power = exponent-bias-fraction_bits
    else:
        power = 1-bias-fraction_bits
    value = Fraction(mantissa << power, 1) if power >= 0 else Fraction(mantissa, 1 << -power)
    return -value if raw >> (fraction_bits+exponent_bits) else value


def exact_reference(g, expected, sentinel, counts):
    counts['frame_calls'] += 1
    try:
        qwords, rows = validate_frame(g, expected, len(sentinel))
    except Refused as error:
        counts['refused_frames'] += 1
        return error.status, sentinel
    q = [ieee_fraction(raw, 23, 8) for raw in qwords]
    counts['F32_Fraction_decodes'] += Q_WORDS
    out = bytearray(len(sentinel))
    out[HEADER_BYTES:OUTPUT_HEADER_BYTES] = g[:HEADER_BYTES]
    all_safe = 1
    comparisons_total = unsafe = 0
    for index, row in enumerate(rows):
        h = [ieee_fraction(raw, 52, 11) for raw in row['hidden']]
        terminal = [ieee_fraction(raw, 52, 11) for raw in row['terminal']]
        counts['F64_Fraction_decodes'] += H_WORDS + 2
        learned = [sum((q[H_WORDS*a+j]*h[j] for j in range(H_WORDS)), Fraction(0)) for a in range(3)]
        counts['Fraction_products'] += Q_WORDS
        counts['Q49_forms'] += 3
        integer_scores = []
        for value in learned:
            scaled = value * (1 << SCALE)
            if scaled.denominator != 1 or abs(scaled.numerator) >= 1 << MAX_PARTIAL_BITS:
                raise ArithmeticError('exact common-grid capacity')
            integer_scores.append(scaled.numerator)
        scores = [Fraction(0), *learned, *terminal]
        legal = [a for a in range(ACTIONS) if row['legal'] & (1 << a)]
        best = max(legal, key=lambda a: (scores[a], -a))
        safe = int(bool(row['safe'] & (1 << best)))
        comparisons = len(legal)-1
        all_safe &= safe
        unsafe += not safe
        comparisons_total += comparisons
        base = OUTPUT_HEADER_BYTES + index*OUTPUT_ROW_BYTES
        struct.pack_into('<8Q', out, base, index, row['group_id'], row['legal'], row['safe'], best, safe, comparisons, 0)
        for a, value in enumerate(integer_scores):
            start = base+SCORE_AT+a*SLOT_BYTES
            out[start:start+SLOT_BYTES] = value.to_bytes(SLOT_BYTES, 'little', signed=True)
        counts['rows'] += 1
    header = [DONE, VERSION, len(rows), SCALE, LIMBS, OUTPUT_ROW_BYTES, all_safe, len(rows),
              Q_WORDS, len(rows)*H_WORDS, len(rows)*2, len(rows)*Q_WORDS,
              len(rows)*Q_WORDS*2, comparisons_total, unsafe, len(rows)]
    struct.pack_into('<16Q', out, 0, *header)
    counts['completed_frames'] += 1
    return 0, bytes(out)


def fresh_counts():
    return {key: 0 for key in ('frame_calls', 'refused_frames', 'completed_frames',
        'F32_Fraction_decodes', 'F64_Fraction_decodes', 'Fraction_products', 'Q49_forms', 'rows')}

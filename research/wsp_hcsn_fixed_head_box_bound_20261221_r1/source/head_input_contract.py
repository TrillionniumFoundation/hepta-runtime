"""Read exactly two pinned HCSNQ001 heads; do not decode body parameters."""
from fractions import Fraction
from bounded_support import need, identity

HEADER_BYTES = 198
HEAD_START = 806
BIAS_START = 1446
MODEL_BYTES = 1526
SHAPES = [(2, 4, 5, 20), (1, 8, 1, 8), (2, 8, 2, 16),
          (1, 24, 1, 24), (1, 8, 1, 8), (2, 8, 10, 80), (1, 10, 1, 10)]
# Exact IEEE words of the eleven public Rust schema constants, not model parameters.
CONSTANT_WORDS = [0xBFE0000000000000, 0x3FD0000000000000,
                  0x3FE0000000000000, 0x3FF0000000000000,
                  0x3FC999999999999A, 0x3FB999999999999A,
                  0xBFDCCCCCCCCCCCCD, 0xBFA999999999999A,
                  0x3FF8000000000000, 0x4000000000000000,
                  0x3FA999999999999A]


def expected_header():
    out = bytearray(b"HCSNQ001")
    for x in (1, 1, 7, 166, 1):
        out.extend(x.to_bytes(4, "big"))
    for x in (8, 4, 5, 10, 40, 8):
        out.extend(x.to_bytes(2, "big"))
    for x in CONSTANT_WORDS:
        out.extend(x.to_bytes(8, "little"))
    for rank, dim0, dim1, count in SHAPES:
        for x in (rank, dim0, dim1):
            out.extend(x.to_bytes(2, "big"))
        out.extend(count.to_bytes(4, "big"))
    need(len(out) == HEADER_BYTES, "original fixed header length")
    return bytes(out)


def finite_word_as_fraction(word):
    """Interpret stored binary64 exactly using integer bit fields, no FP operations."""
    sign = -1 if word >> 63 else 1
    exponent = (word >> 52) & 0x7FF
    mantissa = word & ((1 << 52) - 1)
    need(exponent != 0x7FF, "finite original head parameter")
    if exponent == 0:
        significand, shift = mantissa, -1074
    else:
        significand, shift = (1 << 52) | mantissa, exponent - 1075
    if shift >= 0:
        return Fraction(sign * significand * (1 << shift), 1)
    return Fraction(sign * significand, 1 << (-shift))


def decode_heads(inputs, counters):
    need(set(inputs) == {"raw", "aligned_teacher"}, "fixed model roles")
    header = expected_header()
    heads, projection = {}, {}
    for role in ("raw", "aligned_teacher"):
        raw = inputs[role]
        counters["checkpoint_header_validation_attempts"] += 1
        need(len(raw) == MODEL_BYTES and raw[:HEADER_BYTES] == header, "original HCSNQ001 schema")
        need(HEAD_START == HEADER_BYTES + 76 * 8 and BIAS_START == HEAD_START + 80 * 8,
             "original row-major W and offset positions")
        values = []
        for j in range(90):
            start = HEAD_START + 8 * j
            counters["head_parameter_words_decode_attempts"] += 1
            values.append(finite_word_as_fraction(int.from_bytes(raw[start:start + 8], "little")))
        heads[role] = {"W": [values[10 * i:10 * i + 10] for i in range(8)], "b": values[80:]}
        counters["checkpoint_heads_decoded"] += 1
        projection[role] = {"model": identity(raw), "head_suffix": identity(raw[HEAD_START:]),
                            "head_byte_range_half_open": [HEAD_START, MODEL_BYTES],
                            "readout_byte_range_half_open": [HEAD_START, BIAS_START],
                            "offset_byte_range_half_open": [BIAS_START, MODEL_BYTES],
                            "body_parameter_words_decoded": 0,
                            "head_parameter_words_decoded": 90}
    return heads, projection

"""Independent saved-cut arithmetic; no original HIA/reference/helper imports.

This module is SOURCE_ONLY until the frozen once-only request is admitted.
All numerical values below are Python integers.  No binary floating operation,
Fraction normalization, F32 projection, native load or native call is used.
"""
import struct

SIGN = 1 << 63
FRAC = (1 << 52) - 1
MAG = SIGN - 1
BOUND = (1023 + 508) << 52
ONE = 0x3FF0000000000000
MAX_RANK = 0xFEFFFFFE
INPUT_MAGIC = 0x3156363254554348
OUTPUT_MAGIC = 0x3152363254554348
PROJECT_MAGIC = 0x0031563632504648


def need(condition, message):
    if not condition:
        raise ValueError(message)


def scaled_integer(word, counts):
    """Exact signed value(word) * 2**1074 from the IEEE binary64 encoding."""
    need(type(word) is int and 0 <= word < 1 << 64, "one unsigned F64 word")
    exponent, fraction = (word >> 52) & 2047, word & FRAC
    need(exponent != 2047, "NaN and infinity are outside this contract")
    counts["finite_word_decodes"] += 1
    if exponent == 0:
        magnitude = fraction
        counts["subnormal_or_zero_decodes"] += 1
    else:
        magnitude = ((1 << 52) + fraction) << (exponent - 1)
        counts["normal_decode_shifts"] += 1
    counts["maximum_decoded_magnitude_bits"] = max(
        counts["maximum_decoded_magnitude_bits"], magnitude.bit_length())
    return -magnitude if word & SIGN else magnitude


def numeric_predecessor(word, counts):
    """One step in a monotone integer rank with the two zero words merged.

    This differs from the target's three-way raw-word predecessor branch.
    In particular predecessor(+0) == predecessor(-0) == -minsubnormal.
    """
    magnitude = word & MAG
    rank = SIGN - magnitude if word & SIGN else SIGN + magnitude
    before = rank - 1
    counts["numeric_predecessor_steps"] += 1
    return (SIGN | (SIGN - before)) if before < SIGN else before - SIGN


def new_counts():
    return dict(reference_intents=0, reference_returns=0,
                finite_word_decodes=0, subnormal_or_zero_decodes=0,
                normal_decode_shifts=0, numeric_predecessor_steps=0,
                signed_midpoint_additions=0, exact_doublings=0,
                bias_signed_subtractions=0, negative_H_numerator_negations=0,
                product_rows=0, bias_rows=0, slot_serializations=0,
                maximum_decoded_magnitude_bits=0, maximum_M_bits=0,
                maximum_T_bits=0, maximum_C_bits=0, maximum_N_bits=0,
                maximum_D_bits=0)


def derive_expected(wire, counts):
    """Derive full 544B output and full 1040B work from the actual 64B input.

    This fixed real-data contract contains 8901 nonzero-H product rows and
    192 bias rows.  A zero-H or malformed/domain-exceeding input stops the
    arithmetic checker; no out-of-domain result or replacement input is made.
    """
    counts["reference_intents"] += 1
    need(type(wire) is bytes and len(wire) == 64, "full saved 64-byte cut input")
    magic, version, length, mode, q, auxiliary, lower, upper = struct.unpack("<8Q", wire)
    need((magic, version, length) == (INPUT_MAGIC, 1, 64), "original cut wire header")
    need(mode in (0, 1), "product or bias mode")
    need((q & MAG) < BOUND, "finite strict |q| < 2**508")
    need(0 <= lower <= upper <= MAX_RANK, "original finite F32 rank domain")
    if mode == 0:
        need(0 < (auxiliary & MAG) <= ONE, "fixed real input: 0 < |H| <= 1")
    else:
        need((auxiliary & MAG) < BOUND, "finite strict |prefix48| < 2**508")

    previous = numeric_predecessor(q, counts)
    ip = scaled_integer(previous, counts)
    iq = scaled_integer(q, counts)
    ia = scaled_integer(auxiliary, counts)
    signed_midpoint = ip + iq
    counts["signed_midpoint_additions"] += 1
    twice_auxiliary = ia << 1
    counts["exact_doublings"] += 1
    if mode == 0:
        counts["product_rows"] += 1
        negative_H = ia < 0
        numerator = -signed_midpoint if negative_H else signed_midpoint
        counts["negative_H_numerator_negations"] += int(negative_H)
        denominator = abs(twice_auxiliary)
        constant = 0
        less_equal = int(negative_H)
    else:
        counts["bias_rows"] += 1
        numerator = signed_midpoint - twice_auxiliary
        counts["bias_signed_subtractions"] += 1
        denominator = 1 << 1075
        constant = abs(twice_auxiliary)
        less_equal = 0

    values = (abs(signed_midpoint), abs(iq), constant, abs(numerator), denominator)
    # The input bounds imply M < 2**1583, T < 2**1582, C < 2**1583,
    # |N| < 2**1584, and 0 < D <= 2**1075, including the negative endpoint
    # whose predecessor can be exactly -2**508.
    need(values[0] < 1 << 1583 and values[1] < 1 << 1582 and
         values[2] < 1 << 1583 and values[3] < 1 << 1584 and
         0 < denominator <= 1 << 1075, "proved dyadic capacity bounds")
    for name, value in zip(("M", "T", "C", "N", "D"), values):
        key = "maximum_" + name + "_bits"
        counts[key] = max(counts[key], value.bit_length())

    control = int(numerator < 0) | (int(q % 2 == 0) << 1) | (less_equal << 2)
    nbits, dbits = values[3].bit_length(), denominator.bit_length()
    slots = tuple(value.to_bytes(208, "little") for value in values)
    counts["slot_serializations"] += 5
    workspace = b"".join(slots)
    output = (struct.pack("<8Q", OUTPUT_MAGIC, 1, 1, 0, previous, control, nbits, dbits)
              + struct.pack("<8Q", PROJECT_MAGIC, 1, 480, 26, control, lower, upper, 0)
              + slots[3] + slots[4])
    need(len(workspace) == 1040 and len(output) == 544, "complete reference frames")
    counts["reference_returns"] += 1
    return output, workspace

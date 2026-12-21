"""SOURCE_ONLY fixed36 new constructor cases. No fixture or reference runs on import."""
import struct
from row_layout import *
from row_codec import make_wire


NAMES = (
    "p00_zero_all_legal", "p01_only_target1", "p02_only_target2", "p03_only_target3",
    "p04_first_fixed_tie", "p05_non_strict_negative_zero", "p06_strict_zero",
    "p07_negative_zero_product", "p08_min_subnormal", "p09_half_subnormal_even_zero",
    "p10_half_subnormal_even_two", "p11_add_half_even", "p12_cancellation",
    "p13_separate_mul_add", "p14_bias_last_half", "p15_all48_signed_units",
    "p16_domain_large", "p17_max319",
    "r00_magic", "r01_row_stride", "r02_n_zero", "r03_n_320", "r04_short_wire",
    "r05_short_trusted", "r06_short_output", "r07_commitment", "r08_generation",
    "r09_reserved", "r10_weight_nan", "r11_weight_cap", "r12_h_above_one",
    "r13_last_state_nan", "r14_stop_negative_zero", "r15_terminal_inf",
    "r16_zero_mask", "r17_high_mask",
)
COMMITMENTS = tuple(bytes([i + 1]) * 32 for i in range(5))
HALF = 0x3FE0000000000000
HALF_ULP_ONE = 0x3CA0000000000000


def _base(n=1):
    return [0] * 147, [([0] * 48, [0, 0, 0], 63) for _ in range(n)]


def _replace_state(states, i, *, hidden=None, fixed=None, mask=None):
    h, f, m = states[i]
    states[i] = (h if hidden is None else hidden, f if fixed is None else fixed,
                 m if mask is None else mask)


def _assert_row(row, field, word, state=0):
    return (output_row_offset(state, row) + field, word)


def _positive(name, q, states, assertions):
    wire, expected = make_wire(q, states, commitments=COMMITMENTS)
    return {"name": name, "wire": wire, "trusted": expected,
            "out_bytes": output_size(len(states)), "status": 0,
            "literal_output_words": tuple(assertions)}


def make_cases():
    """Exactly one future factory invocation; mutates only its newly allocated bytes."""
    cases = []
    q, s = _base()
    assertions = [_assert_row(r, 16, 0) for r in range(3)]
    assertions += [_assert_row(r, 40, 1) for r in range(3)]
    cases.append(_positive(NAMES[0], q, s, assertions))
    for target in (1, 2, 3):
        q, s = _base()
        _replace_state(s, 0, mask=1 << target)
        cases.append(_positive(NAMES[target], q, s,
            [_assert_row(target - 1, 16, U64_MAX),
             _assert_row(target - 1, 24, 1), _assert_row(target - 1, 32, 0)]))
    q, s = _base()
    q[49 + 48] = ONE
    _replace_state(s, 0, fixed=[0, ONE, 0], mask=(1 << 1) | (1 << 2) | (1 << 4))
    cases.append(_positive(NAMES[4], q, s,
                           [_assert_row(0, 16, 2), _assert_row(0, 40, ONE),
                            _assert_row(0, 48, 0)]))
    q, s = _base()
    _replace_state(s, 0, fixed=[0, SIGN, 0], mask=(1 << 1) | (1 << 4))
    cases.append(_positive(NAMES[5], q, s,
                           [_assert_row(0, 16, 4), _assert_row(0, 40, SIGN),
                            _assert_row(0, 48, 0)]))
    q, s = _base()
    _replace_state(s, 0, mask=3)
    cases.append(_positive(NAMES[6], q, s,
                           [_assert_row(0, 40, 1), _assert_row(0, 48, 1)]))
    q, s = _base()
    q[0] = SIGN
    s[0][0][0] = ONE
    cases.append(_positive(NAMES[7], q, s,
                           [_assert_row(0, PRODUCTS_OFFSET, SIGN),
                            _assert_row(0, PREFIXES_OFFSET + 8, 0)]))
    q, s = _base()
    q[0] = 1
    s[0][0][0] = ONE
    cases.append(_positive(NAMES[8], q, s,
                           [_assert_row(0, PRODUCTS_OFFSET, 1),
                            _assert_row(0, PREFIXES_OFFSET + 8, 1)]))
    q, s = _base()
    q[0], q[49] = 1, SIGN | 1
    s[0][0][0] = HALF
    cases.append(_positive(NAMES[9], q, s,
                           [_assert_row(0, PRODUCTS_OFFSET, 0),
                            _assert_row(1, PRODUCTS_OFFSET, SIGN)]))
    q, s = _base()
    q[0], q[49] = 3, SIGN | 3
    s[0][0][0] = HALF
    cases.append(_positive(NAMES[10], q, s,
                           [_assert_row(0, PRODUCTS_OFFSET, 2),
                            _assert_row(1, PRODUCTS_OFFSET, SIGN | 2)]))
    q, s = _base()
    q[0], q[1], q[49], q[50] = ONE, HALF_ULP_ONE, ONE + 1, HALF_ULP_ONE
    s[0][0][0:2] = [ONE, ONE]
    cases.append(_positive(NAMES[11], q, s,
                           [_assert_row(0, PREFIXES_OFFSET + 16, ONE),
                            _assert_row(1, PREFIXES_OFFSET + 16, ONE + 2)]))
    q, s = _base()
    q[0], q[1], q[48] = ONE, SIGN | ONE, SIGN
    s[0][0][0:2] = [ONE, ONE]
    cases.append(_positive(NAMES[12], q, s,
                           [_assert_row(0, PREFIXES_OFFSET + 16, 0),
                            (output_state_offset(0) + 24, 0)]))
    q, s = _base()
    q[0], q[1] = SIGN | ONE, ONE + 1
    s[0][0][0:2] = [ONE, 0x3FEFFFFFFFFFFFFE]
    cases.append(_positive(NAMES[13], q, s,
                           [_assert_row(0, PRODUCTS_OFFSET + 8, ONE),
                            _assert_row(0, PREFIXES_OFFSET + 16, 0)]))
    q, s = _base()
    q[0], q[1], q[48] = ONE, SIGN | ONE, HALF_ULP_ONE
    s[0][0][0:2] = [ONE, ONE]
    cases.append(_positive(NAMES[14], q, s,
                           [_assert_row(0, PREFIXES_OFFSET + 48 * 8, 0),
                            (output_state_offset(0) + 24, HALF_ULP_ONE)]))
    q, s = _base()
    q[:48], q[48] = [ONE] * 48, SIGN | ONE
    s[0][0][:] = [ONE if k % 2 == 0 else SIGN | ONE for k in range(48)]
    cases.append(_positive(NAMES[15], q, s,
                           [_assert_row(0, PREFIXES_OFFSET + 48 * 8, 0),
                            (output_state_offset(0) + 24, SIGN | ONE)]))
    q, s = _base()
    q[:49] = [CAP500 - 1] * 49
    s[0][0][:] = [ONE] * 48
    cases.append(_positive(NAMES[16], q, s,
                           [_assert_row(0, PRODUCTS_OFFSET, CAP500 - 1),
                            _assert_row(0, PREFIXES_OFFSET + 8, CAP500 - 1)]))
    q, s = _base(MAX_STATES)
    q[48], q[97], q[146] = ONE, SIGN | ONE, 1
    for i in range(MAX_STATES):
        _replace_state(s, i, mask=1 + i % 63)
    cases.append(_positive(NAMES[17], q, s,
                           [(output_state_offset(318), 318),
                            (output_state_offset(318) + 24, ONE),
                            (output_state_offset(318) + 32, SIGN | ONE),
                            (output_state_offset(318) + 40, 1)]))
    for ordinal, name in enumerate(NAMES[18:]):
        q, s = _base(2 if ordinal == 13 else 1)
        wire, trusted = make_wire(q, s, commitments=COMMITMENTS)
        raw = bytearray(wire)
        out_bytes = output_size(len(s))
        status = (1, 1, 2, 2, 2, 2, 2, 3, 3, 1, 4, 4, 5, 5, 5, 5, 6, 6)[ordinal]
        edits = {
            0: (0, INPUT_MAGIC ^ 1), 1: (24, STATE_INPUT + 8),
            2: (16, 0), 3: (16, 320), 7: (64, 0), 8: (224, 1),
            9: (240, 1), 10: (INPUT_HEADER, 0x7FF8000000000001),
            11: (INPUT_HEADER, CAP500),
            12: (input_state_offset(0), ONE + 1),
            13: (input_state_offset(1) + 47 * 8, 0x7FF8000000000001),
            14: (input_state_offset(0) + 384, SIGN),
            15: (input_state_offset(0) + 392, 0x7FF0000000000000),
            16: (input_state_offset(0) + 408, 0),
            17: (input_state_offset(0) + 408, 64),
        }
        if ordinal in edits:
            offset, value = edits[ordinal]
            struct.pack_into("<Q", raw, offset, value)
        if ordinal == 4:
            raw = raw[:-8]
        if ordinal == 5:
            trusted = trusted[:-8]
        if ordinal == 6:
            out_bytes -= 8
        cases.append({"name": name, "wire": bytes(raw), "trusted": trusted,
                      "out_bytes": out_bytes, "status": status, "literal_output_words": ()})
    if tuple(c["name"] for c in cases) != NAMES or len(cases) != 36:
        raise ValueError("fixed36 factory enumeration")
    return tuple(cases)

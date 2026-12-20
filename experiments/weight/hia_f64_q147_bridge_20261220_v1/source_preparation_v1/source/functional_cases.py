"""Fixed functional cases. Constructing fixtures performs only byte serialization.

No reference, native kernel, compiler, model, solver, or argmax is called here.
The two positive patch cases use separately declared forward/inverse words.
"""
from dataclasses import dataclass
from f64_layout import *
from f64_codec import head_header, pack_head, patch_header, pack_patch, word_bytes, put, digest

@dataclass(frozen=True)
class Case:
    name: str
    kind: str
    inputs: tuple
    output_bytes: int
    status: int
    reference: str | None
    purpose: str

def changed(raw, offset, value):
    result = bytearray(raw)
    put(result, offset, value)
    return bytes(result)

def hidden(first=ONE, second=ONE, *, q4=ONE, q5=SIGN | ONE, mask=63):
    return (first, second, *((0,) * 46), ONE, 0, q4, q5, mask)

def _head(parameters, rows, name):
    header = head_header(count=len(rows), first=0, total=len(rows), generation=7,
                         identities={k: digest(("fixture:" + name + ":" + k).encode())
                                     for k in HEAD_BINDINGS})
    wire = pack_head(header, parameters, rows)
    return wire, header

def head_cases():
    cases = []
    q = [0] * Q_WORDS
    q[0], q[50], q[146] = ONE + 1, ONE + 1, ONE + 1
    wire, expected = _head(q, (hidden(q4=SIGN, q5=ONE),
                               hidden(0x3fe0000000000000, SIGN | ONE)), "nonF32")
    base = Case("h01_non_F32_words_and_fixed_signed_zero", "head",
                (wire, expected), 48 + 2 * 56, 0, "exact_head",
                "F64 weights and bias retain low bits; fixed -0 is copied unchanged")
    cases.append(base)

    q = [0] * Q_WORDS
    q[0:3] = [0x4350000000000000, 0xc350000000000000, ONE]
    q[49:52] = [0x4350000000000000, ONE, 0xc350000000000000]
    row = (ONE, ONE, ONE, *((0,) * 45), ONE, 0, ONE, SIGN | ONE, 63)
    x, h = _head(q, (row,), "cancellation")
    cases.append(Case("h02_sequential_cancellation_order", "head", (x, h), 104, 0,
                      "exact_head", "Separate increasing-index multiply/add, not a reduction/FMA"))
    q = [0] * Q_WORDS
    q[0], q[49], q[98], q[146] = 1, 3, SIGN | 1, SIGN
    x, h = _head(q, (hidden(0x3fe0000000000000, 0, q4=SIGN | 1, q5=1),
                     hidden(ONE, 0, q4=SIGN, q5=0)), "underflow")
    cases.append(Case("h03_gradual_underflow_and_halfway_even", "head", (x, h), 160, 0,
                      "exact_head", "Subnormal products, signed zeros and exact-halfway RNE"))
    q = [WEIGHT_CAP] * 49 + [SIGN | WEIGHT_CAP] * 49 + [
        WEIGHT_CAP if k % 2 == 0 else SIGN | WEIGHT_CAP for k in range(49)]
    row = (*((ONE,) * 48), ONE, 0, ONE, SIGN | ONE, 63)
    x, h = _head(q, (row,), "maximum")
    cases.append(Case("h04_declared_finite_parameter_boundary", "head", (x, h), 104, 0,
                      "exact_head", "All 147 parameters at the accepted magnitude boundary"))

    wire, expected = base.inputs
    def reject(name, value, code, purpose, expected_header=expected):
        cases.append(Case(name, "head", (value, expected_header), base.output_bytes, code, None, purpose))
    reject("h05_old_F32_head_magic", changed(wire, 0, int.from_bytes(b"HFHEAD01", "little")), 1,
           "New typed input does not accept the old F32-widen wire schema")
    reject("h06_truncated_last_row", wire[:-8], 2, "Exact input extent")
    reject("h07_wrong_owner_binding", changed(wire, 64, int.from_bytes(wire[64:72], "little") ^ 1), 3,
           "Caller request differs from independently supplied trusted owner header")
    reject("h08_wrong_generation_binding", changed(wire, 224, 8), 3, "Generation bound in expected header")
    reject("h09_nonfinite_parameter", changed(wire, HEAD_HEADER, EXP), 4, "Nonfinite Q parameter rejected")
    last_row = HEAD_HEADER + WEIGHTS_BYTES + ROW_BYTES
    reject("h10_late_hidden_outside_unit_range", changed(wire, last_row, ONE + 1), 5,
           "Validation of every saved row precedes the first output store")
    reject("h11_late_bias_column_not_one", changed(wire, last_row + 48 * 8, 0), 5,
           "Bias coordinate identity")
    reject("h12_late_empty_legal_mask", changed(wire, last_row + 416, 0), 6, "Nonempty six-action mask")
    reject("h13_parameter_just_over_magnitude_cap", changed(wire, HEAD_HEADER + 146 * 8, WEIGHT_CAP + 1), 4,
           "Numerical no-overflow precondition is enforced")
    return tuple(cases)

def patch_cases(fixture):
    edits = fixture["edits"]
    before = word_bytes(fixture["source_words"])
    after = word_bytes(fixture["target_words"])
    fixed = fixture["identities"]
    header = patch_header(count=3, generation=11, direction=0, identities=fixed)
    request = pack_patch(header, edits)
    cases = [Case("p01_literal_F64_forward_patch", "patch", (before, request, header),
                  HEAD_BYTES, 0, "exact_patch", "8-byte edits; untouched 49-word Belief suffix preserved")]
    inverse_ids = dict(fixed)
    inverse_ids["source_gzip"], inverse_ids["target_gzip"] = fixed["target_gzip"], fixed["source_gzip"]
    inverse_ids["source_head"], inverse_ids["target_head"] = fixed["target_head"], fixed["source_head"]
    inverse_ids["request"] = digest(b"fixture:patch:inverse-request")
    inverse_header = patch_header(count=3, generation=12, direction=1, identities=inverse_ids)
    inverse = pack_patch(inverse_header, tuple((i, b, a) for i, a, b in edits))
    cases.append(Case("p02_exact_inverse_words_new_generation", "patch",
                      (after, inverse, inverse_header), HEAD_BYTES, 0, "exact_patch",
                      "Raw uint64 rollback, including signed zero; no F32 conversion"))

    def reject(name, value, code, purpose, trusted=header):
        cases.append(Case(name, "patch", (before, value, trusted), HEAD_BYTES, code, None, purpose))
    reject("p03_late_before_word_mismatch", changed(request, PATCH_HEADER + 2 * 32 + 16, ONE), 6,
           "One late mismatch leaves the entire output unchanged")
    duplicate = changed(changed(request, PATCH_HEADER + 32, 0), PATCH_HEADER + 32 + 8, 0)
    reject("p04_duplicate_or_decreasing_offset", duplicate, 5, "Strict nonoverlapping edit order")
    reject("p05_wrong_owner_binding", changed(request, 64, int.from_bytes(request[64:72], "little") ^ 1), 3,
           "Authenticated expected owner is not copied from untrusted request")
    bad_generation = changed(request, 264, 13)
    reject("p06_nonsequential_generation", bad_generation, 4, "Generation advances by exactly one",
           bad_generation[:PATCH_HEADER])
    reject("p07_wrong_typed_byte_offset", changed(request, PATCH_HEADER + 8, 8), 5,
           "Each declared offset equals its uint64 index times eight")
    reject("p08_nonfinite_after_word", changed(request, PATCH_HEADER + 24, EXP), 7,
           "Nonfinite replacement rejected")
    reject("p09_after_word_exceeds_cap", changed(request, PATCH_HEADER + 24, WEIGHT_CAP + 1), 7,
           "Same finite parameter domain as the native head")
    outside = changed(changed(request, PATCH_HEADER + 2 * 32, 147),
                      PATCH_HEADER + 2 * 32 + 8, 147 * 8)
    reject("p10_attempted_Belief_edit", outside, 5, "The existing accepted candidate changes Q147 only")
    reject("p11_truncated_final_record", request[:-1], 2, "Exact request/record extent")
    reject("p12_unrecognized_schema", changed(request, 0, int.from_bytes(b"HFHEAD01", "little")), 1,
           "Independent patch schema, not a reinterpretation of another wire")
    reject("p13_F32_width_field", changed(request, 32, 4), 1, "Only explicit 8-byte F64 elements")
    overflow = changed(changed(request, 256, U64_MAX), 264, 0)
    reject("p14_generation_overflow", overflow, 4, "Reject before checked generation addition",
           overflow[:PATCH_HEADER])
    return tuple(cases)

def all_cases():
    from transaction_fixtures import artifacts_once
    fixture = artifacts_once()
    return head_cases() + patch_cases(fixture), fixture

def budget_cases():
    zero = (0,) * Q_WORDS
    one = (ONE,) + (0,) * (Q_WORDS - 1)
    negative_zero = (SIGN,) + (0,) * (Q_WORDS - 1)
    nonfinite = (EXP,) + (0,) * (Q_WORDS - 1)
    return (
        ("b01_exact_closed_boundary", zero, one, 1, 1, True, None),
        ("b02_one_rational_step_below_boundary", zero, one, (1 << 53) - 1, 1 << 53, False, None),
        ("b03_signed_zero_zero_norm", zero, negative_zero, 0, 1, True, None),
        ("b04_nonfinite_refusal", zero, nonfinite, 1, 1, None, ValueError),
    )

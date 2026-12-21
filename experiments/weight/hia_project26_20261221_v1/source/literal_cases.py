"""Frozen new-width qualification vectors; declarations only until cases().

16 long carry/borrow ratios, 24 wide endpoint cases, 16 preflight refusals.
Expected rank intervals are mathematical literals, not calls to reference.
"""
import struct
from layout import INPUT_MAGIC, VERSION, INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES, K32, MAX_RANK


def wire(n, d, negative=False, closed=True, le=False, lo=0, hi=MAX_RANK):
    assert type(n) is int and 0 <= n < 1 << 1664
    assert type(d) is int and 0 <= d < 1 << 1664
    assert all(type(v) is bool for v in (negative, closed, le))
    control = int(negative) | (int(closed) << 1) | (int(le) << 2)
    return struct.pack("<8Q", INPUT_MAGIC, VERSION, INPUT_BYTES, 26, control, lo, hi, 0) + n.to_bytes(208, "little") + d.to_bytes(208, "little")


def cases():
    result = []

    def good(name, n, d, expected, **kwargs):
        result.append({"id": name, "kind": "semantic", "wire": wire(n, d, **kwargs),
                       "output_bytes": OUTPUT_BYTES, "work_bytes": WORK_BYTES,
                       "expected_core_status": 0, "expected_interval": expected})

    for limb in range(1, 17):
        good("below_one_borrow_" + str(limb), (1 << (64 * limb)) - 1, 1 << (64 * limb), (K32 + 0x3f800000, MAX_RANK))
    d = 1 << 1075
    good("one_ge_closed", d, d, (K32 + 0x3f800000, MAX_RANK))
    good("one_ge_open", d, d, (K32 + 0x3f800001, MAX_RANK), closed=False)
    good("negative_one_ge_closed", d, d, (K32 - 0x3f800000, MAX_RANK), negative=True)
    good("negative_one_ge_open", d, d, (K32 - 0x3f800000 + 1, MAX_RANK), negative=True, closed=False)
    good("one_le_closed", d, d, (0, K32 + 0x3f800000), le=True)
    good("one_le_open", d, d, (0, K32 + 0x3f800000 - 1), le=True, closed=False)
    good("negative_one_le_closed", d, d, (0, K32 - 0x3f800000), negative=True, le=True)
    good("negative_one_le_open", d, d, (0, K32 - 0x3f800000 - 1), negative=True, le=True, closed=False)
    n = 1 << 925
    good("positive_half_minsub_ge", n, d, (K32 + 1, MAX_RANK))
    good("negative_half_minsub_ge", n, d, (K32, MAX_RANK), negative=True)
    good("positive_half_minsub_le", n, d, (0, K32), le=True)
    good("negative_half_minsub_le", n, d, (0, K32 - 1), negative=True, le=True)
    maximum = 0xffffff << 1179
    good("max_finite_ge_closed", maximum, d, (MAX_RANK, MAX_RANK))
    good("max_finite_ge_open", maximum, d, (1, 0), closed=False)
    good("above_max_ge", maximum + 1, d, (1, 0))
    good("above_max_le", maximum + 1, d, (0, MAX_RANK), le=True)
    good("negative_max_ge_closed", maximum, d, (0, MAX_RANK), negative=True)
    good("negative_max_ge_open", maximum, d, (1, MAX_RANK), negative=True, closed=False)
    good("above_one_full_denominator_ge", d, d - 1, (K32 + 0x3f800001, MAX_RANK))
    good("above_one_full_denominator_le", d, d - 1, (0, K32 + 0x3f800000), le=True)
    good("max_numerator_outside_ge", (1 << 1617) - 1, 1, (1, 0))
    good("negative_max_numerator_outside_le", (1 << 1617) - 1, 1, (1, 0), negative=True, le=True)
    good("negative_zero_open_ge_subdomain", 0, d, (K32 + 1, K32 + 5), negative=True, closed=False, lo=K32 - 5, hi=K32 + 5)
    good("zero_closed_le_disjoint_domain", 0, d, (1, 0), le=True, lo=K32 + 1, hi=K32 + 10)

    def bad(name, raw, status, output_bytes=OUTPUT_BYTES, work_bytes=WORK_BYTES):
        result.append({"id": name, "kind": "preflight_refusal", "wire": raw,
                       "output_bytes": output_bytes, "work_bytes": work_bytes,
                       "expected_core_status": status, "expected_interval": None})

    bad("numerator_capacity", wire(1 << 1617, 1), 5)
    bad("denominator_above_inclusive_limit", wire(1, (1 << 1075) + 1), 6)
    bad("denominator_extra_bit", wire(1, 1 << 1076), 6)
    bad("zero_denominator", wire(1, 0), 7)
    base = wire(d, d)
    for name, offset, value, status in [("magic", 0, INPUT_MAGIC ^ 1, 2), ("version", 8, 2, 2),
                                       ("declared_length", 16, INPUT_BYTES - 1, 2), ("limbs", 24, 25, 2),
                                       ("reserved", 56, 1, 2), ("control", 32, 8, 3)]:
        raw = bytearray(base); struct.pack_into("<Q", raw, offset, value); bad(name, bytes(raw), status)
    bad("reversed_domain", wire(d, d, lo=2, hi=1), 4)
    bad("domain_beyond_finite", wire(d, d, hi=MAX_RANK + 1), 4)
    bad("short_input", base[:-1], 1)
    bad("long_input", base + b"\x00", 1)
    bad("short_output", base, 1, output_bytes=OUTPUT_BYTES - 1)
    bad("short_workspace", base, 1, work_bytes=WORK_BYTES - 1)
    assert len(result) == 56 and len({r["id"] for r in result}) == 56
    return result

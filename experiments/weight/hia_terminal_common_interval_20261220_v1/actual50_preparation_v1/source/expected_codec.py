"""Byte-for-byte retained expected-output functions from the qualified 24-case driver.
Only module imports changed; no reference or native evaluation at import.
"""
import struct
from common_layout import *
from io_support import need

def rank_word(rank):
    need(0 <= rank < F32_VALUE_COUNT, "finite F32 rank")
    return 0x80000000 | (F32_MAX_MAG_WORD - rank) if rank < F32_MAX_MAG_WORD else rank - F32_MAX_MAG_WORD


def source_fields(source):
    if source is None:
        return [NO_SOURCE, NO_SOURCE, NO_SOURCE, 0], [0, 0]
    state_id = source["state_id"]
    return [
        source["row"], source["target"], source["competitor"], source["kind"],
    ], [state_id & NO_SOURCE, state_id >> 64]


def signed_bytes(value):
    if value is None:
        value = 0
    need(abs(value).bit_length() <= 2176, "reference fits exact native representation")
    return abs(value).to_bytes(MAG_BYTES, "little") + struct.pack("<Q", int(value < 0))


def expected_output(reference, expected_header, row_count, nonnegative):
    """Build complete expected output; only the native search-step counter is normalized."""
    h = [0] * 96
    h[O_MAGIC] = SUCCESS_MAGIC
    h[O_VERSION] = 1
    h[O_STATES] = row_count
    h[O_COMPARISONS] = reference["comparisons"]
    h[O_INDEPENDENT_FAILURES] = reference["independent_failures"]
    h[O_INVALID_TARGETS] = reference["invalid_targets"]
    h[O_REAL_FEASIBLE] = int(reference["real_contract_feasible"])
    h[O_INTERVAL_EMPTY] = int(reference["interval_empty"])
    h[O_L_PRESENT] = int(reference["lower"] is not None)
    h[O_L_OPEN] = int(reference["lower_open"])
    h[O_U_PRESENT] = int(reference["upper"] is not None)
    h[O_U_OPEN] = int(reference["upper_open"])
    lower, lower_id = source_fields(reference["lower_source"])
    upper, upper_id = source_fields(reference["upper_source"])
    first, first_id = source_fields(reference["first_failure"])
    h[O_L_ROW:O_L_KIND + 1] = lower
    h[O_U_ROW:O_U_KIND + 1] = upper
    h[O_FIRST_FAILURE_ROW:O_FIRST_FAILURE_KIND + 1] = first
    h[O_L_ID_LO:O_L_ID_HI + 1] = lower_id
    h[O_U_ID_LO:O_U_ID_HI + 1] = upper_id
    h[O_FIRST_FAILURE_ID_LO:O_FIRST_FAILURE_ID_HI + 1] = first_id
    f32 = reference["f32_interval"]
    h[O_F32_INTERVAL_STATUS] = 2 if f32["nonempty"] else 1
    if f32["nonempty"]:
        h[O_F32_MIN_WORD] = rank_word(f32["lower_rank"])
        h[O_F32_MAX_WORD] = rank_word(f32["upper_exclusive_rank"] - 1)
    h[O_F32_LOWER_RANK] = f32["lower_rank"]
    h[O_F32_UPPER_EXCLUSIVE_RANK] = f32["upper_exclusive_rank"]
    h[O_EXACT_DYADIC] = 1
    h[O_FLAGS] = int(nonnegative)
    h[64:96] = struct.unpack("<32Q", expected_header)
    output = bytearray(OUTPUT_BYTES)
    struct.pack_into("<96Q", output, 0, *h)
    output[slot(L_SLOT):slot(L_SLOT) + SIGNED_BYTES] = signed_bytes(reference["lower"])
    output[slot(U_SLOT):slot(U_SLOT) + SIGNED_BYTES] = signed_bytes(reference["upper"])
    need(len(reference["failure_map"]) == row_count, "complete failure-map oracle")
    for i, bitmap in enumerate(reference["failure_map"]):
        struct.pack_into("<Q", output, FAILMAP_AT + 8 * i, bitmap)
    return bytes(output)

"""Fixed synthetic qualification cases; no checkpoint or external data."""
import random
import struct
from api import NumericPath as P, encode_path, output_bytes
import contract as c

SEED = 20261214
VALID_CASES = 62
INVALID_NATIVE_CASES = 22
ALIAS_NATIVE_CASES = 2
HOST_REFUSALS = 8
MAX_NATIVE_CALLS = VALID_CASES + INVALID_NATIVE_CASES + ALIAS_NATIVE_CASES


def valid_cases():
    cases = []
    def one(name, terminal, instant, discount, lo=c.I64_MIN, hi=c.I64_MAX):
        cases.append((name, P(terminal, lo, hi, ((instant, discount),))))
    one("zero_discount_min", c.I64_MIN, 0, 0)
    one("zero_discount_max", c.I64_MAX, 0, 0)
    one("unit_discount_min", c.I64_MIN, 0, c.SCALE)
    one("unit_discount_max", c.I64_MAX, 0, c.SCALE)
    one("near_unit_min", c.I64_MIN, 0, c.SCALE-1)
    one("near_unit_max", c.I64_MAX, 0, c.SCALE-1)
    for word in (1, 3, 5, 7, -1, -3, -5, -7):
        one("half_tie_" + str(word), word, 0, c.HALF)
    for word in (1, -1):
        for offset in (-1, 1):
            one("half_neighbor_" + str(word) + "_" + str(offset),
                word, 0, c.HALF+offset)
    one("positive_wide_overflow", c.I64_MAX, c.I64_MAX, c.SCALE)
    one("negative_wide_overflow", c.I64_MIN, c.I64_MIN, c.SCALE)
    one("positive_one_overflow", 1, c.I64_MAX, c.SCALE)
    one("negative_one_overflow", -1, c.I64_MIN, c.SCALE)
    one("opposite_extremes", c.I64_MIN, c.I64_MAX, c.SCALE)
    one("exact_upper_no_projection", 1, c.I64_MAX-1, c.SCALE)
    one("exact_lower_no_projection", -1, c.I64_MIN+1, c.SCALE)
    one("finite_upper_projection", 10, 10, c.SCALE, 1, 10)
    one("finite_lower_projection", -10, -10, c.SCALE, -10, -1)
    one("zero_discount_positive_bounds", 10, 10, 0, 10, 20)
    if len(cases) != 28:
        raise AssertionError("hand-case count differs")
    rng = random.Random(SEED)
    for index in range(32):
        n = rng.randrange(1, 33)
        terminal = rng.randrange(c.I64_MIN, c.I64_MAX+1)
        events = tuple((rng.randrange(c.I64_MIN, c.I64_MAX+1),
                        rng.randrange(c.SCALE+1)) for _ in range(n))
        cases.append((f"seeded_{index:02d}", P(terminal, c.I64_MIN, c.I64_MAX, events)))
    cases.append(("horizon512_near_unit_rounding",
                  P(c.I64_MAX, c.I64_MIN, c.I64_MAX, ((0, c.SCALE-1),)*512)))
    cases.append(("horizon512_all_projected",
                  P(c.I64_MAX, c.I64_MIN, c.I64_MAX, ((c.I64_MAX, c.SCALE),)*512)))
    if len(cases) != VALID_CASES or len({name for name, _ in cases}) != VALID_CASES:
        raise AssertionError("valid cases differ")
    return cases


def invalid_native_cases():
    path = P(0, -10, 10, ((0, c.SCALE),)*3)
    packet = encode_path(path)
    size = output_bytes(3)
    def word(offset, value):
        data = bytearray(packet)
        struct.pack_into("<Q", data, offset, value & c.MASK64)
        return bytes(data)
    last = c.HEADER_BYTES + 2*c.EVENT_BYTES
    rows = [
        ("empty_input", b"", size, c.INVALID_INPUT_EXTENT),
        ("short_header", packet[:47], size, c.INVALID_INPUT_EXTENT),
        ("truncated_event", packet[:-1], size, c.INVALID_INPUT_EXTENT),
        ("extra_byte", packet+b"\0", size, c.INVALID_INPUT_EXTENT),
        ("wrong_magic", word(0, c.MAGIC ^ 1), size, c.INVALID_MAGIC),
        ("zero_events", word(8, 0), size, c.INVALID_COUNT),
        ("events513", word(8, 513), size, c.INVALID_COUNT),
        ("reserved_nonzero", word(40, 1), size, c.INVALID_RESERVED),
        ("equal_bounds", word(24, 10), size, c.INVALID_BOUNDS),
        ("reversed_bounds", word(24, 11), size, c.INVALID_BOUNDS),
        ("terminal_below", word(16, -11), size, c.INVALID_TERMINAL),
        ("terminal_above", word(16, 11), size, c.INVALID_TERMINAL),
        ("last_instant_below", word(last, -11), size, c.INVALID_INSTANT),
        ("last_instant_above", word(last, 11), size, c.INVALID_INSTANT),
        ("last_discount_over", word(last+8, c.SCALE+1), size, c.INVALID_DISCOUNT),
        ("negative_discount_word", word(last+8, c.MASK64), size, c.INVALID_DISCOUNT),
        ("output_one_short", packet, size-1, c.INVALID_OUTPUT),
        ("output_one_long", packet, size+1, c.INVALID_OUTPUT),
        ("output_zero", packet, 0, c.INVALID_OUTPUT),
        ("foreign_input_extent", packet+b"\0"*(c.FOREIGN_MAX_EXTENT+1-len(packet)),
         size, c.ABI_EXTENT),
        ("foreign_output_extent", packet, c.FOREIGN_MAX_EXTENT+1, c.ABI_EXTENT),
        ("kernel_output_extent", packet, c.MAX_OUTPUT_BYTES+1, c.INVALID_OUTPUT),
    ]
    if len(rows) != INVALID_NATIVE_CASES:
        raise AssertionError("invalid case count differs")
    return rows


def host_refusals():
    rows = [
        ("empty", P(0, -1, 1, ())),
        ("events513", P(0, -1, 1, ((0, 0),)*513)),
        ("mutable_events", P(0, -1, 1, [(0, 0)])),
        ("bool_terminal", P(True, -1, 1, ((0, 0),))),
        ("terminal_i64_overflow", P(1 << 63, c.I64_MIN, c.I64_MAX, ((0, 0),))),
        ("float_discount", P(0, -1, 1, ((0, 0.5),))),
        ("bool_discount", P(0, -1, 1, ((0, True),))),
        ("float_instant", P(0, -1, 1, ((0.0, 0),))),
    ]
    if len(rows) != HOST_REFUSALS:
        raise AssertionError("host refusal count differs")
    return rows

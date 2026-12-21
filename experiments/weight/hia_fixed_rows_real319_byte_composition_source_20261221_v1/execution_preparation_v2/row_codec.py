"""SOURCE_ONLY fixed-row bytes. This codec performs no floating arithmetic."""
import struct
from dataclasses import dataclass
from row_layout import *


def need(value, message):
    if not value:
        raise ValueError(message)


def words(values):
    values = tuple(values)
    need(all(type(x) is int and 0 <= x <= U64_MAX for x in values), "literal u64 words")
    return struct.pack("<" + "Q" * len(values), *values)


def make_wire(q147, states, *, commitments, first=0, total=None, generation=0):
    """Data serialization only; caller separately binds model/body/axis/protocol."""
    q147, states, commitments = tuple(q147), tuple(states), tuple(commitments)
    n = len(states)
    total = n if total is None else total
    need(len(q147) == Q_WORDS and 1 <= n <= MAX_STATES, "fixed counts")
    need(len(commitments) == 5 and all(type(x) is bytes and len(x) == 32 for x in commitments),
         "five explicit complete commitments")
    need(type(first) is int and type(total) is int and 0 <= first < total <= MAX_STATES
         and first + n <= total, "same bounded immutable axis")
    header = (words((INPUT_MAGIC, VERSION, n, STATE_INPUT, Q_WORDS, 8, first, total))
              + b"".join(commitments) + words((generation, 1, 0, 0)))
    payload = bytearray(header + words(q147))
    for hidden, fixed, mask in states:
        need(len(hidden) == 48 and len(fixed) == 3, "complete H48 and STOP/Call/Put")
        payload += words(tuple(hidden) + tuple(fixed) + (mask,))
    need(len(header) == INPUT_HEADER and len(payload) == wire_size(n), "exact wire length")
    return bytes(payload), header


@dataclass(frozen=True)
class FixedRow:
    row: int
    target: int
    competitor: object
    target_legal: bool
    threshold: object
    strict: bool
    products: tuple
    prefixes: tuple
    bias: int


@dataclass(frozen=True)
class FixedState:
    index: int
    legal_mask: int
    scores: tuple
    rows: tuple


def decode_complete_output(raw, expected_header):
    """Only parse a completed result. It does not authenticate external provenance."""
    need(type(raw) is bytes and type(expected_header) is bytes and
         len(expected_header) == INPUT_HEADER, "immutable full bytes")
    n, first, total = (struct.unpack_from("<Q", expected_header, o)[0] for o in (16, 48, 56))
    need(1 <= n <= MAX_STATES and first + n <= total <= MAX_STATES, "bounded expected axis")
    need(len(raw) == output_size(n), "whole completed output")
    need(struct.unpack_from("<8Q", raw) ==
         (OUTPUT_MAGIC, VERSION, n, STATE_OUTPUT, OUTPUT_HEADER, first, total, 1),
         "completed output header")
    states = []
    for i in range(n):
        sb = output_state_offset(i)
        index, mask, *scores = struct.unpack_from("<8Q", raw, sb)
        need(index == first + i and 1 <= mask <= 63, "ordered state axis")
        rows = []
        for row in range(3):
            rb = output_row_offset(i, row)
            rid, target, competitor, legal, present, threshold, strict, reserved = \
                struct.unpack_from("<8Q", raw, rb)
            need(rid == row and target == row + 1 and legal in (0, 1) and
                 present in (0, 1) and strict in (0, 1) and reserved == 0,
                 "row structure")
            need((competitor == U64_MAX or (competitor < 6 and competitor != target
                                           and bool(mask & (1 << competitor)))),
                 "legal fixed competitor or explicit none")
            need(legal == bool(mask & (1 << target)) and
                 present == bool(legal and competitor != U64_MAX), "threshold presence")
            need((present and strict == (target > competitor)) or
                 (not present and threshold == strict == 0), "tie direction")
            products = struct.unpack_from("<48Q", raw, rb + PRODUCTS_OFFSET)
            prefixes = struct.unpack_from("<49Q", raw, rb + PREFIXES_OFFSET)
            bias = struct.unpack_from("<Q", raw, rb + BIAS_OFFSET)[0]
            need(prefixes[0] == 0, "original +0 sequential accumulator")
            rows.append(FixedRow(row, target, None if competitor == U64_MAX else competitor,
                                 bool(legal), threshold if present else None, bool(strict),
                                 products, prefixes, bias))
        states.append(FixedState(index, mask, tuple(scores), tuple(rows)))
    return tuple(states)

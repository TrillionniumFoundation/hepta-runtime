"""Independent wire/output reference for the frozen three-buffer box ABI.

No producer modules, compiler, native library, or model are imported. Numerical
endpoints use the independently authored exponent/division scalar reference.
"""
import hashlib
import struct
from independent_reference import decode, project, floor_word, ceil_word, MAX32, MAX_VALUE


HEADER_BYTES = 256
MAX_N = 1024
ROW_BYTES = 32
RESULTS_AT = 3008
OUTPUT_BYTES = 101312
MAGIC = int.from_bytes(b"HBXP0001", "little")
DONE = int.from_bytes(b"BXP_DONE", "little")
VALUE_COUNT = 2 * MAX32 + 1


def rank(word):
    magnitude = word & 0x7FFFFFFF
    return MAX32 - magnitude if word >> 31 else MAX32 + magnitude


def search_steps(boundary):
    """Exact diagnostic count for the declared half-open rank search only."""
    assert 0 <= boundary <= VALUE_COUNT
    left, right, steps = 0, VALUE_COUNT, 0
    while left < right:
        middle = (left + right) // 2
        if middle < boundary:
            left = middle + 1
        else:
            right = middle
        steps += 1
    assert left == boundary and 31 <= steps <= 32
    return steps


def validate(wire, expected_header, output_bytes=OUTPUT_BYTES):
    if not (HEADER_BYTES <= len(wire) <= HEADER_BYTES + MAX_N*ROW_BYTES
            and len(expected_header) == HEADER_BYTES and output_bytes == OUTPUT_BYTES):
        return 2
    h = struct.unpack_from("<32Q", wire)
    if h[0] != MAGIC or h[1] != 1 or h[3:8] != (ROW_BYTES, OUTPUT_BYTES, 1, 1, 0):
        return 1
    if not 1 <= h[2] <= MAX_N or len(wire) != HEADER_BYTES + h[2]*ROW_BYTES:
        return 2
    if wire[:HEADER_BYTES] != expected_header:
        return 3
    for i in range(h[2]):
        ordinal, parent, eta_word, query_word = struct.unpack_from("<4Q", wire, HEADER_BYTES+i*ROW_BYTES)
        if ordinal != i:
            return 2
        try:
            decode(parent, 32)
            eta, query = decode(eta_word, 64), decode(query_word, 64)
        except ValueError:
            return 4
        if eta < 0 or abs(query) > MAX_VALUE:
            return 4
    return 0


def expected_output(wire, expected_header, output_bytes=OUTPUT_BYTES):
    code = validate(wire, expected_header, output_bytes)
    if code:
        return code, None, None
    header = struct.unpack_from("<32Q", wire)
    n = header[2]
    out = bytearray(OUTPUT_BYTES)
    h = [0] * 96
    h[0], h[1], h[2], h[4], h[5], h[6] = DONE, 1, n, 1, 1, 3*n
    h[64:96] = header
    for i in range(n):
        ordinal, parent, eta_word, query_word = struct.unpack_from("<4Q", wire, HEADER_BYTES+i*ROW_BYTES)
        result = project(parent, eta_word, query_word)
        query = decode(query_word, 64)
        floor, ceil = floor_word(query), ceil_word(query)
        equal = query-decode(floor, 32) == decode(ceil, 32)-query
        lower_rank, upper_exclusive = rank(result["lower_word"]), rank(result["upper_word"])+1
        fields = (ordinal, parent, result["lower_word"], result["upper_word"],
                  result["rn32_word"], result["stored_word"], int(result["clipped"]),
                  floor, ceil, int(equal), lower_rank, upper_exclusive)
        struct.pack_into("<12Q", out, RESULTS_AT+96*i, *fields)
        h[3] += int(result["clipped"])
        h[29] += sum(search_steps(b) for b in (lower_rank, upper_exclusive, rank(ceil)))
    struct.pack_into("<96Q", out, 0, *h)
    assert 93*n <= h[29] <= 96*n
    binding = {"valid_case_body_sha_matches_header": hashlib.sha256(wire[HEADER_BYTES:]).digest() == wire[224:256],
               "rows": n, "expected_search_steps": h[29], "full_output_bytes": len(out)}
    return 0, bytes(out), binding


def zero_search_counter(raw):
    """For comparing with producer expected files, which reserve counter zero."""
    result = bytearray(raw)
    result[29*8:30*8] = bytes(8)
    return bytes(result)

"""SOURCE_ONLY independent Fraction/integers reference; no hardware FP or HIA."""
import struct
from row_layout import *


def _u64(raw, off):
    return struct.unpack_from("<Q", raw, off)[0]


def _grid(word):
    """Exact numeric value on the binary64 2^-1074 grid, signed zeros both zero."""
    exponent = (word >> 52) & 2047
    fraction = word & ((1 << 52) - 1)
    magnitude = (((1 << 52) | fraction) << (exponent - 1)) if exponent else fraction
    return -magnitude if word & SIGN else magnitude


def reference(wire, trusted, initial_output, arithmetic):
    """One frozen invocation; refusal returns the identical complete initial bytes."""
    if len(wire) < INPUT_HEADER or len(trusted) != INPUT_HEADER:
        return 2, initial_output
    header = struct.unpack_from("<8Q", wire)
    magic, version, n, row_bytes, count, word_bytes, first, total = header
    if ((magic, version, row_bytes, count, word_bytes) !=
            (INPUT_MAGIC, VERSION, STATE_INPUT, Q_WORDS, 8) or
            tuple(_u64(wire, o) for o in (232, 240, 248)) != (1, 0, 0)):
        return 1, initial_output
    if not (1 <= n <= MAX_STATES and 1 <= total <= MAX_STATES and
            first <= MAX_STATES and first + n <= total):
        return 2, initial_output
    if len(wire) != wire_size(n) or len(initial_output) != output_size(n):
        return 2, initial_output
    if wire[:INPUT_HEADER] != trusted:
        return 3, initial_output
    q147 = struct.unpack_from("<147Q", wire, INPUT_HEADER)
    if any((w & MAG) >= CAP500 for w in q147):
        return 4, initial_output
    states = []
    for i in range(n):
        values = struct.unpack_from("<52Q", wire, input_state_offset(i))
        hidden, fixed, mask = values[:48], values[48:51], values[51]
        if any((w & MAG) > ONE for w in hidden):
            return 5, initial_output
        if fixed[0] != 0 or any((w & MAG) >= CAP500 for w in fixed[1:]):
            return 5, initial_output
        if not 1 <= mask <= 63:
            return 6, initial_output
        states.append((hidden, fixed, mask))
    out = bytearray(initial_output)
    struct.pack_into("<8Q", out, 0, OUTPUT_MAGIC, VERSION, n, STATE_OUTPUT,
                     OUTPUT_HEADER, first, total, 1)
    for i, (hidden, fixed, mask) in enumerate(states):
        caches = []
        for row in range(3):
            weights = q147[49 * row:49 * (row + 1)]
            products, prefixes = [], [0]
            for weight, value in zip(weights[:48], hidden):
                product = arithmetic.multiply(weight, value)
                products.append(product)
                prefixes.append(arithmetic.add(prefixes[-1], product))
            score = arithmetic.add(prefixes[-1], weights[48])
            caches.append((tuple(products), tuple(prefixes), weights[48], score))
        scores = (fixed[0], caches[0][3], caches[1][3], caches[2][3], fixed[1], fixed[2])
        struct.pack_into("<8Q", out, output_state_offset(i), first + i, mask, *scores)
        for row, (products, prefixes, bias, score) in enumerate(caches):
            target = row + 1
            eligible = [a for a in range(6) if a != target and mask & (1 << a)]
            competitor = None
            for a in eligible:
                if competitor is None or _grid(scores[a]) > _grid(scores[competitor]):
                    competitor = a
            legal = bool(mask & (1 << target))
            present = legal and competitor is not None
            strict = present and target > competitor
            threshold = ((arithmetic.neighbour(scores[competitor], True) if strict
                          else scores[competitor]) if present else 0)
            rb = output_row_offset(i, row)
            struct.pack_into("<8Q", out, rb, row, target,
                             U64_MAX if competitor is None else competitor,
                             int(legal), int(present), threshold, int(strict), 0)
            struct.pack_into("<48Q", out, rb + PRODUCTS_OFFSET, *products)
            struct.pack_into("<49Q", out, rb + PREFIXES_OFFSET, *prefixes)
            struct.pack_into("<Q", out, rb + BIAS_OFFSET, bias)
    return 0, bytes(out)

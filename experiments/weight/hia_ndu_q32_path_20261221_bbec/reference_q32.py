"""Independent arbitrary-precision Fraction reference, not a split-limb algorithm."""
from fractions import Fraction
import struct
from layout import *


def word(x):
    if not MIN_I64 <= x <= MAX_I64: raise ValueError('Signed Q32 domain')
    return x & MASK64

def signed(x): return x - (1 << 64) if x & SIGN else x

def encode(events, terminal, lower=MIN_I64, upper=MAX_I64):
    data = [MAGIC, 1, len(events), word(terminal), word(lower), word(upper), 0, 0]
    for instant, discount in events: data += [word(instant), word(discount)]
    return struct.pack('<' + 'Q' * len(data), *data)


def reference(raw, original_out):
    if len(raw) < HEADER: return 2, original_out
    h = struct.unpack_from('<8Q', raw)
    if h[0] != MAGIC or h[1] != 1 or h[6] or h[7]: return 1, original_out
    n = h[2]
    if not 1 <= n <= MAX_EVENTS: return 3, original_out
    if len(raw) != HEADER + 16 * n or len(original_out) != OUT_HEADER + 8 * (n + 1): return 2, original_out
    terminal, lower, upper = map(signed, h[3:6])
    if not lower < upper or not lower <= terminal <= upper: return 4, original_out
    events = []
    for i in range(n):
        instant, discount = struct.unpack_from('<2Q', raw, HEADER + 16 * i)
        if discount > SCALE: return 5, original_out
        instant = signed(instant)
        if not lower <= instant <= upper: return 4, original_out
        events.append((instant, discount))
    values = [0] * (n + 1); values[n] = terminal; count = 0
    for i in range(n - 1, -1, -1):
        instant, discount = events[i]
        continuation = round(Fraction(discount * values[i + 1], SCALE))
        raw_sum = instant + continuation
        values[i] = min(upper, max(lower, raw_sum))
        count += values[i] != raw_sum
    words = [OUT_MAGIC, 1, n, count] + [word(x) for x in values]
    return 0, struct.pack('<' + 'Q' * len(words), *words)

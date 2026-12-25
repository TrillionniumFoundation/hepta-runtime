# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New finite root-lottery domain; integer-valued F64 k and one 48-bit draw."""
import hashlib
import struct

TARGET = 'hia_root_lottery396_v1'
MAGIC_IN = int.from_bytes(b'HPTLOTI1', 'little')
MAGIC_OUT = int.from_bytes(b'HPTLOTO1', 'little')
Q, N = 1 << 48, 396
HEADER, OUT_HEADER = 256, 128
INPUT_BYTES, OUTPUT_BYTES = HEADER + 24 * N, OUT_HEADER + 8 * N


def parameter(k):
    if type(k) is not int or not 0 <= k <= Q:
        raise ValueError('k is an integer in [0,2^48]')
    return struct.pack('<d', float(k))


def decode_parameter(raw):
    if type(raw) is not bytes or len(raw) != 8:
        raise ValueError('one exact F64 word required')
    w, = struct.unpack('<Q', raw)
    if w == 0:
        return 0
    exponent = (w >> 52) & 2047
    if w >> 63 or not 1023 <= exponent <= 1071:
        raise ValueError('finite nonnegative integer k required; negative zero is rejected')
    sig, shift = (1 << 52) | (w & ((1 << 52) - 1)), 1075 - exponent
    if sig & ((1 << shift) - 1):
        raise ValueError('fractional k is not an admitted gridpoint')
    k = sig >> shift
    if k > Q:
        raise ValueError('k exceeds probability grid')
    return k


def pack(masks, safe, global_policy, k_raw, draw, generation, epoch, identities):
    if any(len(x) != N for x in (masks, safe, global_policy)):
        raise ValueError('all 396 nodes of both policies are required')
    if type(draw) is not int or not 0 <= draw < Q:
        raise ValueError('draw is a single unsigned 48-bit word')
    if any(type(x) is not int or not 1 <= x < 1 << 63 for x in (generation, epoch)):
        raise ValueError('positive bounded generation and epoch required')
    decode_parameter(k_raw)
    if len(identities) != 6:
        raise ValueError('owner, bundle, safe, global, model, world identities required')
    digests = []
    for value in identities:
        if type(value) is not str or len(value) != 64 or value != value.lower():
            raise ValueError('canonical SHA-256 identity required')
        raw = bytes.fromhex(value)
        if not any(raw):
            raise ValueError('zero identity is rejected')
        digests.append(raw)
    if hashlib.sha256(bytes(safe)).hexdigest() != identities[2] or hashlib.sha256(bytes(global_policy)).hexdigest() != identities[3]:
        raise ValueError('complete policy byte identity mismatch')
    head = struct.pack('<8Q', MAGIC_IN, 1, N, struct.unpack('<Q', k_raw)[0], draw, generation, epoch, 0)
    return head + b''.join(digests) + struct.pack('<%dQ' % (N * 3), *masks, *safe, *global_policy)


def reference(raw, extent=OUTPUT_BYTES):
    unchanged = b'\xa5' * extent
    if len(raw) != INPUT_BYTES or extent != OUTPUT_BYTES:
        return 10, unchanged
    h = struct.unpack_from('<8Q', raw)
    if (h[0], h[1], h[2], h[7]) != (MAGIC_IN, 1, N, 0) or any(not any(raw[p:p+32]) for p in range(64, 256, 32)):
        return 11, unchanged
    try:
        k = decode_parameter(raw[24:32])
    except ValueError:
        return 12, unchanged
    if not h[4] < Q or any(not 1 <= v < 1 << 63 for v in h[5:7]):
        return 13, unchanged
    masks, safe, global_policy = [struct.unpack_from('<%dQ' % N, raw, HEADER + i * 8 * N) for i in range(3)]
    for index, (mask, a, b) in enumerate(zip(masks, safe, global_policy)):
        if mask not in (49, 51, 55, 59) or a >= 6 or b >= 6 or not mask & (1 << a) or not mask & (1 << b):
            return 1000 + index, unchanged
    choice = int(h[4] < k)
    out = struct.pack('<8Q', MAGIC_OUT, 1, N, choice, k, h[4], h[5], h[6]) + raw[64:128]
    out += struct.pack('<%dQ' % N, *(global_policy if choice else safe))
    return 0, out


def decode(raw):
    if len(raw) != OUTPUT_BYTES:
        raise ValueError('complete selected policy required')
    h = struct.unpack_from('<8Q', raw)
    if h[:3] != (MAGIC_OUT, 1, N) or h[3] not in (0, 1) or h[4] > Q or h[5] >= Q:
        raise ValueError('malformed root selection result')
    words = struct.unpack_from('<%dQ' % N, raw, OUT_HEADER)
    if any(a >= 6 for a in words):
        raise ValueError('invalid action word')
    return {'choice': h[3], 'k': h[4], 'draw': h[5], 'generation': h[6], 'epoch': h[7],
        'owner_sha256': raw[64:96].hex(), 'bundle_sha256': raw[96:128].hex(), 'policy': bytes(words)}

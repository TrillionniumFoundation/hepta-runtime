"""Independent byte specification; written but not imported or run during preparation."""
import struct


def expected(wire, output_length):
    # None means the entire supplied output must retain its initial canary bytes.
    if len(wire) < 64:
        return 1, None
    magic, version, n, expected_n, stride, header, reserved0, reserved1 = struct.unpack_from('<8Q', wire)
    if magic != int.from_bytes(b'HWSPSAF1', 'little') or version != 1 or stride != 4 or header != 64 or reserved0 or reserved1:
        return 2, None
    if not 1 <= n <= 131072 or n != expected_n:
        return 3, None
    if len(wire) != 64 + 4 * n or output_length != 64 + n:
        return 1, None
    result = bytearray()
    fallback = []
    for i in range(n):
        old, parent, legal, safe = wire[64 + 4 * i:68 + 4 * i]
        code = 0
        if not 1 <= legal <= 63:
            code = 4
        elif safe > 63 or safe & legal != safe:
            code = 5
        elif old > 5 or parent > 5:
            code = 6
        elif not legal & (1 << old):
            code = 7
        elif not legal & (1 << parent):
            code = 8
        elif not safe & (1 << parent):
            code = 9
        if code:
            return 16 * (i + 1) + code, None
        if safe & (1 << old):
            result.append(old)
        else:
            result.append(parent)
            fallback.append(i)
    count = len(fallback)
    header = struct.pack('<8Q', int.from_bytes(b'HWSPSAO1', 'little'), 1, n,
                         n - count, count, count, fallback[0] if count else (1 << 64) - 1, 1)
    return 0, header + result

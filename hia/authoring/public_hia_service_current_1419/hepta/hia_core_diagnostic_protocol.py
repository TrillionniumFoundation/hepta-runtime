"""Private native diagnostic transport, independent of admission decisions.

The HIA checker owns the primary/previous structural paths and related names.
This bridge checks bounds and decodes those records; it does not parse submitted
JSON, repeat a policy check, or derive a location from a diagnostic message.
The public entry arguments and u32 admission status codes remain unchanged.
"""
from __future__ import annotations
import struct

TABLE_CAPACITY = 8192
TRAILER_BYTES = 160
DIAGNOSTIC_MAGIC = 0x3147414944484941
DIAGNOSTIC_VERSION = 1
NONE = (1 << 64) - 1
MAX_NODES = 262144
MAX_PATH = 64
KINDS = {0: "program", 1: "function", 2: "block", 3: "instruction",
         4: "terminator", 5: "value_definition", 6: "duplicate_definition",
         7: "duplicate_function", 8: "duplicate_block"}


def diagnostic_capacity(source_bytes):
    return min(MAX_NODES, (source_bytes + 1) // 2 + 1)


def diagnostic_scratch_bytes(source_bytes):
    return TABLE_CAPACITY + diagnostic_capacity(source_bytes) * 8 + TRAILER_BYTES


def decode_diagnostic(state, arena, source_bytes, status, *, function_only=False):
    """Transport only the native-owned records, rejecting malformed trailers."""
    def require(condition):
        if not condition:
            raise RuntimeError("invalid native structural diagnostic record")

    def word(buffer, at):
        require(type(at) is int and 0 <= at <= len(buffer) - 8)
        return struct.unpack_from('<Q', buffer, at)[0]

    base = len(state) - TRAILER_BYTES
    require(base >= 0)
    header = [word(state, base + i * 8) for i in range(TRAILER_BYTES // 8)]
    require(header[0] == DIAGNOSTIC_MAGIC and header[1] == DIAGNOSTIC_VERSION
            and header[2] == status and header[3] == int(function_only)
            and header[4] in KINDS and header[12] == diagnostic_capacity(source_bytes)
            and header[15] == 0 and header[19] == 0)
    table = base - TABLE_CAPACITY - header[12] * 8
    require(table >= 128 and header[11] <= header[12]
            and header[13] <= MAX_PATH and header[14] <= MAX_PATH)
    if status == 0 or header[5] == NONE:
        require(header[13] == header[14] == header[11] == 0)
        return None, ()
    require(word(arena, 0) == 5208772604367785521)
    nodes, strings, end = word(arena, 8), word(arena, 16), word(arena, 24)
    require(0 < nodes <= header[12] and strings == 64 + nodes * 56
            and strings <= end <= len(arena))
    require(header[5] < nodes and (header[10] == NONE or header[10] < nodes))

    def text(node, *, key=False):
        require(0 <= node < nodes)
        at = 64 + node * 56
        if key:
            start, size = word(arena, at + 40), word(arena, at + 48)
        else:
            require(word(arena, at) == 4)
            start, size = word(arena, at + 24), word(arena, at + 32)
        require(strings <= start <= end and size <= end - start and size <= source_bytes)
        try:
            return bytes(arena[start:start + size]).decode('utf-8', 'strict')
        except UnicodeError as error:
            raise RuntimeError("invalid native structural diagnostic UTF-8") from error

    def path(count, offset):
        parts = []
        for index in range(count):
            kind = word(state, table + offset + index * 16)
            value = word(state, table + offset + index * 16 + 8)
            require(kind in (0, 1))
            if kind == 0:
                part = text(value, key=True).replace('~', '~0').replace('/', '~1')
            else:
                require(value < nodes)
                part = str(value)
            parts.append(part)
        return ''.join('/' + part for part in reversed(parts))

    location = {"kind": KINDS[header[4]],
                "relative_path" if function_only else "path": path(header[13], 0)}
    for key, index in [('function', 6), ('block', 7), ('value', 8)]:
        if header[index] != NONE:
            location[key] = text(header[index])
    for key, index in [('operation', 16), ('function_index', 17), ('block_index', 18)]:
        if header[index] != NONE:
            require(header[index] < nodes)
            location[key] = header[index]
    if header[10] != NONE:
        location['previous_relative_path' if function_only else 'previous_path'] = path(header[14], 1024)
    else:
        require(header[14] == 0)
    related = tuple(text(word(state, table + TABLE_CAPACITY + i * 8))
                    for i in range(header[11]))
    return location, related

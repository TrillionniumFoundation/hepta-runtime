"""Host-only byte framing and validation for pure synthetic qualification."""
import hashlib
import struct
from head_layout import *


class Refused(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def need(test, status, reason):
    if not test:
        raise Refused(status, reason)


def word(data, offset):
    return struct.unpack_from('<Q', data, offset)[0]


def finite(raw, fraction, exponent):
    return ((raw >> fraction) & ((1 << exponent) - 1)) != (1 << exponent) - 1


def validate_frame(g, expected, out_size):
    need(len(g) >= HEADER_BYTES and len(expected) == EXPECTED_BYTES, 2, 'header buffer sizes')
    header = struct.unpack_from('<32Q', g)
    fixed = {0: MAGIC, 1: VERSION, 3: Q_WORDS, 4: H_WORDS, 5: INPUT_ROW_BYTES,
             6: OUTPUT_ROW_BYTES, 7: SCALE, 8: LIMBS, 9: FLAGS, 10: MAX_ROWS, 11: 0}
    need(all(header[i] == value for i, value in fixed.items()), 1, 'fixed header words')
    n = header[2]
    need(1 <= n <= MAX_ROWS, 2, 'bounded nonempty batch')
    need(len(g) == input_bytes(n) and out_size == output_bytes(n), 2, 'exact complete buffer sizes')
    need(g[:HEADER_BYTES] == expected, 3, 'independent expected header')
    q = [word(g, Q_AT + 8*i) for i in range(Q_WORDS)]
    for raw in q:
        need(raw < 1 << 32 and finite(raw, 23, 8), 4, 'finite F32 raw word in u64 slot')
    rows = []
    for index in range(n):
        base = INPUT_ROWS_AT + index * INPUT_ROW_BYTES
        ordinal, group_id, legal, safe = struct.unpack_from('<4Q', g, base)
        need(ordinal == index, 2, 'sequential complete rows')
        need(word(g, base + INPUT_RESERVED_AT) == 0, 1, 'row reserved zero')
        need(1 <= legal <= 63 and 0 <= safe <= 63, 6, 'six-bit masks and nonempty legal set')
        hidden = [word(g, base + H_AT + 8*j) for j in range(H_WORDS)]
        for j, raw in enumerate(hidden):
            need(finite(raw, 52, 11), 4, 'finite H49')
            need((raw & ((1 << 63) - 1)) <= F64_ONE, 5, 'bounded H49')
            need(j != H_WORDS-1 or raw == F64_ONE, 5, 'exact positive-one bias')
        terminal = [word(g, base + TERMINAL_AT + 8*j) for j in range(2)]
        for raw in terminal:
            need(finite(raw, 52, 11), 4, 'finite terminal score')
            need((raw & ((1 << 63) - 1)) <= F64_ONE, 5, 'bounded terminal score')
        rows.append({'ordinal': ordinal, 'group_id': group_id, 'legal': legal, 'safe': safe,
                     'hidden': hidden, 'terminal': terminal})
    return q, rows


def pack_frame(q, rows, semantic_sha256, preparation_protocol_sha256, case_name):
    if len(q) != Q_WORDS or not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError('complete synthetic frame only; mutate bytes for refusal fixtures')
    qbytes = b''.join(struct.pack('<Q', value) for value in q)
    body = bytearray()
    for index, row in enumerate(rows):
        if len(row['hidden']) != H_WORDS or len(row['terminal']) != 2:
            raise ValueError('complete synthetic row')
        body.extend(struct.pack('<4Q', index, row['group_id'], row['legal'], row['safe']))
        body.extend(struct.pack('<49Q', *row['hidden']))
        body.extend(struct.pack('<2Q', *row['terminal']))
        body.extend(struct.pack('<Q', 0))
    fixed = [MAGIC, VERSION, len(rows), Q_WORDS, H_WORDS, INPUT_ROW_BYTES, OUTPUT_ROW_BYTES,
             SCALE, LIMBS, FLAGS, MAX_ROWS, 0]
    bindings = [hashlib.sha256(qbytes).digest(), hashlib.sha256(body).digest(),
                hashlib.sha256(('synthetic-group-masks:' + case_name).encode()).digest(),
                bytes.fromhex(semantic_sha256), bytes.fromhex(preparation_protocol_sha256)]
    header = struct.pack('<12Q', *fixed) + b''.join(bindings)
    return header + qbytes + body, header, output_bytes(len(rows))

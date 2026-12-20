"""Independent finite functional references; no invocation at import time."""
import struct
from f64_layout import *
from f64_codec import get, words, need, word_bytes
from fp_word_oracle import add, mul

def head_reference(wire):
    """One reference call; each of 3*N dots performs exactly 48 mul +49 add."""
    n = get(wire, 16)
    need(1 <= n <= MAX_ROWS and len(wire) == HEAD_HEADER + WEIGHTS_BYTES + n * ROW_BYTES,
         "reference valid shape")
    parameters = words(wire[HEAD_HEADER:HEAD_HEADER + WEIGHTS_BYTES])
    out = bytearray(word_bytes((ARGMAX_MAGIC, 1, n, 6, 56, 0)))
    for i in range(n):
        base = HEAD_HEADER + WEIGHTS_BYTES + i * ROW_BYTES
        row = words(wire[base:base + ROW_BYTES])
        need(len(row) == 53 and row[48] == ONE and row[49] == 0, "reference saved row")
        scores = [row[49]]
        for j in range(3):
            acc = 0
            for k in range(48):
                acc = add(acc, mul(parameters[j * 49 + k], row[k]))
            scores.append(add(acc, parameters[j * 49 + 48]))
        scores.extend((row[50], row[51]))
        out += word_bytes((row[52], *scores))
    return bytes(out)

def patch_reference(snapshot, request):
    """Byte reference for declared valid cases; no native or floating operation."""
    out = bytearray(snapshot)
    need(len(snapshot) == HEAD_BYTES, "reference head bytes")
    count = get(request, 16)
    need(len(request) == PATCH_HEADER + PATCH_RECORD_BYTES * count, "reference record count")
    previous = -1
    for i in range(count):
        index, offset, before, after = struct.unpack_from("<QQQQ", request, PATCH_HEADER + i * 32)
        need(previous < index < Q_WORDS and offset == index * 8 and get(snapshot, offset) == before,
             "reference fixed typed edit")
        need((before & MAG) <= WEIGHT_CAP and (after & MAG) <= WEIGHT_CAP, "reference word bounds")
        struct.pack_into("<Q", out, offset, after)
        previous = index
    return bytes(out)

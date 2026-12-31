# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline fixture checks and independent census of the arithmetic domain."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from grid import TARGETS, digest, fixtures, inspect_leaf, need, plan, read_object


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("control unexpectedly accepted")


def test():
    raw = (HERE/"grid.json").read_bytes()
    need(digest(raw) == "b4e2a182c6e305066afe0a513d8851625f68667ec1d96f5cbbbb9f5b7bf049bf", "report")
    ref = json.loads(raw)
    examples = fixtures()
    flips = 0
    for packet, obj in examples.items():
        abi, shape, m, b = packet[8:12]
        target = TARGETS[abi]
        request = plan(shape, m, b)
        for i in range(len(obj)):
            mutated = obj[:i] + bytes([obj[i]^1]) + obj[i+1:]
            reject(inspect_leaf, target, mutated, request)
            flips += 1
        reject(inspect_leaf, target, obj, plan(shape, m, b^128))
        reject(inspect_leaf, TARGETS[1-abi], obj, request)
        item = packet + len(obj).to_bytes(4, "little") + obj
        reject(read_object, BytesIO(item[:-1]), packet)
        reject(read_object, BytesIO(item), packet[::-1])
        reject(read_object, BytesIO(packet+bytes(4)+obj), packet)
    # Closed-form instruction-class counts. A 3..8 byte body uses one slot;
    # the 9 and 11 byte forms spill into the second file-alignment slot.
    rates = {"zero": 1, "immediate": 255, "zero_extend": 1,
             "lea": 255 + 3*256, "imul8": (256-5)*256, "square": 256}
    lengths = Counter({3: 1, 5: 255, 7: 255+3+251, 8: 3*255, 9: 251*255+1, 11: 255})
    total = 0
    for i, target in enumerate(TARGETS):
        report = ref["results"][target]
        histogram = lengths.copy()
        histogram[4 if i else 5] += 1
        file_sizes = Counter()
        for n, count in histogram.items():
            file_sizes[(86 if i else 472) + ((n+7) & ~7)] += count
        need(rates == report["operations"], "recipes")
        need({str(k): v for k, v in histogram.items()} == report["textBytes"], "lengths")
        need({str(k): v for k, v in file_sizes.items()} == report["objectBytes"], "file lengths")
        total += sum((20 + n)*count for n, count in file_sizes.items())
    need(total == ref["archiveBytes"] and len(ref["chunks"]) == 33, "archive size and groups")
    tables = sha256()
    for k in range(257):
        base = [(k*x if k < 256 else x*x) for x in range(256)]
        for b in range(256):
            tables.update(bytes([int(k == 256), k & 255, b]))
            tables.update(bytes((v+b) % 256 for v in base))
    need(tables.hexdigest() == ref["tableSHA256"], "mathematical tables")
    return dict(fixtures=len(examples), flippedBytes=flips, wrongBindings=2*len(examples),
                malformedRecords=3*len(examples), archiveBytes=total,
                expectedTables=257*256, verifiedArchive=False, executedX64=False)


if __name__ == "__main__":
    print(json.dumps(test(), indent=2, sort_keys=True))

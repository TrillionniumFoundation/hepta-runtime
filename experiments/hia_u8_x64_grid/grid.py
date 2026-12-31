# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A bounded, streaming review of x86-64 leaf objects as data, never as callable code."""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import resource
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LEAF = HERE.parent/"hia_u8_x64_leaf"
EMITTER = "93b3512cd25171d2c961902b05a6bf4c5d9e854a6cb434586fa895988a79027e"
PINS = {
    "leaf.hepta": "5c1eccc2c860547149f4a4969bb8e4c4a23da3c6c19390726cc64e2bff6c74ca",
    "check.py": "7a6c3f817588b34cd4e7a7fdc8d90d60dc6383b8b205554e2cff8c534e59ce83",
    "objects.json": "674e9d4a6ce1daa6b10be7670896cf5cd092630348c80050cbb9818cdba1e7b6",
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


for name, key in PINS.items():
    path = LEAF/name
    need(not path.is_symlink() and digest(path.read_bytes()) == key, name)
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_x64_leaf.check import TARGETS, frame, inspect_leaf


def plan(shape, m, b):
    return dict(shape="square" if shape else "affine", multiplier=m, offset=b)


def fixtures():
    cases = {}
    for abi, shape, m, b, encoded in json.loads((LEAF/"objects.json").read_bytes()):
        p = plan(shape, m, b)
        packet = frame(TARGETS[abi], p)
        need(packet[8:12] == bytes([abi, shape, m, b]) and packet not in cases, "fixture identity")
        raw = b64decode(encoded, validate=True)
        inspect_leaf(TARGETS[abi], raw, p)
        cases[packet] = raw
    need(len(cases) == 52, "example count")
    return cases


def wire(packet, capacity=512):
    need(type(packet) is bytes and len(packet) <= 17 and 0 <= capacity <= 528, "bounded frame")
    return packet.ljust(17, b"\x00") + struct.pack("<BH", len(packet), capacity)


def limits():
    for item, cap in ((resource.RLIMIT_CPU, 8), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(item, (cap, cap))


def run(tool, requests):
    need(sys.platform == "darwin" and 0 < len(requests) <= 4096, "macOS batch size")
    need(all(len(row) == 20 for row in requests), "request wire")
    need(tool.is_file() and not tool.is_symlink() and digest(tool.read_bytes()) == EMITTER, "pinned tool")
    p = subprocess.run([str(tool.resolve())], cwd=tool.parent, env={}, input=b"".join(requests),
                       capture_output=True, timeout=12, preexec_fn=limits, check=True)
    need(not p.stderr and digest(tool.read_bytes()) == EMITTER, "tool identity")
    offset, rows = 0, []
    for _ in requests:
        n, = struct.unpack_from("<I", p.stdout, offset)
        need(n in (0, 94, 102, 480, 488), "output bound")
        rows.append(p.stdout[offset+4:offset+4+n])
        offset += 4+n
    need(offset == len(p.stdout), "complete batch")
    return rows


def native_controls(tool):
    cases = fixtures()
    bad = []
    for i in range(2):
        sample = frame(TARGETS[i], plan(0, 3, 231))
        for offset, value in ((0, 0), (7, 1), (8, 2), (8, 255), (9, 2), (9, 1),
                              (12, 1), (13, 1), (14, 1), (15, 1)):
            bad.append(wire(sample[:offset] + bytes([value]) + sample[offset+1:]))
        bad.extend(wire(packet) for packet in (b"", sample[:-1], sample + b"\0"))
        bad.extend(wire(sample, capacity) for capacity in (0, 93, 480, 488, 511))
    requests = [wire(packet, 528) for packet in cases]
    replies = run(tool, requests + bad + requests[::-1])
    need(replies == list(cases.values()) + [b""]*len(bad) + list(cases.values())[::-1],
         "52 exact fixtures, refusals and recovery")
    return dict(badPackets=len(bad), repeatedFixtures=2*len(cases))


def batches():
    # Interleave matching System V and Microsoft x64 cases for every coefficient.
    for start in range(0, 257, 8):
        rows = []
        for k in range(start, min(start+8, 257)):
            for b in range(256):
                p = plan(int(k == 256), k % 256, b)
                for target in TARGETS:
                    rows.append((target, p, frame(target, p)))
        yield rows


def read_exact(stream, size):
    data = stream.read(size)
    need(len(data) == size, "truncated archive")
    return data


def read_object(stream, packet):
    need(read_exact(stream, 16) == packet, "archive order")
    n, = struct.unpack("<I", read_exact(stream, 4))
    need(n in (94, 102, 480, 488), "archive bound")
    return read_exact(stream, n)

def audit(tool=None, stream=None):
    need(tool is not None or stream is not None, "object source")
    fixed = fixtures()
    counts, sizes, recipes, lengths = {}, {}, {}, {}
    chains, texts = {}, {}
    for t in TARGETS:
        counts[t], sizes[t], recipes[t], lengths[t] = 0, Counter(), Counter(), Counter()
        chains[t], texts[t] = sha256(), sha256()
    full, tables = sha256(), sha256()
    total_bytes, matches, chunks, groups = 0, 0, [], 0
    for batch in batches():
        if tool is not None:
            outputs = run(tool, [wire(packet) for _, _, packet in batch])
        else:
            outputs = [read_object(stream, packet) for _, _, packet in batch]
        need(len(outputs) == len(batch), "batch coverage")
        part = sha256()
        linux = None
        for (target, p, packet), obj in zip(batch, outputs):
            record = inspect_leaf(target, obj, p)
            m, b = p["multiplier"], p["offset"]
            if packet in fixed:
                need(obj == fixed[packet], "reference object")
                matches += 1
            # Count the canonical operations independently of the decoder.
            if p["shape"] == "square":
                kind, size = "square", 11 if b else 9
            elif m == 0:
                kind, size = ("immediate", 5) if b else ("zero", 3)
            elif m == 1 and b == 0:
                kind, size = "zero_extend", 5 if packet[8] == 0 else 4
            elif m in (1, 3, 5, 9):
                kind, size = "lea", 8 if m != 1 and b else 7
            else:
                kind, size = "imul8", 9 if b else 7
            code = record["text"]
            need(record["recipe"][0] == kind and len(code) == size, "canonical operation")
            if target == TARGETS[0]:
                # A second oracle: successive differences for m*x+b and x*x+b.
                current, slope = b, (1 if packet[9] else m)
                values = bytearray(256)
                for i in range(256):
                    values[i] = current
                    current = (current+slope) & 255
                    slope += packet[9]*2
                need(record["values"] == values, "finite differences")
                linux = (packet[9:12], record["values"])
            else:
                need(linux == (packet[9:12], record["values"]), "cross-ABI outputs")
                tables.update(linux[0]+linux[1])
                groups += 1
            item = packet + struct.pack("<I", len(obj)) + obj
            if tool is not None and stream is not None:
                stream.write(item)
            total_bytes += len(item)
            full.update(item)
            part.update(item)
            chains[target].update(item)
            texts[target].update(packet + bytes([len(code)]) + code)
            counts[target] += 1
            lengths[target][len(code)] += 1
            recipes[target][kind] += 1
            sizes[target][len(obj)] += 1
        chunks.append(part.hexdigest())
    if tool is None:
        need(not stream.read(1), "trailing bytes")
    need(groups == 65792 and matches == 52 and len(chunks) == 33, "complete grid")
    per_abi = {}
    for target in TARGETS:
        need(counts[target] == groups and recipes[target] == dict(
            zero=1, immediate=255, zero_extend=1, lea=1023, imul8=64256, square=256), "class totals")
        per_abi[target] = dict(programs=counts[target], objectBytes=dict(sizes[target]),
                               textBytes=dict(lengths[target]), operations=dict(recipes[target]),
                               objectStream=chains[target].hexdigest(), textStream=texts[target].hexdigest())
    return dict(objects=groups*2, inputsPerObject=256, highBitPatterns=2,
                inputPairs=groups*2*256, modelEvaluations=groups*2*256*2,
                matchedFixtures=matches, results=per_abi, archiveBytes=total_bytes,
                archiveSHA256=full.hexdigest(), tableSHA256=tables.hexdigest(), chunks=chunks,
                executedX64=False)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "read":
        with Path(sys.argv[2]).open("rb") as src:
            result = audit(stream=src)
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "generate":
        tool = Path(sys.argv[2]).absolute()
        print(json.dumps(native_controls(tool), sort_keys=True), file=sys.stderr)
        if len(sys.argv) == 4:
            with Path(sys.argv[3]).open("xb") as out:
                result = audit(tool=tool, stream=out)
        else:
            result = audit(tool=tool)
    else:
        raise SystemExit("grid.py generate MAC_TOOL [NEW_ARCHIVE] | read ARCHIVE")
    print(json.dumps(result, indent=2, sort_keys=True))

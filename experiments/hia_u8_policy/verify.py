# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Test the actual two HIA policy and leaf executables on fixed arithmetic cases."""
from base64 import b64decode
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1]), str(HERE.parent/"hia_u8_machine")]
from experiments.hia_u8_agent import backend
from experiments.hia_u8_leaf.check import frame, inspect_leaf
from decision import POLICY, LEAF, TARGETS, GOALS, REASONS, need, samples

TAG = 0x31553848
VALUES = bytes(range(256))
BASE = [TAG, 4, 3, 1, 96, 12, 440, 360, 1, 41]


def audit(root):
    backend.ROOT = root.resolve()
    driver = backend.Backend(dict(choose=POLICY, leaf=LEAF))
    ledger = sha256()
    counts = [0]*6
    def measure(raw, reason, index=256):
        reply = driver._run("choose", raw)
        need(reply == struct.pack("<QQ", reason, index), (counts, reason, index, reply.hex()))
        ledger.update(raw + reply)
        counts[reason] += 1

    def trial(rows, reason, index=256, header=BASE, right=VALUES):
        raw = struct.pack("<10Q", *header) + VALUES + right + rows
        measure(raw, reason, index)

    def change(i, n):
        out = BASE.copy()
        out[i] = n
        return out

    def pack(values):
        return b"".join(struct.pack("<QQ", a, b) for a, b in values)

    good = pack([(100000, 95000)] * 32)
    for i in range(256):
        # Two changes whenever possible. Return the first incorrect argument.
        changed = bytearray(VALUES)
        changed[i] ^= 1
        if i != 255:
            changed[255] ^= 128
        trial(good, 1, i, right=bytes(changed))
    for i, n in [(0, TAG-1), (1, 0), (1, 6), (2, 0), (2, 4), (3, 0), (3, 1025),
                 (4, 3), (5, 705), (6, 95), (7, 11), (7, 1153), (8, 2), (9, 0), (9, 10000)]:
        trial(good, 5, header=change(i, n))
    for bad in [(0, 0), (100, 0), (500000001, 1), (1, 500000001), (2**64-1, 2**64-1)]:
        trial(pack([bad]*32), 5)
    trial(good, 0)
    trial(good, 0, header=change(3, 84))
    trial(good, 2, header=change(3, 85))
    trial(good, 2, header=change(3, 81)[:2] + [2] + change(3, 81)[3:])
    trial(good, 0, header=change(5, 4))
    trial(good, 3, header=BASE[:8]+[0, 0])
    trial(good, 0, header=change(2, 1)[:8]+[0, 0])
    trial(pack([(100000, 95001)]*32), 4)
    trial(pack([(100000, 95000)]*7 + [(100000, 90000)])*4, 5)
    for i in range(4):
        groups = [good[:128]]*4
        for wins in (6, 7):
            groups[i] = pack([(100000, 90000)]*wins + [(100000, 100000)]*(8-wins))
            trial(b"".join(groups), 0 if wins >= 7 else 4)

    rng = Random(1642)
    for j in range(128):
        step = rng.randrange(1, 10000)
        threshold = max(2000, 32*step)
        rows, qualifies = [], True
        for k in range(4):
            pairs = []
            for _ in range(8):
                cost = rng.randrange(100000, 450000001)
                alt = cost * rng.randrange(800, 1000 if j % 3 else 1100) // 1000
                pairs.append((cost, alt))
            pairs.sort(key=lambda p: Fraction(p[1], p[0]))
            ratios = [Fraction(b, a) for a, b in pairs]
            wins = sum(100*b <= 98*a and a-b >= threshold for a, b in pairs)
            qualifies &= wins >= 7 and (ratios[3] + ratios[4])/2 <= Fraction(95, 100)
            rows.extend(pairs)
        trial(pack(rows), 0 if qualifies else 4, header=change(9, step))
    # The clock-dependent absolute and relative predicates are inclusive.
    trial(pack([(40000, 38000)]*32), 0)
    trial(pack([(39999, 38000)]*32), 4)
    trial(pack([(40000, 38000)]*32), 4, header=change(9, 63))
    trial(pack([(500000000, 475000000)]*32), 0)
    raw = (HERE.parent/"hia_u8_timing/raw.csv").read_bytes()
    for name, reason in (("triple", 0), ("square", 0), ("identity", 4)):
        step, body = samples(raw, name)
        trial(body, reason, header=change(9, step))

    cache = (HERE.parent/"hia_u8_leaf/objects.json").read_bytes()
    need(sha256(cache).hexdigest() == "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270",
         "reference images")
    suite = json.loads(cache)
    bounded = 0
    for example in suite.values():
        proposal = example["proposal"]
        for target, encoded in example["objects"].items():
            packet = frame(target, proposal)
            obj = driver._run("leaf", packet)
            need(obj == b64decode(encoded, validate=True), "independent boot")
            info = inspect_leaf(target, obj, proposal)
            ledger.update(packet + obj + info["values"])
            bounded += 1
    return dict(choose=sum(counts), leaf=bounded, sha256=ledger.hexdigest(),
                reasons=dict(zip((*REASONS, "invalid_record"), counts)), targetExecutions=0)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("verify.py INSTALLED_KIT")
    print(json.dumps(audit(Path(sys.argv[1])), sort_keys=True, indent=2))

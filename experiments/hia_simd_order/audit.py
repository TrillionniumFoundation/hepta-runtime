# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the exact loop transformations and address order independently of timing."""
import json
from hashlib import sha256
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"hia_simd_pair"


def need(ok):
    if not ok:
        raise ValueError("ordered pair schedule")


def read(file, stamp):
    raw = file.read_bytes()
    need(sha256(raw).hexdigest() == stamp)
    return raw


def validate(tag, words, ref):
    need(len(words) == 39)
    low_input, low_output = tag in "wy", tag in "xy"
    keep = words[3:19]+words[22:]
    changed = (3, 5, 11, 12)
    need(all(word == ref[i] for i, word in enumerate(keep) if i not in changed))
    result = {}
    for j, (reg, pos) in enumerate(((0, 6), (1, 8), (6, 14))):
        low = low_output if reg == 6 else low_input
        bias = 32 if low else 0
        fields = (bias << 10) | (reg << 5) | reg
        need(words[j] == (0x91000000 | fields) and words[j+19] == (0xd1000000 | fields))
        first, second = words[pos:pos+2]
        need(first & 0xffc00000 == (0xad000000 if reg == 6 else 0xad400000))
        need(second & 0xffc00000 == (0xac800000 if reg == 6 else 0xacc00000))
        need((first >> 5) & 31 == reg and (second >> 5) & 31 == reg)
        raw = (first >> 15) & 127
        offset = (raw if raw < 64 else raw-128)*16
        step = ((second >> 15) & 127)*16
        need(step == 64)
        addresses = [bias + offset, bias]
        need(addresses == ([0, 32] if low else [32, 0]))
        need(bias + step - ((words[j+19] >> 10) & 4095) == 64)
        group = {}
        for word, addr in zip((first, second), addresses):
            dest = word & 31
            need((word >> 10) & 31 == dest+1)
            for r, off in ((dest, addr), (dest+1, addr+16)):
                need(r not in group)
                group[r] = off
        result[reg] = group
    for i in range(4):
        # MLA accumulates A[i]*65537+B[i] into register i+4.
        need(words[10+i] == 0x4eb09404 + 33*i)
        need(i in result[0] and result[0][i] == result[1].get(i+4) == result[6].get(i+4))
    need(set(result[6].values()) == {0, 16, 32, 48})


def main(args):
    read(PREV/"audit.py", "9caf1ac243a2d7aff004916afa910508ceaeb6e0be342e44d45e422ecdb1ce9e")
    base = runpy.run_path(str(PREV/"audit.py"))
    prior = json.loads(read(PREV/"instructions.json", "fb6cfec4bb1312427d3f88b48a059a615e85e509906ee48926d8f61b422112fb"))
    reference = [int(w, 16) for w in prior["r4_batch_z"]["words"].split()]
    need(base["validate"]("r", reference) and base["check_counts"](True) == 2053)
    data = json.loads(read(HERE/"instructions.json", "806574ac2d472299300c1a5ccc8ba6d7ae35b2e962ee3d7b84ee3c720e9989fe"))
    if args:
        products = json.loads(read(Path(args[0]), "a0047240bad522ecb7767323ec5d12c36dfe8ec6998a2ba877352d3a4857e9c8"))
        need(data == {k: dict(mac=v["sha256"], elf=v["linux"], words=" ".join(f"{w:08x}" for w in v["words"]))
                      for k, v in products.items()})
    changes = 0
    for tag in "vwxy":
        words = [int(w, 16) for w in data[tag+"4_batch_z"]["words"].split()]
        validate(tag, words, reference)
        for bit in range(32*len(words)):
            alt = words.copy()
            alt[bit//32] ^= 1 << (bit % 32)
            try:
                validate(tag, alt, reference)
            except ValueError:
                changes += 1
            else:
                raise ValueError((tag, bit))
    print("templates=4 ordered_lanes=64 bit_changes_rejected=%d" % changes)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("audit.py [ORDER_JSON]")
    main(sys.argv[1:])

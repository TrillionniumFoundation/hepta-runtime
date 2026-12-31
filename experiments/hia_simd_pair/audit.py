# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check a 16-row Z loop's pointer progression, lane identity and counter scheme."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
MASK = (1 << 64)-1


def need(ok):
    if not ok:
        raise ValueError("Z loop")


def target(word, pc, cond):
    need(word & 0xff00001f == 0x54000000 | cond)
    d = (word >> 5) & 0x7ffff
    return pc + (d if d < 0x40000 else d-0x80000)


def validate(tag, words):
    pair = tag in "pr"
    fold = tag in "qr"
    need(len(words) == 33 and words[0] == 0x4f008430)
    need(sha256(struct.pack("<17I", *words[16:])).hexdigest() == "1ced700b108d5be05ffffc92a9587f44f6234f80b8ae4724fb303d30ca1c864f")
    need(words[1] == (0xf10040e7 if fold else 0xf10040ff))
    need(target(words[2], 2, 3) == (15 if fold else 16))
    if fold:
        need(words[13] == 0xf10040e7 and words[15] == 0x910040e7)
        need(target(words[14], 14, 2) == 3)
    else:
        need(words[13:15] == [0xd10040e7, 0xf10040ff])
        need(target(words[15], 15, 2) == 3)
    offsets = {0: 0, 1: 0, 6: 0}
    regs, writes = {}, {}
    for i in range(3, 13):
        w = words[i]
        rt, rn, second = w & 31, (w >> 5) & 31, (w >> 10) & 31
        if 7 <= i < 11:
            need(w & 0xfffffc00 == 0x4eb09400 and rt == i-3 and rn == i-7)
            a, b = regs[rn], regs[rt]
            need(a[0] == 0 and b == (1, a[1]))
            regs[rt] = ("sum", a[1])
            continue

        read = i < 7
        op = w & 0xffc00000
        post = op == (0xacc00000 if read else 0xac800000)
        need(post or op == (0xad400000 if read else 0xad000000))
        need(rn == (0 if i < 5 else 1 if read else 6))
        need(rt == (2*(i-3) if read else 4+2*(i-11)) and second == rt+1)
        imm = (w >> 15) & 127
        delta = 16*(imm if imm < 64 else imm-128)
        need(post == (not pair or i % 2 == 0))
        need(delta == (64 if pair and post else 32))
        start = offsets[rn]+(0 if post else delta)
        if post:
            offsets[rn] += delta
        for r, off in ((rt, start), (second, start+16)):
            need(0 <= off <= 48)
            if read:
                need(r not in regs)
                regs[r] = (rn, off)
            else:
                need(off not in writes and regs[r] == ("sum", off))
                writes[off] = r
    need(set(writes) == {0, 16, 32, 48} and set(offsets.values()) == {64})
    return fold


def check_counts(fold):
    # Exercise the finite transition, including subtraction wrap and carry.
    examples = list(range(2048)) + [4095, 4096, 4097, 131072, 131087]
    for n in examples:
        left, k = n, 0
        if fold:
            while True:
                carry, left = left >= 16, (left-16) & MASK
                if not carry:
                    left = (left+16) & MASK
                    break
                k += 1
        else:
            while left >= 16:
                left -= 16
                k += 1
        need((k, left) == divmod(n, 16))
    return len(examples)


def run(paths):
    data = (HERE/"instructions.json").read_bytes()
    need(sha256(data).hexdigest() == "fb6cfec4bb1312427d3f88b48a059a615e85e509906ee48926d8f61b422112fb")
    records = json.loads(data)
    if paths:
        raw = Path(paths[0]).read_bytes()
        need(sha256(raw).hexdigest() == "94cb6043cebca52c4beb3057a33cf8428f0d7fd0920300d54948a52ea84593f8")
        need(records == {k: dict(mac=v["sha256"], elf=v["linux"], words=" ".join(f"{w:08x}" for w in v["words"]))
                         for k, v in json.loads(raw).items()})
    negatives = lengths = 0
    for tag in "mpqr":
        words = [int(x, 16) for x in records[tag+"4_batch_z"]["words"].split()]
        lengths += check_counts(validate(tag, words))
        for bit in range(32*len(words)):
            probe = words[:]
            probe[bit//32] ^= 1 << (bit % 32)
            try:
                validate(tag, probe)
            except ValueError:
                negatives += 1
            else:
                raise ValueError((tag, bit))
    print("templates=4 lengths=%d bit_changes_rejected=%d" % (lengths, negatives))


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("audit.py [PAIRED_JSON]")
    run(sys.argv[1:])

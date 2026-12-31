# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Report each fixed linked implementation's widest AArch64 Z loop."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys


def analyze(body, rows):
    ins = [line.split(None, 2) for line in body.strip().splitlines()]
    addrs = [int(k[0], 16) for k in ins]
    loops = []
    for i, instruction in enumerate(ins):
        if instruction[1] not in ("b.hs", "b.ne"):
            continue
        target = int(instruction[2], 16)
        if target >= addrs[i] or target not in addrs:
            continue
        loop = ins[addrs.index(target):i+1]
        counts = Counter(k[1] for k in loop)
        size = sum(8 if k[1] == "stp" and k[2].startswith("q") else
                   4 if k[1] == "str" and k[2].startswith("q") else 0 for k in loop)
        if size != rows:
            continue
        mem = [k for k in loop if k[1] in ("ldp", "stp", "ldr", "str")]
        loops.append(dict(rows=rows, instructions=len(loop), opcodes=dict(counts),
                          pointerWritebacks=sum("]," in k[2] for k in mem),
                          block=[" ".join(k[1:]) for k in loop]))
    return loops[0]


def main(path):
    frame = json.loads(Path(__file__).with_name("protocol.json").read_bytes())
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != frame["linked"]["variant.asm"]:
        raise ValueError("changed disassembly")
    text = raw.decode()
    counted = text.split("\n_invokeBlock:\n", 1)[1].split("\n_", 1)[0]
    if sha256(counted.encode()).hexdigest() != frame["invokeBlock"]:
        raise ValueError("changed call count")
    report = {name: analyze(text.split("\n_"+name+"_batch_z:\n", 1)[1].split("\n_", 1)[0], rows)
              for name, rows in (("rust", 16), ("cpp", 16), ("hia", 4), ("u2", 8), ("u4", 16), ("m2", 8), ("m4", 16))}
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))

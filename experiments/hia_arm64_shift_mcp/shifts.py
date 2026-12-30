# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare explicit shifts to the same 16 contexts with the original decision controls."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent/"hia_arm64_leaf_mcp"
sys.path.insert(0,str(OLD))
import matrix
prior = matrix.schedule


def schedule(name,i):
    if i in (2,6):
        # (2^k - 1) times x+y, followed by the combined bias.
        shift,constant = (8,64) if i==2 else (3,14)
        lines = ["add w8 w0 w1",f"lsl w9 w8 {shift}","sub w8 w9 w8",f"add.i w0 w8 {constant}"]
    elif i>=10:
        k = int(name.split("_")[-1])
        op = "sub.i w8 w0 1" if k==4294967295 else f"add.i w8 w0 {k}"
        lines = [op,"lit w9 1","bic w9 w9 w1","lslv w0 w8 w9"]
    else:
        return prior(name,i)
    return "\n".join([f"HIAREG02 2 {name}",*lines,"ret",""])


def verify(kit,index):
    matrix.schedule = schedule
    try:
        report = matrix.matrix(kit,index)
    finally:
        matrix.schedule = prior
    before = json.loads((OLD/f"leaf{index}.json").read_bytes())
    for i,(key,row) in enumerate(report["cases"].items()):
        old = before["cases"][key]
        changed = i in (2,6) or i>=10
        if ([row[k] for k in ("before","after","actions","bytes")]!=
            [old[k] for k in ("before","after","actions","bytes")] or
            (row["leaf"]!=old["leaf"])!=changed or (row["plan"]!=old["plan"])!=changed):
            raise ValueError(key)
    return report


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).resolve(strict=True),int(sys.argv[2])),sort_keys=True,indent=2))

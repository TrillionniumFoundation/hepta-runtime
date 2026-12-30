# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Separate the plan decision from the two later evaluation seeds."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import policy
from policy import require

SOURCE = HERE.parent/"hia_arm64_shift_mcp"
PREVIOUS = HERE.parent/"hia_arm64_leaf_mcp"


def save(path,obj):
    with path.open("x") as f:
        print(json.dumps(obj,sort_keys=True,indent=2),file=f)


def frozen():
    original = (SOURCE/"paired.jsonl").read_bytes()
    meta = (SOURCE/"quad.json").read_bytes()
    require(sha256(original).hexdigest()=="3b76da1c1d129f70bcda20e25f2e93745c5ce84bf9621b1afe119878a769954c")
    require(sha256(meta).hexdigest()=="1fb2bab3c3eadfbcb66b1dc9c82d4badbf591657ff109f3cf7ebedadfb4a329d")
    return policy.freeze(original,json.loads(meta),json.loads((PREVIOUS/"mac_objects.json").read_bytes()),
                         json.loads((SOURCE/"mac_objects.json").read_bytes()))


def check(folder):
    stamp = json.loads((HERE/"frozen.json").read_bytes())
    require(stamp==json.loads(json.dumps(frozen())))
    old = json.loads((SOURCE/"quad.json").read_bytes())
    meta = json.loads((folder/"quad.json").read_bytes())
    for key in ("cpu","os","clang","rust","assembler","harness","files","names","count"):
        require(meta[key]==old[key])
    rows = policy.validate((folder/"paired.jsonl").read_bytes(),meta,policy.FRESH)
    old_rows = list(map(json.loads,(SOURCE/"paired.jsonl").read_bytes().splitlines()))
    require(not {r[4] for r in rows}.intersection({r[4] for r in old_rows}))
    items = {}
    for i,n in enumerate(meta["names"]):
        r = policy.evaluate(rows,i)
        decision = stamp["choices"][n]
        items[n] = dict(chosen=decision["choose"],fresh=r,
                        prefer_alternative=decision["choose"] and r["passed"])
    return dict(fresh_sha256=sha256((folder/"paired.jsonl").read_bytes()).hexdigest(),cases=items,
                selected=sum(d["chosen"] for d in items.values()),
                replicated=sum(d["prefer_alternative"] for d in items.values()))


if __name__=="__main__":
    if sys.argv[1]=="freeze":
        save(HERE/"frozen.json",frozen())
    elif sys.argv[1]=="measure":
        require(json.loads((HERE/"frozen.json").read_bytes())==json.loads(json.dumps(frozen())))
        sys.path.insert(0,str(SOURCE))
        import quad
        quad.SEEDS = policy.FRESH
        quad.measure(Path(sys.argv[2]).resolve(strict=True),Path(sys.argv[3]).absolute())
    elif sys.argv[1]=="check":
        print(json.dumps(check(Path(sys.argv[2])),sort_keys=True,indent=2))
    else:
        raise SystemExit("freeze | measure ASSEMBLER WORK | check WORK")

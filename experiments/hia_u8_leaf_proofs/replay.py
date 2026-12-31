# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use the actual stack and leaf objects. Does not run candidate code."""
from base64 import b64decode
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import certify_leaf as l

T = l.EXP / "hia_u8_timing"
L = l.EXP / "hia_u8_leaf"
l._pin(T / "cases.py", "a04a915938744de57750178dd5ab4cc2e5b4b4a55c71db2a1d46c827e9dadcd2")
sys.path.insert(0, str(l.ROOT))
from experiments.hia_u8_timing.cases import cases

a, c = l.a, l.c
programs = {key: text for key, text, _ in cases()}
baselines = json.loads(l._pin(T / "objects.json",
    "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db").read_bytes())
ios = json.loads(l._pin(HERE / "ios.json",
    "7570b8cd47809e300f894abc2df03c464b375ffebe4dc00a9c76eba025f96459").read_bytes())
leaves = json.loads(l._pin(L / "objects.json",
    "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270").read_bytes())
c._need(len(programs) == 6 and programs.keys() == baselines.keys() == ios.keys(), "inventory")
c._need(set(leaves) == {"triple", "square", "identity"}, "tasks")


def arguments(task, which, target):
    key = task + "_" + which
    baseline = baselines[key]
    apple = None
    if target != c.TARGET:
        apple = b64decode(ios[key] if target == a.IOS else baseline["apple"], validate=True)
    obj = b64decode(leaves[task]["objects"][target], validate=True)
    return (target, programs[key], b64decode(baseline["linux"], validate=True), apple,
            leaves[task]["proposal"], obj)


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    raise RuntimeError("false acceptance")


def replay(lean):
    rows = []
    for task in leaves:
        for target in (c.TARGET, a.MAC, a.IOS):
            for stage in ("original", "result"):
                args = arguments(task, stage, target)
                result = l.certify_leaf(*args, lean=lean)
                c._need(result["kernelChecked"] and
                        c._sha(l.theorem_source(*args)) == result["proofSha256"], "receipt")
                before, after = result["baseline"], result["candidate"]
                c._need(before["values"] == after["values"] and
                        before["textBytes"] > after["textBytes"], "case objective")
                rows.append([task, stage, target, before["textBytes"], after["textBytes"],
                             result["proofSha256"], result["logSha256"]])
    x = arguments("identity", "original", c.TARGET)
    y = arguments("identity", "original", a.MAC)
    z = arguments("square", "result", a.MAC)
    tests = {
        "other_function": (*y[:4], *z[4:]),
        "other_proposal": (*y[:4], z[4], y[5]),
        "wrong_platform": (*y[:5], x[5]),
        "missing_baseline": (*y[:3], None, *y[4:]),
        "extra_baseline": (*x[:3], y[3], *x[4:]),
        "other_apple": (*y[:3], arguments("identity", "original", a.IOS)[3], *y[4:]),
    }
    errors = {key: refused(l.theorem_source, *args) for key, args in tests.items()}
    # Delete Linux's required mask only in the theorem's list of code words.
    module, info = l._build(*x)
    head, body = module.split(b"theorem candidate :", 1)
    claim = b"[0x12001c00,0xd65f03c0]"
    c._need(body.count(claim) == 2, "control")
    false = head + b"theorem candidate :" + body.replace(claim, b"[0xd65f03c0]")
    errors["identity_domain"] = refused(c._kernel, lean, false, info["theorems"])
    c._need(errors["identity_domain"] == "kernel_refusal", "wrong negative")
    return dict(lean=c.VERSION, pairs=len(rows), machineObjects=9, baselineObjects=18,
                inputPairs=256*len(rows), refused=errors,
                columns=["task", "stage", "target", "before", "after", "module", "log"],
                rows=rows)


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1])), sort_keys=True, indent=2))

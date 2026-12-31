# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check twelve actual Android/Windows baseline and leaf pairs."""
from base64 import b64decode
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import certify_cross as q

c = q.c
T = q.EXP / "hia_u8_timing"
q._pin(T / "cases.py", "a04a915938744de57750178dd5ab4cc2e5b4b4a55c71db2a1d46c827e9dadcd2")
sys.path.insert(0, str(q.ROOT))
from experiments.hia_u8_timing.cases import cases


def fixture(path, digest):
    return json.loads(q._pin(path, digest).read_bytes())


programs = {k: src for k, src, _ in cases()}
linux = fixture(T / "objects.json",
                "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db")
stack = fixture(HERE / "baselines.json",
                "a01a6140b2370d64f1e29c2bba097c9972df94e33f794954cf207638fe4c1fc9")
leaves = fixture(q.EXP / "hia_u8_leaf_cross/objects.json",
                 "ebe1f940fd1b52cf8c6027d047e29cf4d134cdd5fb64243e3fb01132b35b20d3")
original = fixture(q.EXP / "hia_u8_leaf/objects.json",
                   "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270")
c._need(len(programs) == 6 and set(stack) == set(q.x.EXTRA) and
        all(cases.keys() == programs.keys() for cases in stack.values()), "inventory")


def raw(encoded):
    return b64decode(encoded, validate=True)


def arguments(target, key):
    task = key.split("_")[0]
    l, r = original[task], leaves[task]
    c._need(l["proposal"] == r["proposal"], "paired plans")
    return (target, programs[key], raw(linux[key]["linux"]), raw(stack[target][key]),
            r["proposal"], raw(r["objects"][target]), raw(l["objects"][c.TARGET]))


def refuse(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    raise AssertionError("expected refusal")


def replay(lean):
    rows = []
    for target in q.x.EXTRA:
        for name in programs:
            args = arguments(target, name)
            record = q.certify_cross(*args, lean=lean)
            before, after = record["baseline"], record["candidate"]
            c._need(record["kernelChecked"] and record["returnAgreement"] == "X0" and
                    c._sha(q.theorem_source(*args)) == record["proofSha256"], "receipt")
            c._need(before["sha256"] == c._sha(args[3]) and after["sha256"] == c._sha(args[5])
                    and before["values"] == after["values"] and
                    before["stackBytes"] == (4112 if target == q.x.WINDOWS else 4096)
                    and after["stackBytes"] == 0, "direct object binding")
            rows.append([name, target, before["textBytes"], after["textBytes"], before["sha256"],
                         after["sha256"], record["proofSha256"], record["logSha256"]])
    a = arguments(q.x.ANDROID, "identity_result")
    w = arguments(q.x.WINDOWS, "identity_result")
    wrong = arguments(q.x.WINDOWS, "triple_result")
    tests = {
        "wrong_frame_target": (*a[:3], w[3], *a[4:]),
        "linux_stack_for_android": (*a[:3], a[2], *a[4:]),
        "wrong_leaf_target": (*w[:5], a[5], w[6]),
        "wrong_leaf_reference": (*w[:6], wrong[6]),
        "different_result": (*w[:4], *wrong[4:]),
        "other_source": (w[0], wrong[1], *w[2:]),
    }
    rejected = {key: refuse(q.theorem_source, *args) for key, args in tests.items()}
    # Only edit theorem claims, never object files.
    for desc, args, before, after in [
        ("android_unmasked", a, b"[0x12001c00,0xd65f03c0]", b"[0xd65f03c0]"),
        ("windows_frame", w, b"0xa8c17bfd", b"0xa9407bfd"),
    ]:
        module, report = q._build(*args)
        start, end = module.split(b"theorem targetBaseline :", 1)
        c._need(end.count(before) == 2, "control words")
        claim = start + b"theorem targetBaseline :" + end.replace(before, after)
        rejected[desc] = refuse(c._kernel, lean, claim, report["theorems"])
        c._need(rejected[desc] == "kernel_refusal", desc)
    return dict(pairs=len(rows), inputPairs=len(rows)*256, lean=c.VERSION, refused=rejected,
                columns=["name", "target", "before", "after", "baselineSha256", "leafSha256",
                         "proofSha256", "logSha256"], rows=rows)


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1])), indent=2, sort_keys=True))

# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recheck 41 complete Windows objects, then submit the extracted words to Lean."""
from pathlib import Path
import base64
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import certify_windows as w

c = w.c
M = w.EXP / "hia_u8_machine"
P = w.EXP / "hia_u8_portable"
w._pin(P / "test.py", "1f0622def2a486b22dd08e64adc19b2e7e87ecc6e7d74d90586994b99f2f529e")
w._pin(P / "formats.py", "57d2750f3bf9d1d734c22488dd81629799f84a0b45e00dc2bcf63b1b0b0330c3")
w._pin(M / "examples.py", "5676cd7592ae2f68495ff9ea8dd960c2b7a27e54c65119a66bec3188b80da3a2")
sys.path.insert(0, str(w.ROOT))
from experiments.hia_u8_portable.test import verified, sources, cases

programs = dict(sources())
linux = json.loads((M / "fixtures.json").read_bytes())
outputs, reports = verified()
windows = outputs[w.TARGET]
c._need(len(windows) == 41 and list(windows) == [k for k, _, _ in cases()], "corpus")
c._need(reports[w.TARGET]["digest"] ==
        "7a5978ce5b006942317ada999844a974cdae5607d1f8e06ee0c8f79d3da90385", "object set")


def triple(key):
    obj, _, meta = windows[key]
    start, size = meta["textOffset"], meta["textBytes"]
    code = obj[start:start+size]
    c._need(start == 140 and meta["stackBytes"] == 4112 and meta["text"] == c._sha(code),
            "COFF relation")
    return programs[key].decode(), base64.b64decode(linux[key]["object"], validate=True), code


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    raise RuntimeError("false acceptance")


def check(lean):
    rows = []
    batches = []
    for start in range(0, len(windows), 11):
        body = ""
        names = list(w._COMMON)
        batch = list(windows)[start:start+11]
        for i, key in enumerate(batch, start):
            label = f"sample{i}"
            source, elf, text = triple(key)
            bound, _, plan, values, row = c._bind(label, source, elf)
            obj, expected, meta = windows[key]
            c._need(values == expected and row["sha256"] == meta["linux"], "reference")
            proof, _, name, info = w._windows(label, elf, text, plan, values, row)
            body += bound + proof
            names.extend([label, name])
            rows.append([key, c._sha(obj), info])
        module = w._module(body)
        stamp = c._kernel(lean, module, names)
        batches.append(dict(cases=batch, module=c._sha(module), receipt=stamp))
    first = triple("earlier")
    second = triple("double")
    wrong = triple("square")
    negatives = {}
    for key, args in {
        "object_not_text": (*second[:2], windows["double"][0]),
        "incomplete": (*first, *second[:2]),
        "different": (*first, *wrong),
        "other_code": (*second[:2], wrong[2]),
        "other_source": (wrong[0], *second[1:]),
    }.items():
        negatives[key] = refused(w.theorem_source, *args)
    pairs = []
    for src, dst in [("earlier", "double"), ("argument", "chain00")]:
        args = *triple(src), *triple(dst)
        receipt = w.certify_windows(*args, lean=lean)
        c._need(receipt["kernelChecked"] and
                receipt["proofSha256"] == c._sha(w.theorem_source(*args)), "roundtrip")
        pairs.append(receipt)
    # The negative controls change a theorem, never the COFF fixture.
    module, info = w._build(*second, None, None, None)
    head, body = module.split(b"theorem originalWin :", 1)
    for name, term, other in [
        ("probe", b"0xf90003ff", b"0xf90003fe"),
        ("post_index", b"0xa8c17bfd", b"0xa9407bfd"),
    ]:
        c._need(body.count(term) == 1, "bad control")
        false = head + b"theorem originalWin :" + body.replace(term, other)
        negatives[name] = refused(c._kernel, lean, false, info["theorems"])
        c._need(negatives[name] == "kernel_refusal", "wrong negative")
    index = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    return dict(lean=c.VERSION, windows=reports[w.TARGET], indexSha256=c._sha(index),
                batches=batches, pairs=pairs, refused=negatives)


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2, sort_keys=True))

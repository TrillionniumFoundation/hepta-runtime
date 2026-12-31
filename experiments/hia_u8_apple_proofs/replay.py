# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline replay. Supply an absolute path to Lean 4.19.0."""
from pathlib import Path
import base64
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import certify_apple as a

A = a.EXP / "hia_u8_apple"
M = a.EXP / "hia_u8_machine"
fixtures = a._pin(M / "fixtures.json", "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
mac = a._pin(A / "macos.json", "bf4353b48458ec8c46791e7ef61c3895efc903c83a039114e6510f8b5cc1b276")
ios = a._pin(A / "ios.json", "fc2264c54c12eba842a215edf0e04f52ee2f09301229d6db5b19e3893f8cf8e5")
a._pin(M / "examples.py", "5676cd7592ae2f68495ff9ea8dd960c2b7a27e54c65119a66bec3188b80da3a2")
sys.path.insert(0, str(a.ROOT))
from experiments.hia_u8_machine.examples import sources, cases, scalar

c = a.c
programs = dict(sources())
objects = json.loads(fixtures.read_bytes())
apples = {a.MAC: json.loads(mac.read_bytes()), a.IOS: json.loads(ios.read_bytes())}
ok = {key: (ops, result) for key, ops, result in cases()}
c._need(len(ok) == 41 and len(programs) == 45 and
        objects.keys() == programs.keys() == apples[a.MAC].keys() == apples[a.IOS].keys(),
        "inventory")


def triple(target, key):
    elf = objects[key]
    c._need(elf["source"] == c._sha(programs[key]), "fixture source")
    return (programs[key].decode(), base64.b64decode(elf["object"], validate=True),
            base64.b64decode(apples[target][key], validate=True))


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    raise RuntimeError("false acceptance")


def check(lean):
    records = []
    batches = []
    for start in range(0, len(ok), 11):
        body = ""
        names = list(a._COMMON)
        batch = list(ok)[start:start+11]
        for i, key in enumerate(batch, start):
            label = f"sample{i}"
            source, linux, _ = triple(a.MAC, key)
            bound, _, plan, values, row = c._bind(label, source, linux)
            c._need(values == bytes(scalar(*ok[key], x) for x in range(256)), "reference")
            body += bound
            names.append(label)
            for target in apples:
                _, _, image = triple(target, key)
                proof, _, name, data = a._apple(label, target, linux, image, plan, values, row)
                body += proof
                names.append(name)
                records.append([target, key, data])
        module = a._module(body)
        stamp = c._kernel(lean, module, names)
        batches.append(dict(cases=batch, module=c._sha(module), receipt=stamp))
    negatives = {}
    for target in apples:
        for key in sorted(programs.keys() - ok.keys()):
            src, linux, apple = triple(target, key)
            refused(a._compare, target, apple, linux)
            negatives[target + "/" + key] = refused(a.theorem_source, target, src, linux, apple)
    first = triple(a.MAC, "earlier")
    second = triple(a.MAC, "double")
    wrong = triple(a.MAC, "square")
    for key, args in {
        "ios_on_macos": (a.MAC, *triple(a.IOS, "earlier")),
        "incomplete": (a.MAC, *first, *second[:2]),
        "different": (a.MAC, *first, *wrong),
        "other_elf": (a.MAC, *second[:2], wrong[2]),
        "other_source": (a.MAC, wrong[0], *second[1:]),
    }.items():
        negatives[key] = refused(a.theorem_source, *args)
    pairs = []
    for target, src, dst in [(a.MAC, "earlier", "double"), (a.IOS, "argument", "chain00")]:
        args = (target, *triple(target, src), *triple(target, dst))
        receipt = a.certify_apple(*args, lean=lean)
        c._need(receipt["kernelChecked"] and
                receipt["proofSha256"] == c._sha(a.theorem_source(*args)), "roundtrip")
        pairs.append(receipt)
    # Negative control changes only the claimed list of words in the theorem.
    module, info = a._build(a.MAC, *second, None, None, None)
    head, body = module.split(b"theorem originalMac :", 1)
    c._need(body.count(b"0xa9407bfd") == 1, "bad control")
    false_claim = head + b"theorem originalMac :" + body.replace(b"0xa9407bfd", b"0xf94003fe")
    negatives["wrong_frame_claim"] = refused(c._kernel, lean, false_claim, info["theorems"])
    c._need(negatives["wrong_frame_claim"] == "kernel_refusal", "wrong negative")
    index = json.dumps(records, sort_keys=True, separators=(",", ":")).encode()
    return dict(lean=c.VERSION, acceptedApple=len(records), linux=len(ok),
                allInputs=len(records)*256, indexSha256=c._sha(index),
                fixtures={f.name: c._sha(f.read_bytes()) for f in (fixtures, mac, ios)},
                batches=batches, pairs=pairs, refused=negatives)


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2, sort_keys=True))

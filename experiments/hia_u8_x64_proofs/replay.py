# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline replay against the actual leaf objects; no execution or linking."""
from base64 import b64decode
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import certify_x64 as q

c, x = q.c, q.x
FILE = q._pin(q.EXP / "hia_u8_x64_leaf/objects.json",
              "674e9d4a6ce1daa6b10be7670896cf5cd092630348c80050cbb9818cdba1e7b6")
HEADER = ("hia-asm.v2 hepta.hia.program.v9 arithmetic\nexports(calc)\n"
          "fn calc(x:u8) -> (u8) effects() entry(start)\nblock start(*)\n")
BASE = (HEADER + "  a:u8 = int.add.wrap(x,x)\n  b:u8 = int.add.wrap(a,a)\n"
        "  c:u8 = int.sub.wrap(b,x)\n  ret(c)\nend\n")
LONG = HEADER + "  z:u8 = const 0\n" + "".join(
    f"  n{i}:u8 = int.add.wrap({('n'+str(i-1)) if i else 'x'},z)\n" for i in range(31)
) + "  ret(n30)\nend\n"


def source(shape, m, b):
    if shape == "square":
        start = "  a:u8 = int.mul.wrap(x,x)\n"
    else:
        start = f"  c:u8 = const {m}\n  a:u8 = int.mul.wrap(x,c)\n"
    return HEADER + start + f"  b:u8 = const {b}\n  v:u8 = int.add.wrap(a,b)\n  ret(v)\nend\n"


def corpus():
    records = {}
    for abi, formula, m, b, encoded in json.loads(FILE.read_bytes()):
        shape = ("affine", "square")[formula]
        proposal = dict(shape=shape, multiplier=m, offset=b)
        row = x.TARGETS[abi], b64decode(encoded, validate=True), proposal, source(shape, m, b)
        records[abi, formula, m, b] = row
    c._need(len(records) == 52 and
            all((1-t, k, m, b) in records for t, k, m, b in records), "paired inventory")
    return records


def refuse(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    raise AssertionError("expected refusal")


def run(lean):
    inputs = corpus()
    jobs = list(inputs.values())
    for abi in range(2):
        jobs.append((*inputs[abi, 0, 3, 0][:3], BASE))
        jobs.append((*inputs[abi, 0, 1, 0][:3], LONG))
    batches, receipts = [], []
    for start in range(0, len(jobs), 14):
        names, pieces = list(q._COMMON), []
        for i, row in enumerate(jobs[start:start+14], start):
            name = f"object{i}"
            body, receipt = q._bind(name, *row)
            pieces.append(body)
            names.append(name)
            receipts.append(receipt)
        module = q._module("".join(pieces))
        log = c._kernel(lean, module, names)
        batches.append(dict(first=start, count=len(pieces), module=c._sha(module), log=log))

    # Exercise the public API for two different calling conventions.
    api = []
    for row in (inputs[0, 0, 3, 1], inputs[1, 0, 255, 255]):
        receipt = q.certify_x64(*row, lean=lean)
        c._need(receipt["kernelChecked"] and
                c._sha(q.theorem_source(*row)) == receipt["proofSha256"], "round trip")
        api.append(receipt)

    elf = inputs[0, 0, 1, 0]
    unrelated = inputs[0, 1, 0, 0]
    errors = {
        "target": refuse(q.theorem_source, x.WINDOWS, *elf[1:]),
        "plan": refuse(q.theorem_source, *elf[:2], *unrelated[2:]),
        "source": refuse(q.theorem_source, *elf[:3], unrelated[3]),
        "limit": refuse(q.theorem_source, *elf[:3], LONG.replace(
            "  ret(n30)", "  n31:u8 = int.add.wrap(n30,z)\n  ret(n31)")),
    }
    # Negative claims are confined to the theorem text.
    preview = q.theorem_source(*elf)
    prefix, claim = preview.split(b"theorem agreementCertificate :", 1)
    for name, old, wrong in (
        ("win_arg_for_sysv", b"[0x40,0x0f,0xb6,0xc7,0xc3]", b"[0x0f,0xb6,0xc1,0xc3]"),
        ("wrong_plan", b"(.unit 0)", b"(.unit 1)"),
    ):
        c._need(old in claim, name)
        bad = prefix + b"theorem agreementCertificate :" + claim.replace(old, wrong)
        errors[name] = refuse(c._kernel, lean, bad, q._COMMON + ["agreement"])
        c._need(errors[name] == "kernel_refusal", name)
    index = json.dumps(receipts, sort_keys=True, separators=(",", ":")).encode()
    return dict(lean=c.VERSION, fixtures=c._sha(FILE.read_bytes()), records=c._sha(index),
                objects=len(inputs), sourcesAndObjects=len(jobs), inputPairs=256*len(jobs),
                batches=batches, api=api, refusals=errors)


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), indent=2, sort_keys=True))

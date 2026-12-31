# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the fixed Android and Windows fixtures with Linux and HIA source plans."""
import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
MACHINE = HERE.parent / "hia_u8_machine"
sys.path[:0] = [str(HERE), str(MACHINE)]
from check import inspect_object
from examples import cases, sources, scalar
from formats import ANDROID, WINDOWS, compare_other

PINS = {
    ANDROID: "28b6eb88008998fb6a9ff3f74395ddf1b13c2210fbc1b86d55a7bc20cadf958e",
    WINDOWS: "7a5978ce5b006942317ada999844a974cdae5607d1f8e06ee0c8f79d3da90385",
}


def need(test, message):
    if not test:
        raise ValueError(message)


def frozen(path, digest):
    raw = path.read_bytes()
    # A Windows checkout may convert only the line endings of JSON.
    raw = raw.replace(b"\r\n", b"\n")
    need(sha256(raw).hexdigest() == digest, path.name)
    return json.loads(raw)


def refusal(target, linux, data):
    try:
        compare_other(target, linux, data)
    except ValueError:
        return 1
    raise AssertionError("unexpected relation")


def verified(kit=None):
    if kit:
        sys.path.insert(0, str(kit))
        from backend import Backend
        compiler = Backend({"platform": "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584"})
    raw = frozen(MACHINE / "fixtures.json", "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
    bundles = frozen(HERE / "fixtures.json", "3e1e2d499b0bc43b1ba093021e668030e243a300f99b234973353b70227da04b")
    steps = {name: (ops, slot) for name, ops, slot in cases()}
    source = dict(sources())
    need(len(source) == 45 and len(steps) == 41 and set(bundles) == set(PINS), "manifest")
    need(set(raw) == set(source) and all(set(v) == set(source) for v in bundles.values()), "corpus")
    linux = {k: b64decode(v["object"], validate=True) for k, v in raw.items()}
    outputs = {key: {} for key in PINS}
    report = {}
    for target, pin in PINS.items():
        total, text, mismatches, changes, adjacent, wrong = sha256(), 0, 0, 0, 0, 0
        other = WINDOWS if target == ANDROID else ANDROID
        for key, s in source.items():
            need(sha256(s).hexdigest() == raw[key]["source"], key)
            obj = b64decode(bundles[target][key], validate=True)
            if kit:
                fresh = compiler._run("platform", target.encode("ascii") + b"\n" + s)
                need(fresh == obj, "regenerated " + key)
            if key not in steps:
                adjacent += refusal(target, linux[key], obj)
                continue
            proof = compare_other(target, linux[key], obj)
            info = inspect_object(linux[key])
            ops, result = steps[key]
            expected = bytes(scalar(ops, result, x) for x in range(256))
            need((info["decoded"], info["result_slot"], info["values"]) == (ops, result, expected), key)
            outputs[target][key] = (obj, expected, proof)
            total.update(sha256(obj).digest())
            text += proof["textBytes"]
            wrong += refusal(other, linux[key], obj)
            for name in steps:
                if name != key:
                    mismatches += refusal(target, linux[name], obj)
            for pos in (0, proof["textOffset"] - 1, proof["textOffset"],
                        proof["textOffset"] + proof["textBytes"] - 1, len(obj) - 1):
                changed = bytearray(obj)
                changed[pos] ^= 1
                changes += refusal(target, linux[key], bytes(changed))
        need(total.hexdigest() == pin, "object set")
        report[target] = dict(accepted=len(outputs[target]), tableBytes=len(steps)*256, textBytes=text,
                              adjacent=adjacent, changes=changes, wrongTarget=wrong, wrongPair=mismatches,
                              digest=pin)
    return outputs, report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--kit", type=Path)
    args = parser.parse_args()
    print(json.dumps(verified(args.kit.resolve() if args.kit else None)[1], sort_keys=True, indent=2))

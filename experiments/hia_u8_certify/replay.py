# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay seven fixed inputs in a checkout or in a relocated trusted kit."""
import argparse
import base64
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import certify as c

FIXTURES = "aa5b179d8c4f45392df5c3c987f842b64034883d932121011a9cb3e0ef40eac8"
TOOLS = {
    "platform": "7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584",
    "check": "862bd621bee66aa3eab5658ecebd9dcb55217436679419cc45def3a37d4df506",
    "h201": "afca96bab2d53b29d8e272f34425dcd7d0b7a7da9ccd8208fc1ae74bcb72d2a5",
    "command": "19f184cbc976851e334c823ed6246e936f520d2f868622002031d361801db277"
}
SELECT = {
    "single": ("identity",), "triple": ("triple", "times3"),
    "square": ("expanded", "factored"), "power": ("pow32", "pow6"),
}


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def digest(buf):
    return sha256(buf).hexdigest()


def trusted_kit(folder):
    folder = folder.resolve()
    for name, stamp in {**TOOLS, "backend.py": c.PINS["backend.py"][1],
                        "check.py": c.PINS["check.py"][1]}.items():
        path = folder / name
        need(path.is_file() and not path.is_symlink() and digest(path.read_bytes()) == stamp, name)
    spec = importlib.util.spec_from_file_location("_u8_replay", folder / "backend.py")
    backend = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(backend)
    return backend.Backend(TOOLS)


def load(kit):
    raw = (HERE / "cases.json").read_bytes()
    need(digest(raw) == FIXTURES, "fixtures")
    compiler = trusted_kit(kit) if kit else None
    pairs = {}
    for k, row in json.loads(raw).items():
        source, elf = row["source"], base64.b64decode(row["object"], validate=True)
        if compiler:
            fresh, _, _ = compiler._compile(source)
            need(fresh == elf, k)
            elf = fresh
        pairs[k] = (source, elf)
    return pairs


def refuse(expected, action):
    try:
        action()
    except ValueError as error:
        need(str(error) == expected, (expected, str(error)))
        return expected
    raise AssertionError("unexpected acceptance of " + expected)


def verify(lean, pairs):
    reports = {}
    for key, labels in SELECT.items():
        args = sum((pairs[name] for name in labels), ())
        evidence = c.certify(*args, lean=lean)
        module = c.theorem_source(*args)
        need(evidence["kernelChecked"] and digest(module) == evidence["proofSha256"], key)
        need(args[0].encode() not in module, "untrusted source in Lean input")
        if len(labels) == 2:
            left, right = evidence["baseline"], evidence["candidate"]
            need(left["sha256"] != right["sha256"] and left["values"] == right["values"], key)
            need(left["textBytes"] > right["textBytes"], key)
            need(evidence["theorems"] == ["original", "proposal", "replacement"], key)
        reports[key] = evidence

    triple, short, identity = pairs["triple"], pairs["times3"], pairs["identity"]
    negative = [
        refuse("different_outputs", lambda: c.certify(*triple, *identity, lean=lean)),
        refuse("instruction_relation", lambda: c.certify(triple[0], short[1], lean=lean)),
        refuse("incomplete_pair", lambda: c.certify(*identity, short[0], lean=lean)),
        refuse("instruction", lambda: c.certify(short[0].replace("const 3", "const +3"),
                                               short[1], lean=lean)),
        refuse("lean_path", lambda: c.certify(*identity, lean=Path("relative"))),
    ]
    # Real kernel control. For the fixed identity program change the claimed
    # table from 0,1,... to 1,1,... . Its first theorem must fail conversion.
    doc = c.theorem_source(*identity)
    start = b"\n    [0,1,2,3,4,5,"
    need(doc.count(start) == 1, "identity table")
    false_claim = doc.replace(start, b"\n    [1,1,2,3,4,5,")
    negative.append(refuse("kernel_refusal", lambda: c._kernel(lean, false_claim, ["original"])))
    return {"receipts": reports, "negative": negative, "fixtureSha256": FIXTURES}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kit", type=Path, help="optional trusted directory with four pinned HIA tools")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--lean", type=Path, help="trusted absolute path to Lean 4.19.0")
    action.add_argument("--theorem", choices=SELECT, help="print proof text only")
    args = parser.parse_args()
    pairs = load(args.kit)
    if args.theorem:
        values = sum((pairs[name] for name in SELECT[args.theorem]), ())
        sys.stdout.buffer.write(c.theorem_source(*values))
        return
    result = verify(args.lean, pairs)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay the fixed object profiles as inert data using only the standard library."""
import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_machine.examples import cases, scalar, sources
from experiments.hia_u8_apple.check import compare_apple


PROFILES = (
    ("macos", "arm64-apple-macos13", 1, 13, "bf4353b48458ec8c46791e7ef61c3895efc903c83a039114e6510f8b5cc1b276"),
    ("ios", "arm64-apple-ios16.0", 2, 16, "fc2264c54c12eba842a215edf0e04f52ee2f09301229d6db5b19e3893f8cf8e5"),
)


def digest(data):
    return sha256(data).hexdigest()


def need(ok):
    if not ok:
        raise ValueError("evidence mismatch")


def refused(*args):
    try:
        compare_apple(*args)
    except ValueError:
        return 1
    raise AssertionError("incorrect acceptance")


def bit_changes(target, apple, linux):
    count = 0
    for n in range(8*len(apple)):
        changed = bytearray(apple)
        changed[n//8] ^= 1 << (n % 8)
        count += refused(target, bytes(changed), linux)
    return count


def inspect(folder):
    prior = (HERE.parent/"hia_u8_machine"/"fixtures.json").read_bytes()
    need(digest(prior) == "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
    archive = json.loads(prior)
    src = dict(sources())
    positive = {name: (ops, result) for name, ops, result in cases()}
    linux = {name: b64decode(row["object"], validate=True) for name, row in archive.items()}
    need(set(archive) == set(src) and len(positive) == 41)
    need(all(archive[k]["source"] == digest(v) for k, v in src.items()))
    objects, results, counts = {}, {}, {}
    for key, target, platform, version, stamp in PROFILES:
        file = (folder/(key+".json")).read_bytes()
        need(digest(file) == stamp)
        raw = json.loads(file)
        need(set(raw) == set(src))
        objects[key] = table = {name: b64decode(buf, validate=True) for name, buf in raw.items()}
        chain = sha256()
        other = PROFILES[2-platform][1]
        count = dict(accepted=0, values=0, negative_profiles=0, wrong_platform=0,
                     wrong_pair=0, bit_changes=0, malformed=0)
        for name in sorted(src):
            obj, elf = table[name], linux[name]
            if name not in positive:
                count["negative_profiles"] += refused(target, obj, elf)
                continue
            ops, result = positive[name]
            answer = bytes(scalar(ops, result, x) for x in range(256))
            info = compare_apple(target, obj, elf)
            need(info["values"] == answer and info["decoded"] == ops and info["result_slot"] == result)
            need(info["target"] == target and info["platform"] == platform and info["minimum_os"] == version)
            need(info["symbol"] == "_calc" and info["text_offset"] == 320 and info["operations"] == len(ops))
            need(info["body_equal"] and not info["text_equal"] and info["frame"] == "aapcs64-fp-lr")
            need(info["apple_bytes"] == len(obj) and info["apple_sha256"] == digest(obj))
            need(info["elf_sha256"] == digest(elf) and info["text_sha256"] == digest(elf[64:64+info["text_bytes"]]))
            size = 36+20*len(ops)
            need(info["apple_instructions"]*4 == info["apple_text_bytes"] == size)
            need(info["apple_text_sha256"] == digest(obj[320:320+size]))
            chain.update(name.encode("ascii")+b"\0"+obj+answer)
            count["accepted"] += 1
            count["values"] += len(answer)
            count["wrong_platform"] += refused(other, obj, elf)
            for alternate in positive:
                if alternate != name:
                    count["wrong_pair"] += refused(target, obj, linux[alternate])
            if name in ("chain00", "chain32"):
                count["bit_changes"] += bit_changes(target, obj, elf)
        need(count["negative_profiles"] == 4 and count["bit_changes"] == 8*(384+1024))
        # Same output, same number of instructions, different operation and code.
        need(table["zero"] != table["cancel"])
        obj, elf = table["chain01"], linux["chain01"]
        for bad in ("", target+"\n", target.upper(), target.encode(), None, []):
            count["malformed"] += refused(bad, obj, elf)
        for bad in (b"", 1, None, memoryview(obj), bytearray(obj), obj[:-1], obj+b"\0"):
            count["malformed"] += refused(target, bad, elf)
        for bad in (b"", 1, None, memoryview(elf), bytearray(elf), elf[:-1], elf+b"\0", bytes(64)+elf[64:]):
            count["malformed"] += refused(target, obj, bad)
        counts[key] = count
        results[key] = dict(target=target, archive=stamp, sequence_sha256=chain.hexdigest())
    for name in positive:
        a, b = objects["macos"][name], objects["ios"][name]
        need(a[:192] == b[:192] and a[200:] == b[200:])
    return dict(targets=results, checks=counts, unique_programs=len(positive), unique_inputs=256*len(positive))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=HERE)
    print(json.dumps(inspect(parser.parse_args().objects), sort_keys=True, indent=2))

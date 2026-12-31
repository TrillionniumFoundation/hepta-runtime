# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run only the fixed arithmetic byte checks. ELF data is never loaded as code."""
import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check import inspect_object
from examples import cases, scalar, sources


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, help="also check CASE.o files against the frozen bytes")
    args = parser.parse_args()
    archived = (HERE / "fixtures.json").read_bytes()
    require(digest(archived) == "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b", "arithmetic archive")
    fixtures = json.loads(archived)
    positive = {name: (ops, result) for name, ops, result in cases()}
    source = dict(sources())
    require(set(source) == set(fixtures), "case list")
    evidence = {}
    refused = []
    for name, text in source.items():
        row = fixtures[name]
        require(digest(text) == row["source"], name)
        data = base64.b64decode(row["object"], validate=True)
        if args.objects:
            actual = (args.objects / (name + ".o")).read_bytes()
            require(actual == data, name)
            data = actual
        if name not in positive:
            try:
                inspect_object(data)
            except ValueError:
                refused.append(name)
                continue
            raise AssertionError(f"unexpected acceptance of {name}")
        ops, result = positive[name]
        expected = bytes(scalar(ops, result, i) for i in range(256))
        actual = inspect_object(data)
        require(actual["decoded"] == ops and actual["result_slot"] == result, name)
        require(type(actual["values"]) is bytes and actual["values"] == expected, name)
        require(actual["operations"] == len(ops), name)
        require(actual["instructions"] == 8 + 5 * len(ops), name)
        size = 32 + 20 * len(ops)
        require(actual["text_bytes"] == size and actual["text_sha256"] == digest(data[64:64 + size]), name)
        require(actual["elf_sha256"] == digest(data), name)
        evidence[name] = {"bytes": size, "output_sha256": digest(expected), "object_sha256": digest(data)}
    require(len(evidence) == 41 and len(refused) == 4, "coverage")
    report = {"accepted": len(evidence), "inputs": len(evidence) * 256,
              "refused": refused, "cases": evidence}
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

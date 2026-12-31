# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare all Android instruction words with the Apple frame proof inputs."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]
from test import verified, ANDROID, MACHINE, frozen, need
from experiments.hia_u8_apple.check import compare_apple


def main():
    mac = frozen(HERE.parent/"hia_u8_apple/macos.json",
                 "bf4353b48458ec8c46791e7ef61c3895efc903c83a039114e6510f8b5cc1b276")
    elf = frozen(MACHINE/"fixtures.json", "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b")
    total, words, joint = 0, 0, sha256()
    for name, (android, values, data) in verified()[0][ANDROID].items():
        linux = b64decode(elf[name]["object"], validate=True)
        apple = b64decode(mac[name], validate=True)
        result = compare_apple("arm64-apple-macos13", apple, linux)
        start, size = data["textOffset"], data["textBytes"]
        a = result["text_offset"]
        need(result["apple_text_bytes"] == size and result["values"] == values, "reference")
        need(apple[a:a+size] == android[start:start+size], "Android versus Mach-O code")
        total += 1
        words += size // 4
        for value in (apple, android, linux, values):
            joint.update(sha256(value).digest())
    need((total, words) == (41, 3069), "totals")
    print(json.dumps(dict(target=ANDROID, objects=total, words=words, observed=joint.hexdigest()),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

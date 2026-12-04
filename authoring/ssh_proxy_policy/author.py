#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the executable HIA policy with the retained finite binary64 owner."""
import argparse
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "public_publication_v1"))
from source_support import WORD, compile_new, tools


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    finite = (ROOT / "native/finite_binary64.hepta").read_bytes()
    pseudo = (HERE / "policy.pseudo").read_text()
    constants = {
        "REQUEST": WORD("HSPPRQ01"), "RESULT": WORD("HSPPRP01"),
        "INVALID": 0xffffffff, "CAPACITY": 0xfffffffe, "HEADER": 32,
        "ROW": 136, "PEEK_BYTES": 8192, "MIN_SECONDS": bits(0.05),
        "MAX_SECONDS": bits(60.0), "POS_INFINITY": bits(float("inf")),
        "EXPIRED": 1, "NEED_MORE": 2, "PEER_CLOSED": 3,
        "BAD_IDENTIFICATION": 4, "PEEK_LIMIT": 5,
        "SSH_PREFIX": WORD("SSH-"), "SSH_2": WORD("SSH-2.0-"),
        "SSH_199_PREFIX": WORD("SSH-1.99"),
    }
    raw, _, proof = compile_new(
        tools(args.hepta), finite,
        {"load": "f1", "put": "f3", "binary_add": "f8", "binary_sub": "f9"},
        pseudo, constants, "ssh_proxy_policy",
    )
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(f"{proof['functions']} functions, {proof['blocks']} blocks, {proof['operations']} operations")


if __name__ == "__main__":
    main()

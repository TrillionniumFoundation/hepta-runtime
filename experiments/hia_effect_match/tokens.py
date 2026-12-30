# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct a comparison-only literal table from Python JSON byte semantics."""
import json
from pathlib import Path
import sys


def table():
    tokens = bytearray()
    for byte in range(93):
        raw = json.dumps(chr(byte))[1:-1].encode()
        if len(raw)==1:
            tokens.extend(bytes(8))
        else:
            tokens.extend(raw.ljust(6,b"\0"))
            tokens.extend([(1<<len(raw))-1,len(raw)])
    return bytes(tokens)


if __name__=="__main__":
    Path(sys.argv[1]).write_bytes(table())

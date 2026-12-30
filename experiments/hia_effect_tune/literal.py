# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""For the independent GNU instruction oracle only."""
from pathlib import Path
import json
import sys


def payload(c):
    return json.dumps(chr(c))[1:-1].encode() if c<32 or c in (34,92) else bytes([c])


def literal():
    return b"".join(payload(i).ljust(8,b"\0") for i in range(256))


if __name__=="__main__":
    Path(sys.argv[1]).write_bytes(literal())

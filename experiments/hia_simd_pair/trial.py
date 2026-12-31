# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the fixed MLA sampler and CSV decoder on a separate four-plan design."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"hia_simd_mla"
OLD = "13d9303e5271ad9fb48473778fe74e69b9d1792f67161942554296b6bb7ffc9d"
NEW = "0a38280d09056b31ff7c2f5ef956d2ce8cad8e441c739fbc1d6fc8b9667a742a"
PIN = {"time.py": "937563f804b3a013b58cfa404c24968f77143d4481cff0313b7a5a35c83f268b",
       "review.py": "ff6e557bcb42cbb91e4bf2585f4371f6c34b80fe9b13d0af99461435afc87c9d"}


def bound(path, stamp):
    body = path.read_bytes()
    if sha256(body).hexdigest() != stamp:
        raise ValueError(str(path))
    return body


def adapt(s, old, new):
    if s.count(old) != 1:
        raise ValueError("MLA adapter drift")
    return s.replace(old, new)


def main(args):
    if args == ["sample"]:
        name = "time.py"
    elif len(args) == 3 and args[0] == "review":
        name = "review.py"
    else:
        raise SystemExit("trial.py sample | review EVIDENCE NEW_DIRECTORY")
    bound(HERE/"protocol.json", NEW)
    prior = bound(PREV/"elapsed.b64", "02050f01a873a2036df73465769f2fc16922e3a9f472edbc4a56bb2dda4c9889")
    used = struct.unpack_from("<29I", b64decode(prior))
    body = bound(PREV/name, PIN[name]).decode()
    body = adapt(body, OLD, NEW)
    body = adapt(body, "seen = {0, 0xd27a8b45}", "seen = {0, 0xd27a8b45, *old_starts}")
    if name == "review.py":
        body = adapt(body, 'lib["METHODS"]+["m2", "m4"]',
                     '["hia", "cpp", "rust", "m4", "p4", "q4", "r4"]')
    env = dict(__file__=str(HERE/name), __name__="frozen_adapter", old_starts=used)
    exec(compile(body, name, "exec"), env)
    if name == "time.py":
        env["main"]()
    else:
        result = env["replay"](Path(args[1]), Path(args[2]))
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])

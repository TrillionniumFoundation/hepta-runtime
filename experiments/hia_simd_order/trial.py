# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use the same seven-method schedule with a newly frozen set of four loops."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PAIR = HERE.parent/"hia_simd_pair"


def main(args):
    raw = (PAIR/"trial.py").read_bytes()
    if sha256(raw).hexdigest() != "f94abec599676abab7178a308f11a3addbcffb11228dacb79982465804f44b24":
        raise ValueError("prior trial changed")
    body = raw.decode()
    for old, new in [
        ("0a38280d09056b31ff7c2f5ef956d2ce8cad8e441c739fbc1d6fc8b9667a742a",
         "c9a1df51050d7cf543570da6b3331cdf9682dfade315e19670d47a3bb5bb1d97"),
        ('"m4", "p4", "q4", "r4"', '"v4", "w4", "x4", "y4"'),
        ("    body = bound(PREV/name, PIN[name]).decode()",
         '    history = bound(PAIR/"elapsed.b64", "37efa3d413aa9966ba878a0155ae0a74b0641ef9f70c2be5b1ce0afdec9b35dc")\n'
         '    used += struct.unpack_from("<29I", b64decode(history))\n'
         "    body = bound(PREV/name, PIN[name]).decode()")
    ]:
        if body.count(old) != 1:
            raise ValueError("adapter")
        body = body.replace(old, new)
    env = dict(__name__="order_adapter", __file__=__file__, PAIR=PAIR)
    exec(compile(body, "order_adapter.py", "exec"), env)
    env["main"](args)


if __name__ == "__main__":
    main(sys.argv[1:])

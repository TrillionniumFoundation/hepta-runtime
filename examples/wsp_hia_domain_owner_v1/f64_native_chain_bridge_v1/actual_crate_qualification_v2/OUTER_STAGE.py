# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact public source carrier entry; no H/provider/network operation."""
import hashlib
import json
import sys
import traceback

def pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("DUPLICATE_JSON_KEY")
        out[key] = value
    return out

try:
    raw = sys.stdin.buffer.read(1048577)
    if len(raw) != 284700 or hashlib.sha256(raw).hexdigest() != "65cadfaffe626b5c787aa2b99cef8af842cc7e18c7f449367645063fe148a161":
        raise ValueError("EXACT_STAGE_CARRIER")
    data = json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))
    source = data["controls"]["stage_owner.py"]["content"].encode("utf-8")
    if len(source) != 15297 or hashlib.sha256(source).hexdigest() != "a7bebce13cbcb71d53623a6933fb5acd2a8ba0cfe31dcd2f3eb87bd011196b54":
        raise ValueError("EXACT_STAGE_OWNER")
    exec(compile(source, "stage_owner.py", "exec"),
         {"__name__": "__main__", "__file__": "/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2/controls/stage_owner.py",
          "CARRIER": data, "CARRIER_RAW": raw})
except SystemExit:
    raise
except BaseException as exc:
    print(json.dumps({"status": "OUTER_PREFLIGHT_FAILURE", "type": type(exc).__name__,
                      "message": str(exc)[:2000], "traceback": traceback.format_exc()[-8000:],
                      "Rust_build": 0, "Rust_tests": 0, "native": 0, "model": 0}, sort_keys=True))
    raise SystemExit(1)

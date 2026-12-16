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
    if len(raw) != 282406 or hashlib.sha256(raw).hexdigest() != "ff3b157c1a6046499e1c06e9b5ab292ead6b1271f5f39ff6c6eedd86eda7e738":
        raise ValueError("EXACT_STAGE_CARRIER")
    data = json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))
    source = data["controls"]["stage_owner.py"]["content"].encode("utf-8")
    if len(source) != 13521 or hashlib.sha256(source).hexdigest() != "663ee18d86014ad4da24f86a1419f9868040b3c1f7301935a3390e93614d3b49":
        raise ValueError("EXACT_STAGE_OWNER")
    exec(compile(source, "stage_owner.py", "exec"),
         {"__name__": "__main__", "__file__": "/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v1/controls/stage_owner.py",
          "CARRIER": data, "CARRIER_RAW": raw})
except SystemExit:
    raise
except BaseException as exc:
    print(json.dumps({"status": "OUTER_PREFLIGHT_FAILURE", "type": type(exc).__name__,
                      "message": str(exc)[:2000], "traceback": traceback.format_exc()[-8000:],
                      "Rust_build": 0, "Rust_tests": 0, "native": 0, "model": 0}, sort_keys=True))
    raise SystemExit(1)

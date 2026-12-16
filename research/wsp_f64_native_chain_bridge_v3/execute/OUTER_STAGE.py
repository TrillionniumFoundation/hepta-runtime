# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact bounded execution-amendment carrier; no build or remote dispatch here."""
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
    if len(raw) != 42446 or hashlib.sha256(raw).hexdigest() != "436fd3e47a1f5da645ce3165915ee6accfc0c5d241a37fce46c61101e75032fe":
        raise ValueError("EXACT_V3_STAGE_CARRIER")
    data = json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))
    if set(data) != {"schema", "stage", "payload"} or data["schema"] != "wsp-f64-execution-amendment-carrier.v1":
        raise ValueError("EXACT_CARRIER_SCHEMA")
    source = data["stage"]["content"].encode("utf-8")
    if len(source) != 8165 or hashlib.sha256(source).hexdigest() != "d50273d232e65366048755f58d73e4d63e362b404751b36d199b3574f1d4a202":
        raise ValueError("EXACT_V3_STAGE_SOURCE")
    exec(compile(source, "stage_execution.py", "exec"),
         {"__name__": "__main__", "__file__": "/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/STAGE_SOURCE.original.py",
          "CARRIER": data["payload"], "CARRIER_RAW": raw, "STAGE_RAW": source})
except SystemExit:
    raise
except BaseException as exc:
    print(json.dumps({"status": "OUTER_PREFLIGHT_FAILURE", "type": type(exc).__name__,
                      "message": str(exc)[:2000], "traceback": traceback.format_exc()[-8000:],
                      "Rust_build": 0, "Rust_tests": 0, "native": 0, "model": 0}, sort_keys=True))
    raise SystemExit(1)

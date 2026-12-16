# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact lint source staging carrier; formatting only, no build or native dispatch."""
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
    if len(raw) != 176423 or hashlib.sha256(raw).hexdigest() != "761c2fd6284f91c35914c425e0507747b59318c12ce1ded41f379aa8eaf4a288":
        raise ValueError("EXACT_LINT_V4_STAGE_CARRIER")
    data = json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))
    if set(data) != {"schema", "stage", "payload"} or data["schema"] != "wsp-f64-lint-amended-stage-envelope.v1":
        raise ValueError("EXACT_CARRIER_SCHEMA")
    source = data["stage"]["content"].encode("utf-8")
    if len(source) != 13265 or hashlib.sha256(source).hexdigest() != "3892683ea0d685151828e83f64421e0f807eaa3680b60356a3ebaec880a45c9b":
        raise ValueError("EXACT_LINT_V4_STAGE_SOURCE")
    exec(compile(source, "stage_source.py", "exec"),
         {"__name__": "__main__", "__file__": "/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4/STAGE_SOURCE.original.py",
          "CARRIER": data["payload"], "CARRIER_RAW": raw, "STAGE_RAW": source})
except SystemExit:
    raise
except BaseException as exc:
    print(json.dumps({"status": "OUTER_PREFLIGHT_FAILURE", "type": type(exc).__name__,
                      "message": str(exc)[:2000], "traceback": traceback.format_exc()[-8000:],
                      "Rust_build": 0, "Rust_tests": 0, "native": 0, "model": 0}, sort_keys=True))
    raise SystemExit(1)

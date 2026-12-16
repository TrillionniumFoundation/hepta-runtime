# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exact source-stage carrier. Never starts qualification automatically."""
import hashlib
import json
import os
import platform
import sys
import traceback
from pathlib import Path
CLAIMED = False
ROOT = Path("/Users/qianqi/wsp_f64_native_chain_bridge_20261215_5177_mac_v3")
def require(ok, text):
    if not ok:
        raise RuntimeError(text)
def pairs(rows):
    out = {}
    for key, value in rows:
        require(key not in out, "DUPLICATE_JSON")
        out[key] = value
    return out
try:
    raw = sys.stdin.buffer.read(1048577)
    require(len(raw) == 217074 and hashlib.sha256(raw).hexdigest() ==
            "57dd9347bf48100ffe10dfb48aa2eeafa5b84adf7d5acb52dc20864b04a21749", "EXACT_MAC_STAGE_CARRIER")
    carrier = json.loads(raw, object_pairs_hook=pairs)
    require(set(carrier) == {"schema", "files"} and
            carrier["schema"] == "wsp-f64-mac-same-source-stage-carrier.v1", "CARRIER_SCHEMA")
    rows = carrier["files"]
    require(len(rows) == 7 and len({x["path"] for x in rows}) == 7 and
            {x["path"] for x in rows} == {"mac_control_common.py", "stage_source.py",
             "qualify_mac.py", "CONFIG.json", "SOURCE_DELTA.json", "EXPECTED_NEW_TESTS.json", "CONTROL_SEAL.json"},
            "CONTROL_SET")
    sources = {}
    for row in rows:
        value = row["content"].encode("utf-8")
        require(len(value) == row["bytes"] and hashlib.sha256(value).hexdigest() == row["sha256"],
                "CONTROL_PIN")
        sources[row["path"]] = value
    cfg = json.loads(sources["CONFIG.json"], object_pairs_hook=pairs)
    require(cfg["task_root"] == str(ROOT) and os.geteuid() == 501 and
            platform.system() == "Darwin" and platform.machine() == "arm64" and
            platform.python_version() == "3.9.6", "OBSERVED_MAC_PYTHON")
    helper = {"__name__": "mac_stage_helpers", "__file__": str(ROOT / "control" / "mac_control_common.py")}
    exec(compile(sources["mac_control_common.py"], "mac_control_common.py", "exec"), helper)
    helper["identity"](Path(sys.executable).resolve(), 33554432, cfg["python"])
    helper["identity"](cfg["overlay_archive"]["path"], 1048576, cfg["overlay_archive"])
    require(ROOT.parent.resolve(strict=True) == ROOT.parent and not os.path.lexists(ROOT),
            "CREATE_ONLY_TASK_NAMESPACE")
    os.umask(0o077)
    helper["mkdir"](ROOT)
    CLAIMED = True
    helper["mkdir"](ROOT / "control")
    helper["write_new"](ROOT / "CARRIER.original.json", raw, 1048576)
    for name, value in sources.items():
        helper["write_new"](ROOT / "control" / name, value, 1048576)
    helper["write_new"](ROOT / "OUTER_ADMISSION.json", helper["canonical"]({
        "schema": "wsp-f64-mac-source-stage-outer.v1", "carrier": helper["pin"](raw),
        "task_root": str(ROOT), "original_overlay": cfg["overlay_archive"],
        "Rust_builds": 0, "tests": 0, "native_gate_calls": 0, "model_calls": 0}))
    sys.argv = [str(ROOT / "control" / "stage_source.py")]
    exec(compile(sources["stage_source.py"], sys.argv[0], "exec"),
         {"__name__": "__main__", "__file__": sys.argv[0]})
except SystemExit:
    raise
except BaseException as exc:
    result = {"status": "OUTER_FAILED_OR_PARTIAL", "task_claimed": CLAIMED,
              "type": type(exc).__name__, "message": str(exc)[:2000],
              "traceback": traceback.format_exc()[-8000:], "Rust_builds": 0,
              "tests": 0, "native_gate_calls": 0, "model_calls": 0}
    if CLAIMED:
        try:
            helper["write_new"](ROOT / "OUTER_FAILURE.json", helper["canonical"](result))
        except BaseException as write_error:
            result["failure_receipt_write_error"] = str(write_error)[:1000]
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(1)

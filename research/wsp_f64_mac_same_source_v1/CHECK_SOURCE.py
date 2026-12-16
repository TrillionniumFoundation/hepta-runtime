# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Local AST and byte-binding check only; does not import the staged modules."""
import ast
import hashlib
import json
from pathlib import Path
import sys
root = Path(__file__).resolve().parent
checks = []
def check(name, value):
    if not value:
        raise RuntimeError(name)
    checks.append(name)
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
def read(name):
    return (root / name).read_bytes()
def data(name):
    return json.loads(read(name))
sources = {}
for name in ("mac_control_common.py", "stage_source.py", "qualify_mac.py", "OUTER_STAGE.py"):
    raw = read(name)
    sources[name] = ast.parse(raw, name, feature_version=(3, 9))
    check("AST_PYTHON39:" + name, True)
carrier = data("STAGE_CARRIER.json")
seal = data("CONTROL_SEAL.json")
check("SIX_CARRIER_ROLES", len(carrier["files"]) == 6 and len({x["path"] for x in carrier["files"]}) == 6)
for row in carrier["files"]:
    raw = read(row["path"])
    check("CARRIER:" + row["path"],
          row["content"].encode() == raw and pin(raw) == {k: row[k] for k in ("bytes", "sha256")})
for row in seal["files"]:
    check("SEAL:" + row["path"], pin(read(row["path"])) == {k: row[k] for k in ("bytes", "sha256")})
cfg = data("CONFIG.json")
request = data("UNEXECUTED_STAGE_REQUEST.json")
check("ORIGINAL_STAGE_STDIN", request["stdin"].encode() == read("STAGE_CARRIER.json"))
check("ORIGINAL_OUTER", request["args"] == ["-I", "-B", "-u", "-c", read("OUTER_STAGE.py").decode()])
check("MAC_H_FIELDS", request["host"] == "mac" and request["cwd"] == "/Users/qianqi"
      and "cpu_quota_percent" not in request and "memory_max_bytes" not in request)
check("OBSERVED_PYTHON", request["executable"] == cfg["python"]["path"]
      and cfg["python"]["sha256"] == "4922e7e2cd78a2e2d1637b24f22e72f6ce9611fa41f2b37d09e73f51427f4e3a")
check("SIX_TOOL_PINS", len(cfg["tools"]) == 6 and all(x["path"].startswith(
      "/Users/qianqi/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin/") for x in cfg["tools"].values()))
check("ACTUAL_MATCHED_BACKEND", cfg["version_stdout"]["rustc"] == cfg["version_stdout"]["clippy-driver"])
check("ZIP_32", len(cfg["overlay_members"]) == 32
      and sum(x["path"].startswith("overlay/") for x in cfg["overlay_members"]) == 29
      and cfg["overlay_archive"]["bytes"] == 767516)
expected = data("EXPECTED_NEW_TESTS.json")
check("UNCHANGED_25_NAMES", len(expected["tests"]) == 25 and expected["tests"] == sorted(set(expected["tests"])))
check("OLD_TEST_SELECTION_BYTES", pin(read("EXPECTED_NEW_TESTS.json")) ==
      {"bytes": 3037, "sha256": "a13455653c5ba7016038840182823520708f77bb27faeeab7cf8b3b1c21b9707"})
common_pin = pin(read("mac_control_common.py"))
for name in ("stage_source.py", "qualify_mac.py"):
    text = read(name).decode()
    check("COMMON_LITERAL:" + name, str(common_pin["bytes"]) in text and common_pin["sha256"] in text)
    check("NO_PLACEHOLDER:" + name, "__COMMON_" not in text)
stage_text = read("stage_source.py").decode()
check("GENERATED_REQUEST_CWD", '"cwd": str(root)' in stage_text and '"working_directory"' not in stage_text)
check("NO_AUTOMATIC_QUALIFICATION", "qualify_mac.py" in stage_text and
      all(not isinstance(node, ast.Call) or
          not (isinstance(node.func, ast.Attribute) and node.func.attr == "Popen")
          for node in ast.walk(sources["stage_source.py"])))
check("EXACT_SOURCE_TOTAL", cfg["base_commit"] == "6ca0a2a6dd7404901e49e725b57209ddfa1a4964"
      and cfg["base_tree"] == "8f71f75076a2a2919fe5764446522bbbf4444017"
      and cfg["source_snapshot"]["sha256"] == "fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560")
result = {"schema": "wsp-f64-mac-source-only-check.v1", "status": "PASS",
          "checks": checks, "count": len(checks), "Python": sys.version.split()[0],
          "AST_only": True, "staged_source_imports": 0, "Rust_build": 0,
          "Rust_tests": 0, "H": 0, "native_gate_calls": 0, "model_calls": 0}
print(json.dumps(result, sort_keys=True, indent=2))

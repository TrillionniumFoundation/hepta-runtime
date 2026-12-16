# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Local stdlib source checks only. Does not import scientific/control modules."""
import ast
import hashlib
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
def load(name):
    return json.loads((ROOT / name).read_bytes())
def need(ok, why):
    if not ok:
        raise ValueError(why)
def main():
    started = time.monotonic()
    cfg = load("controls/CONFIG.json")
    checks = []
    def check(ok, why):
        need(ok, why)
        checks.append(why)
    py = ["OUTER_STAGE.py", "controls/control_common.py",
          "controls/stage_source.py", "controls/qualify_clean.py"]
    for name in py:
        ast.parse((ROOT / name).read_text(), filename=name)
        checks.append("AST:" + name)
    seal = load("controls/CONTROL_SEAL.json")
    for name, wanted in seal["files"].items():
        check(pin((ROOT / "controls" / name).read_bytes()) == wanted, "CONTROL:" + name)
    carrier_raw = (ROOT / "STAGE_STDIN.json").read_bytes()
    carrier = json.loads(carrier_raw)
    check(set(carrier["files"]) == {"control_common.py", "stage_source.py",
          "qualify_clean.py", "CONFIG.json", "CONTROL_SEAL.json"}, "CARRIER_SET")
    for name, row in carrier["files"].items():
        raw = (ROOT / "controls" / name).read_bytes()
        check(row["content"].encode() == raw and pin(raw) ==
              {key: row[key] for key in ("bytes", "sha256")}, "CARRIER:" + name)
    request = load("UNEXECUTED_STAGE_REQUEST.json")
    check(request["stdin"].encode() == carrier_raw, "REQUEST_STDIN_EXACT")
    check(request["args"][:4] == ["-I", "-B", "-u", "-c"] and
          request["args"][4] == (ROOT / "OUTER_STAGE.py").read_text(), "REQUEST_OUTER_EXACT")
    check(request["host"] == "ai395" and request["executable"] == "/usr/bin/python3.14"
          and request["cwd"] == "/home/qq" and request["timeout_seconds"] == 250
          and request["memory_max_bytes"] == 2147483648
          and request["cpu_quota_percent"] == 100, "REQUEST_FIXED_RESOURCE_SCOPE")
    check(request["idempotency_key"] ==
          "wsp-f64-mcp-native-owner-source-stage-20261215-5177-v1", "ORIGINAL_STAGE_KEY")
    outer = ast.parse((ROOT / "OUTER_STAGE.py").read_text())
    assignments = {}
    for node in outer.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                assignments[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass
    check(assignments["CARRIER"] == pin(carrier_raw), "OUTER_COMPLETE_CARRIER_PIN")
    check(assignments["EXPECTED"] == {n: pin((ROOT / "controls" / n).read_bytes())
          for n in carrier["files"]}, "OUTER_CONTROL_PINS")
    additions = 0
    delta = 0
    for row in cfg["overlay"]:
        raw = (ROOT / "overlay" / row["path"]).read_bytes()
        check(pin(raw) == row["after"] and raw == row["content"].encode(), "RUST_OVERLAY:" + row["path"])
        check(raw.startswith(b"// Copyright 2026 Muvon Un Limited\n// SPDX-License-Identifier: Apache-2.0\n"),
              "RUST_HEADER:" + row["path"])
        check(re.search(rb"\.(?:expect|unwrap)\s*\(", raw) is None, "NO_EXPECT_UNWRAP:" + row["path"])
        additions += row["before"] is None
        delta += row["after"]["bytes"] - (row["before"]["bytes"] if row["before"] else 0)
    check(len(cfg["overlay"]) == 7 and additions == 5 and
          cfg["preformat_source"] == {"files": cfg["qualified_base_source"]["files"] + additions,
          "bytes": cfg["qualified_base_source"]["bytes"] + delta}, "EXACT_PREFORMAT_SOURCE_COUNTS")
    folder = ROOT / "overlay/src/mcp/wsp_domain_owner/f64_native_chain"
    old_mod = (ROOT / "reference/ORIGINAL_MOD.rs").read_bytes()
    new_mod = (folder / "mod.rs").read_bytes()
    check(new_mod.startswith(old_mod), "MOD_EXACT_OLD_PREFIX")
    old_packet = (ROOT / "reference/ORIGINAL_PACKET.rs").read_text()
    new_packet = (folder / "packet.rs").read_text()
    begin = new_packet.index("/// Pure complete-output validation for the separately labelled root-MCP boundary.")
    prefix = new_packet[:begin]
    # The wrapper is inserted before the unchanged external tests declaration.
    marker = '#[cfg(test)]'
    tests_at = new_packet.index(marker, begin)
    removed = prefix + new_packet[tests_at:]
    check(removed == old_packet, "PACKET_EXACT_SINGLE_ADDITION")
    test_names = []
    for module in ("mcp_contract", "mcp_owner"):
        raw = (folder / (module + "_tests.rs")).read_text()
        names = re.findall(r"#\[test\]\s*fn\s+([a-z_0-9]+)\s*\(", raw)
        test_names += ["mcp::wsp_domain_owner::f64_native_chain::" + module + "::tests::" + n for n in names]
    check(sorted(test_names) == cfg["tests"] and len(test_names) == len(set(test_names)) == 24,
          "EXACT_NEW24_DECLARATIONS")
    check(len(cfg["old27"]) == 27 and sorted(cfg["old27"] + cfg["tests"]) ==
          cfg["all_listed_tests"] and len(set(cfg["all_listed_tests"])) == 51, "OLD27_PLUS_NEW24")
    actual = load("evidence/PRIOR_V6_RESULTS.original.json")
    complete = load("evidence/PRIOR_V6_COMPLETE.original.json")
    old = cfg["previous_qualification"]
    for name, role in (("RESULTS", "result"), ("COMPLETE", "complete")):
        check(pin((ROOT / ("evidence/PRIOR_V6_" + name + ".original.json")).read_bytes()) ==
              {key: old[role][key] for key in ("bytes", "sha256")}, "ORIGINAL_V6_" + name)
    check(complete["RESULTS"] == old["result"] and actual["status"] == complete["status"] ==
          "PASS_SAME27_BUILD_FMT_STRICT_CLIPPY" and actual["tests_passed"] == 27 and
          actual["tests_executed"] == 27 and actual["all_descendants_reaped"] is True and
          actual["new_source_snapshot"] == cfg["qualified_base_snapshot"], "ORIGINAL_V6_COMPLETION_JOIN")
    result = {"schema": "wsp-f64-mcp-local-source-check.v1", "status": "PASS_SOURCE_CHECK_ONLY",
              "checks": checks, "check_count": len(checks), "python_AST": len(py),
              "new_Rust_executions": 0, "H": 0, "native": 0, "model": 0, "DP": 0, "refs": 0,
              "Rust_compile_or_runtime_success_claimed": False, "wall_seconds": time.monotonic() - started}
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
if __name__ == "__main__":
    main()

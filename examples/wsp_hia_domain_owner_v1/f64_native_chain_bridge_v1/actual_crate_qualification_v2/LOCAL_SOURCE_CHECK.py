# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read/hash/AST metadata only. Never import or execute prepared owners or Rust."""
import ast
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path("/dev/shm/wsp_f64_native_chain_execution_5177_v2")
EXPECT_SHA = "38648e443a57afe8b9bdbb4d7548bc1045a2ea5758ff70709b8e03a4c2c17652"

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def need(ok, label):
    if not ok:
        raise RuntimeError(label)

start = time.monotonic()
expected_raw = (ROOT / "LOCAL_EXPECTED_FILE_PINS.json").read_bytes()
need(pin(expected_raw)["sha256"] == EXPECT_SHA, "EXPECTED_MANIFEST")
expected = json.loads(expected_raw)
checked = []
for name, wanted in sorted(expected.items()):
    raw = (ROOT / name).read_bytes()
    need(pin(raw) == wanted, "LOCAL_EXACT_PIN:" + name)
    checked.append({"path": name, **wanted})
parsed = []
trees = {}
for name in ("control_common.py", "stage_owner.py", "qualify_owner.py", "OUTER_STAGE.py"):
    trees[name] = ast.parse((ROOT / name).read_bytes(), filename=name)
    parsed.append(name)
carrier_raw = (ROOT / "STAGE_CARRIER.json").read_bytes()
carrier = json.loads(carrier_raw)
manifest = json.loads(carrier["package_manifest"])
need(len(carrier["package"]) == len(manifest["files"]) == 35, "EXACT35")
for row in manifest["files"]:
    content = carrier["package"][row["path"]]
    need(pin(content["content"].encode()) == {k: row[k] for k in ("bytes", "sha256")} ==
         {k: content[k] for k in ("bytes", "sha256")}, "ORIGINAL35_PIN")
need(sum(row["bytes"] for row in manifest["files"]) == 205919, "TOTAL35")
for name, item in carrier["controls"].items():
    need(item["content"].encode() == (ROOT / name).read_bytes(), "CONTROL_EMBED")
request = json.loads((ROOT / "UNEXECUTED_STAGE_REQUEST.json").read_bytes())
need(request["stdin"].encode() == carrier_raw and len(carrier_raw) < 1048576, "H_EXACT_STDIN")
need(request["args"] == ["-I", "-B", "-u", "-c", (ROOT / "OUTER_STAGE.py").read_text()], "H_EXACT_ARGV")
need(request["host"] == "ai395" and request["timeout_seconds"] == 180 and
     request["memory_max_bytes"] == 2147483648 and request["cpu_quota_percent"] == 100, "H_PROFILE")
need(pin(carrier_raw)["sha256"] in request["args"][-1] and
     pin((ROOT/"stage_owner.py").read_bytes())["sha256"] in request["args"][-1], "OUTER_BINDINGS")
assigned = {node.targets[0].id: ast.literal_eval(node.value)
            for node in trees["qualify_owner.py"].body
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and
               isinstance(node.targets[0], ast.Name) and node.targets[0].id in ("EXPECTED_TESTS", "CONFIG_PIN")}
need(assigned["CONFIG_PIN"] == pin((ROOT/"CONFIG.json").read_bytes()), "CONFIG_PIN")
tests = json.loads((ROOT / "EXPECTED_NEW_TESTS.json").read_bytes())["tests"]
need(assigned["EXPECTED_TESTS"] == tests == sorted(set(tests)) and len(tests) == 25, "EXACT25_LIST")
found = []
for module, filename in (("artifact","f64_artifact_tests.rs"),("journal","journal_tests.rs"),
                         ("owner","owner_tests.rs"),("packet","packet_tests.rs"),("rollback","rollback_tests.rs")):
    text = carrier["package"]["src/"+filename]["content"]
    for match in re.finditer(r"#\[(?:tokio::)?test(?:[^\]]*)\]\s*(?:async\s+)?fn\s+([A-Za-z_]\w*)", text):
        found.append("mcp::wsp_domain_owner::f64_native_chain::"+module+"::tests::"+match.group(1))
need(sorted(found) == tests, "DECLARED_RUST_FUNCTION_METADATA")
old = json.loads((ROOT/"ORIGINAL_NATIVE34_RESULTS.json").read_bytes())
need(old["status"] == "PASS" and old["tests_passed"] == old["tests_executed"] == 34 and
     old["all_descendants_reaped"] is True, "HISTORICAL34_NOT_RERUN")
result = {
 "schema":"wsp-f64-execution-local-metadata-check.v1", "status":"PASS_SOURCE_METADATA_ONLY",
 "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(), "python":sys.version,
 "files":checked,"AST_sources":parsed,"AST_count":len(parsed),
 "exact_original_package_members":35,"original_package_bytes":205919,
 "Rust_test_definitions_counted":len(found),"actual_Rust_build":0,"actual_Rust_tests":0,
 "rustfmt":0,"clippy":0,"H":0,"provider":0,"native":0,"model":0,"DP":0,"refs":0,
 "old_qualification_repeated":False,"owner_or_stage_source_executed":False,
 "wall_seconds":time.monotonic()-start
}
out=ROOT/"LOCAL_SOURCE_CHECK_RESULT.json"
with out.open("xb") as stream:
    stream.write(json.dumps(result,sort_keys=True,indent=2).encode()+b"\n")
print(json.dumps({"status":result["status"],"AST":len(parsed),"Rust_tests":0,
                  "result":pin(out.read_bytes())},sort_keys=True))

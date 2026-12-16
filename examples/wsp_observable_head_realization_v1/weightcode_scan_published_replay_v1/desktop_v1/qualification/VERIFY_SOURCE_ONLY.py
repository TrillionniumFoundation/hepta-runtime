# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Local author source/AST metadata check; never imports target modules."""
import ast
import hashlib
import json
from pathlib import Path
import sys
import time

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    start = time.monotonic()
    root = Path(sys.argv[1])
    input_raw = (root / "SOURCE_CHECK_INPUT.json").read_bytes()
    data = json.loads(input_raw)
    checks = []
    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        checks.append(label)
    active = {x["path"]: x["content"] for x in data["active"]["files"]}
    parent = {x["path"]: x["content"] for x in data["parent"]["files"]}
    check("active18", len(active) == 18 == len(data["active"]["files"]))
    for row in data["active"]["files"]:
        check("active_pin:" + row["path"], pin(row["content"].encode()) == {"bytes": row["bytes"], "sha256": row["sha256"]})
    for row in data["parent"]["files"]:
        check("parent_pin:" + row["path"], pin(row["content"].encode()) == {"bytes": row["bytes"], "sha256": row["sha256"]})
    seal = json.loads(active["SOURCE_SEAL.json"])
    check("seal17_unique", len(seal["files"]) == 17 and sorted(x["path"] for x in seal["files"]) == sorted(set(active) - {"SOURCE_SEAL.json"}))
    for row in seal["files"]:
        check("seal_pin:" + row["path"], pin(active[row["path"]].encode()) == {"bytes": row["bytes"], "sha256": row["sha256"]})
    for name in sorted(active):
        if name.endswith(".py"):
            ast.parse(active[name], filename=name)
            checks.append("AST_only:" + name)
    ast.parse(data["materializer"], filename="MATERIALIZE_SOURCE.py")
    checks.append("AST_only:MATERIALIZE_SOURCE.py")
    for name in ("environment_binding.py", "prepare_environment.py", "result_audit.py", "run_once.py", "stage_assets.py",
                 "HF_ORIGINAL_BINDINGS.json", "SOURCE_BINDINGS.json", "UPSTREAM_TREE.json"):
        check("unchanged:" + name, active[name] == parent[name])
    restored = active["common.py"]
    for item in reversed(data["common_literal_diff"]):
        check("inverse_unique:" + item["label"], restored.count(item["new"]) == 1)
        restored = restored.replace(item["new"], item["old"])
    check("common_exact_inverse", restored == parent["common.py"])
    old_protocol, protocol = json.loads(parent["PROTOCOL.json"]), json.loads(active["PROTOCOL.json"])
    for section in ("fixed_case", "prospective_science", "acceptance", "failure", "scope", "historical_record"):
        check("unchanged_protocol:" + section, protocol[section] == old_protocol[section])
    keys = []
    for name in ("BYTE_STAGE_REQUEST.json", "ENV_SETUP_REQUEST.json", "ENV_BINDING_REQUEST.json", "SCIENCE_REQUEST.json"):
        old, now = json.loads(parent[name]), json.loads(active[name])
        check("request_B:" + name, now["args"][:3] == ["-I", "-B", "-u"] == old["args"][:3])
        for k in ("timeout_seconds", "cpu_quota_percent", "memory_max_bytes", "env"):
            check("request_same_limit:" + name + ":" + k, now[k] == old[k])
        check("request_new_owner:" + name, now["idempotency_key"] != old["idempotency_key"] and now["host"] == "desktop")
        keys.append(now["idempotency_key"])
    transport = data["materializer_request"]
    check("transport_exact_code", transport["args"] == ["-I", "-B", "-u", "-c", data["materializer"]])
    check("transport_exact_stdin", transport["stdin"] == data["carrier_raw"])
    check("transport_carrier_same", json.loads(transport["stdin"]) == data["active"])
    check("five_unique_new_keys", len(set(keys + [transport["idempotency_key"]])) == 5)
    check("transport_limits", transport["timeout_seconds"] == 40 and transport["cpu_quota_percent"] == 100 and transport["memory_max_bytes"] == 536870912)
    check("unfilled_environment_review", json.loads(active["SCIENCE_REQUEST.json"])["args"][-1] == "__EXACT_ENVIRONMENT_BINDING_SHA256__")
    wheel = json.loads(active["DOWNLOAD_CONTRACT.json"])["numpy_wheel"]
    line = next(x for x in data["uv_lock"].splitlines() if wheel["url"] in x)
    check("cp313_wheel_exact_lock_record", 'hash = "sha256:' + wheel["sha256"] + '"' in line and 'size = ' + str(wheel["bytes"]) in line)
    check("upstream_uv_lock_sha", pin(data["uv_lock"].encode()) == {"bytes": 258595, "sha256": "cc0fd869d9d3e505412334a54e2856a2d63bc01e662aea5b6c380cacd9579eed"})
    record = {"schema": "hepta.weightcode_scan.desktop_local_source_metadata_check_v1",
              "status": "PASS_SOURCE_METADATA_AND_SYNTAX_ONLY", "author_self_review": True,
              "checks": checks, "passed": len(checks), "failed": 0,
              "source_input": pin(input_raw), "source_seal": pin(active["SOURCE_SEAL.json"].encode()),
              "materializer": pin(data["materializer"].encode()), "uv_lock": pin(data["uv_lock"].encode()),
              "ast_target_count": 7, "target_imports": 0, "H_calls": 0, "model_calls": 0, "array_decodes": 0,
              "setup_calls": 0, "program_calls": 0, "native_calls": 0,
              "wall_seconds": time.monotonic() - start,
              "note": "Only local text/JSON/SHA/AST. No Desktop runtime or scientific behavior has been executed."}
    output = (json.dumps(record, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n").encode()
    with (root / "SOURCE_ONLY_CHECKS.json").open("xb") as stream:
        stream.write(output)
        stream.flush()
        import os
        os.fsync(stream.fileno())
    print(json.dumps({"status": record["status"], "checks": len(checks), "receipt": pin(output)}, sort_keys=True))

if __name__ == "__main__":
    main()

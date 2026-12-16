# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bind the actual new image into a reviewable H request; never dispatch it."""
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from durable import identity,verify_seal,write_json
seal=verify_seal(HERE)
protocol_raw=(HERE/"PROTOCOL_FROZEN.json").read_bytes()
p=json.loads(protocol_raw);root=Path(p["task_root"])
if HERE!=root/"source_v1":
    raise ValueError("exact staged source namespace")
target=root/"build_attempt_v1/output"
binding_raw=(target/"BUILD_BINDING.json").read_bytes()
binding=json.loads(binding_raw)
if (binding["schema"]!="wsp-hia-q32-difference-build-binding-v1"
    or binding["source_seal"]!=seal or binding["entry"]!="wspdcq32_f15"
    or binding["compiler_commit"]!=p["compiler"]["commit"]
    or binding["native_qualification_started"] is not False):
    raise ValueError("one new source-bound build required")
for filename,key in (("difference_plan.so","image"),("difference_plan.hepta","core"),("BUILD.json","build_result")):
    if identity((target/filename).read_bytes())!=binding[key]:
        raise ValueError("retained new build differs")
owner=json.loads((root/"build_attempt_v1/OWNER_RESULT.json").read_bytes())
if (owner["status"]!="COMPLETED" or owner["child_returncode"]!=0
    or not owner["direct_child_reaped"] or not owner["all_descendants_reaped"]
    or owner["source_seal"]!=seal):
    raise ValueError("completed and reaped original build owner required")
request={"host":"ai395","executable":p["runtime"]["python"],
    "args":["-I","-S","-B","-c",(HERE/"bootstrap.py").read_text(),"qualify",
            seal["sha256"],identity(protocol_raw)["sha256"],identity(binding_raw)["sha256"]],
    "cwd":"/home/qq","env":{"PYTHONDONTWRITEBYTECODE":"1"},
    "timeout_seconds":p["limits"]["qualify"]["outer_H_timeout_seconds"],
    "idempotency_key":"wsp-hia-q32-difference-qualify-20261215-5177-v1",
    "nice":19,"cpu_quota_percent":100,
    "memory_max_bytes":p["limits"]["qualify"]["outer_H_memory_bytes"]}
pin=write_json(root/"QUALIFY_H_REQUEST.json",request)
print(json.dumps({"status":"EXACT_REQUEST_PREPARED_NOT_DISPATCHED",
    "request":pin,"build_binding":identity(binding_raw),"requires_root_review":True},sort_keys=True))

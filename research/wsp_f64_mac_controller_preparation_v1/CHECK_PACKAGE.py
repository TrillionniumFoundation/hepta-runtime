# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Source parsing and exact requests only; no import of execution owners."""
import ast,hashlib,json,pathlib,time
p=pathlib.Path(__file__).resolve().parent;t=time.monotonic();rows=[]
for role,name in [("MAC_METADATA","observe_controller.py"),("AI_SOURCE_EXPORT","export_source_overlays.py")]:
 b=(p/name).read_bytes();ast.parse(b,filename=name)
 q=json.loads((p/("UNEXECUTED_"+role+"_REQUEST.json")).read_bytes())
 assert q["stdin"].encode()==b and len(b)<1048576
 assert q["args"][:4]==["-I","-B","-u","-c"]
 ast.parse(q["args"][4]);assert hashlib.sha256(b).hexdigest() in q["args"][4]
 if role=="MAC_METADATA":assert "cpu_quota_percent" not in q and "memory_max_bytes" not in q
 rows.append({"file":name,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"AST_and_request":"PASS"})
c=json.loads((p/"SOURCE_OVERLAY_CLOSURE.json").read_bytes())
expected=set(c["original_overlays"]+c["native34_integration"]+c["new35_install"]+[c["core"],c["module"],c["extra_visibility"]])
assert expected=={x["path"] for x in c["actual_after_rows"]}
assert len(expected)==29 and sum(x["bytes"] for x in c["actual_after_rows"])==420029
r={"status":"PASS_SOURCE_ONLY","files":rows,"request_bindings":2,"closed_overlay_paths":29,
   "overlay_bytes":420029,"elapsed_seconds":time.monotonic()-t,"source_imports":0,"H":0,"Rust":0,"native":0,"models":0}
b=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode()
with (p/"SOURCE_CHECK_RESULT.json").open("xb") as f:f.write(b)
print(json.dumps({"status":r["status"],"result_bytes":len(b),"result_sha256":hashlib.sha256(b).hexdigest()}))


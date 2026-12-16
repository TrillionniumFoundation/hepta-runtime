# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Source and pure RSS-parser controls only. No process/host/native operation."""
import ast
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
checks=[]
def check(ok,name):
    if not ok:
        raise AssertionError(name)
    checks.append(name)
files={p.name:p.read_text() for p in ROOT.iterdir() if p.is_file()}
for name in ("mac_control_common.py","stage_source.py","qualify_mac.py","OUTER_STAGE.py"):
    ast.parse(files[name],filename=name,feature_version=(3,9))
    checks.append("AST_39_"+name)
tree=ast.parse(files["mac_control_common.py"])
defs=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ("need","parse_rss_sample")]
check(len(defs)==2,"ONLY_TWO_PURE_FUNCTIONS")
namespace={}
exec(compile(ast.Module(body=defs,type_ignores=[]),"<pure RSS parser>","exec"),namespace)
parse=namespace["parse_rss_sample"]
check(parse(b"10 1 100\n21 20 200\n22 20 300\n",10,20)==
      {"parent_bytes":102400,"group_bytes":512000,"group_processes":2,"selected_processes":3},"RSS_OWNER_AND_GROUP")
check(parse(b"10 1 7\n",10,20)==
      {"parent_bytes":7168,"group_bytes":0,"group_processes":0,"selected_processes":1},"EXITED_GROUP_ZERO")
bad=[
 ("owner_absent",b"21 20 2\n"),
 ("duplicate_pid",b"10 1 2\n10 1 3\n"),
 ("foreign_group",b"10 1 2\n21 30 2\n"),
 ("negative_rss",b"10 1 -2\n"),
 ("nonascii",b"10 1 \xff\n"),
 ("field_count",b"10 1 2 3\n"),
 ("zero_pid",b"10 1 2\n0 20 1\n"),
 ("output_cap",b"0"*32769),
 ("process_cap",b"10 1 2\n"+b"".join(("%d 20 1\n"%p).encode() for p in range(100,356))),
 ("blank_output",b""),
]
for name,raw in bad:
    try:
        parse(raw,10,20)
    except (RuntimeError,ValueError,UnicodeError):
        checks.append("REJECT_"+name)
    else:
        raise AssertionError("accepted malformed "+name)
cfg=json.loads(files["CONFIG.json"])
seal=json.loads(files["CONTROL_SEAL.json"])
carrier=json.loads(files["STAGE_CARRIER.json"])
request=json.loads(files["UNEXECUTED_STAGE_REQUEST.json"])
for row in seal["files"]:
    raw=files[row["path"]].encode()
    check(len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"],"SEAL_"+row["path"])
for row in carrier["files"]:
    check(row["content"]==files[row["path"]] and len(row["content"].encode())==row["bytes"] and
          hashlib.sha256(row["content"].encode()).hexdigest()==row["sha256"],"CARRIER_"+row["path"])
check(request["args"]==["-I","-B","-u","-c",files["OUTER_STAGE.py"]],"REQUEST_EXACT_OUTER")
check(request["stdin"]==files["STAGE_CARRIER.json"],"REQUEST_EXACT_CARRIER")
check(request["idempotency_key"]=="wsp-f64-mac-same-source-stage-20261215-5177-v2","NEW_STAGE_IDENTITY")
check(cfg["task_root"].endswith("_mac_v2"),"NEW_ROOT")
check("lower_limit(resource.RLIMIT_AS" not in files["mac_control_common.py"] and
      "setrlimit(resource.RLIMIT_AS" not in files["mac_control_common.py"],"NO_AS_WRITE")
check("resource.getrlimit(resource.RLIMIT_AS)" in files["mac_control_common.py"],"INHERITED_AS_OBSERVED")
check('clippy_profile = [tool["cargo-clippy"]["path"], "clippy"] + profile[1:]' in files["qualify_mac.py"],
      "EXPLICIT_PINNED_CLIPPY_FRONTEND")
check(cfg["source_snapshot"]["sha256"]=="fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560" and
      len(cfg["overlay_members"])==32,"ORIGINAL_SOURCE_CLOSURE")
check(len(json.loads(files["EXPECTED_NEW_TESTS.json"])["tests"])==25,"SAME_25_TESTS")
check("memory_policy" in files["mac_control_common.py"] and
      "hard_memory_bound" in files["mac_control_common.py"],"NO_MEMORYMAX_CLAIM")
result={"schema":"wsp-f64-mac-resource-v2-source-check.v1","status":"PASS",
    "checks":len(checks),"names":checks,"AST_parses":4,"pure_parser_cases":12,
    "target_module_imports":0,"Rust_compilation":0,"Rust_tests":0,"H_calls":0,
    "model_calls":0,"native_calls":0}
(ROOT/"SOURCE_CHECK_RESULT.json").write_text(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n")
print(json.dumps(result,sort_keys=True))

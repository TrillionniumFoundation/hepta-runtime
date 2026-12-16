# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""New-control AST and immutable-byte/metadata checks only; no source imports."""
import ast
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT=Path("/tmp/wsp_hia_f64_bias_projection_5177_v1/ai395_control_v1")
OUT=ROOT/"local_source_check_v1"
OUT.mkdir(exist_ok=False)
start=time.monotonic()
checks=[]
def require(value, name):
    if not value:raise AssertionError(name)
    checks.append(name)
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def load(name):
    return json.loads((ROOT/name).read_bytes())
paths=("common.py","stage.py","run_owner.py","STAGE_BOOTSTRAP.py","OWNER_PREFLIGHT.py")
for path in paths:
    ast.parse((ROOT/path).read_text(), filename=path)
    checks.append("AST:"+path)
carrier_raw=(ROOT/"SOURCE_CARRIER.json").read_bytes()
carrier=json.loads(carrier_raw)
files={row["path"]:row for row in carrier["files"]}
require(len(files)==len(carrier["files"])==24,"carrier complete24")
for name,row in files.items():
    require(pin(row["content"].encode())=={"bytes":row["bytes"],"sha256":row["sha256"]},
            "carrier:"+name)
protocol=json.loads(files["control/CONTROL_PROTOCOL.json"]["content"])
require(set(files)==set(protocol["staged_files"])|{"control/CONTROL_PROTOCOL.json"},
        "exact protocol source set")
for name,identity in protocol["staged_files"].items():
    require(pin(files[name]["content"].encode())==identity,"protocol:"+name)
original=ROOT.parent/"source"
for path in original.iterdir():
    require(files["source/"+path.name]["content"].encode()==path.read_bytes(),
            "unchanged frozen source:"+path.name)
require(len(list(original.iterdir()))==17,"all17 originals")
tree=json.loads(files["control/COMPILER_TREE.json"]["content"])
nodes={}
for path,mode,oid,size in tree["rows"]:
    require(mode=="100644" and type(size)is int and size>=0,"original_mode:"+path)
    cursor=nodes
    parts=path.split("/")
    for name in parts[:-1]:
        cursor=cursor.setdefault(name,{})
    require(parts[-1] not in cursor,"unique_tree_path:"+path)
    cursor[parts[-1]]=(mode,oid)
def tree_oid(node):
    rows=[]
    for name,value in node.items():
        if isinstance(value,dict):
            oid=tree_oid(value);mode="40000";key=name.encode()+b"/"
        else:
            mode,oid=value;key=name.encode()+b"\0"
        rows.append((key,mode.encode()+b" "+name.encode()+b"\0"+bytes.fromhex(oid)))
    raw=b"".join(value for _,value in sorted(rows))
    return hashlib.sha1(b"tree "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
require(tree_oid(nodes)==tree["tree"]=="6f45fc642d03dc3500229b86b32540424cc42929",
        "all3168 manifest rows reconstruct original Git tree")
require(sum(row[3]for row in tree["rows"])==82785539 and len(tree["rows"])==3168,
        "original byte/count totals")
stage=load("UNEXECUTED_STAGE_REQUEST.json")
build=load("UNEXECUTED_BUILD_REQUEST.json")
qualify=load("UNEXECUTED_QUALIFY_REQUEST.json")
require(stage["stdin"].encode()==carrier_raw,"request stdin exact carrier")
require(len(carrier_raw)<1048576,"H stdin under1MiB")
require(stage["args"][5]==(ROOT/"STAGE_BOOTSTRAP.py").read_text(),"stage source exact argv")
for request in (build,qualify):
    require(request["args"][5]==(ROOT/"OWNER_PREFLIGHT.py").read_text(),"owner source exact argv")
for action,request in (("stage",stage),("build",build),("qualify",qualify)):
    require(request["host"]=="ai395" and request["executable"]==protocol["runtime"]["python"],
            "host/Python:"+action)
    require(request["args"][:5]==["-I","-S","-B","-u","-c"],"isolated/no-pyc:"+action)
    require(request["idempotency_key"]==protocol["keys"][action],"key:"+action)
    require(request["timeout_seconds"]==protocol["limits"][action]["operator_wall_seconds"],
            "timeout:"+action)
    require(request["memory_max_bytes"]==protocol["limits"][action]["address_space_bytes"],
            "memory:"+action)
require(len({request["idempotency_key"]for request in (stage,build,qualify)})==3,
        "distinct phase keys")
report={"schema":"wsp-f64-new-control-metadata-check-v1","status":"PASS_SOURCE_METADATA_ONLY",
        "python":sys.version,"AST_parses":5,"checks":len(checks),"check_names":checks,
        "control_inputs":{name:pin((ROOT/name).read_bytes())for name in paths+
            ("SOURCE_CARRIER.json","CONTROL_PROTOCOL.json","COMPILER_TREE.json",
             "UNEXECUTED_STAGE_REQUEST.json","UNEXECUTED_BUILD_REQUEST.json","UNEXECUTED_QUALIFY_REQUEST.json")},
        "frozen17_unchanged":True,"original_Git_tree_reconstructed":tree["tree"],
        "wall_seconds":time.monotonic()-start,
        "H_calls":0,"compiler_imports":0,"HIA_builds":0,"native_calls":0,"model_calls":0,
        "DP_calls":0,"solver_calls":0,"old_qualification_reruns":0}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
with (OUT/"RESULTS.json").open("xb")as stream:stream.write(raw);stream.flush()
print(json.dumps({k:report[k]for k in ("status","checks","AST_parses","wall_seconds")},sort_keys=True))

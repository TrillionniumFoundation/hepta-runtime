# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Static source-budget comparison. Never imports an execution owner or Rust."""
import ast,difflib,hashlib,json,pathlib,time
r=pathlib.Path(__file__).resolve().parent;t=time.monotonic()
def read(n):return (r/n).read_bytes()
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
rows=[]
for n in ("stage_execution.py","qualify_owner.py","control_common.py","OUTER_STAGE.py"):
 b=read(n);ast.parse(b,filename=n);rows.append({"file":n,**pin(b),"AST":"PASS"})
old=read("PREVIOUS_QUALIFIER.py");new=read("qualify_owner.py")
a=ast.parse(old);b=ast.parse(new)
def assignment(tree,name):
 for n in tree.body:
  if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id==name for x in n.targets):
   return ast.literal_eval(n.value)
 raise AssertionError(name)
def run_calls(tree):
 return [ast.dump(n,include_attributes=False) for n in ast.walk(tree)
  if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and
  isinstance(n.func.value,ast.Name) and n.func.value.id=="run" and n.func.attr=="run"]
assert assignment(a,"EXPECTED_TESTS")==assignment(b,"EXPECTED_TESTS")
assert assignment(a,"CONFIG_PIN")==assignment(b,"CONFIG_PIN")
assert len(assignment(b,"EXPECTED_TESTS"))==25
assert run_calls(a)==run_calls(b)
assert len(run_calls(a))==6
old_common=read("PREVIOUS_COMMON.py");new_common=read("control_common.py")
assert pin(old_common)=={"bytes":10810,"sha256":"4d27c57eb0a441f4b0a9acd88900edc6e93445621b4dadfbaf3ead8ffce089f5"}
needle=b"    resource.setrlimit(resource.RLIMIT_FSIZE, (67108864, 67108864))"
assert old_common.count(needle)==1
assert new_common==old_common.replace(needle,b"    resource.setrlimit(resource.RLIMIT_FSIZE, (536870912, 536870912))")
assert pin(new_common)=={"bytes":10812,"sha256":"76eda13af228b2754118881bc415d56273646dc2807bc2ae4c179fa582ffbd59"}
reference_raw=read("ORIGINAL_NATIVE34_RESULTS.json")
assert pin(reference_raw)=={"bytes":39022,"sha256":"a4df57b10c318f0f48f5e7fbd61907d2c7689b8c114ee827572bbe3384cc672c"}
reference=json.loads(reference_raw)
assert reference["binary"]["bytes"]==177952944>67108864
assert reference["binary"]["sha256"]=="3896e8470f27ab4f637af430a96e687656c50ac6ad486da32ddc5bed61d195c8"
assert pin(read("CONFIG.json"))=={"bytes":2866,"sha256":"a850916bc596977c3e5f9d765248ed02f56250ba76e4fa3909b30124623f126d"}
stage=json.loads(read("ORIGINAL_STAGE.json"))
assert stage["source_snapshot"]=={"bytes":2092897,"path":"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2/SOURCE_SNAPSHOT.json","sha256":"fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560"}
carrier_raw=read("STAGE_CARRIER.json");carrier=json.loads(carrier_raw)
assert set(carrier)=={"schema","stage","payload"}
assert carrier["schema"]=="wsp-f64-execution-amendment-carrier.v1"
assert carrier["stage"]["content"].encode()==read("stage_execution.py")
assert {k:carrier["stage"][k] for k in ("bytes","sha256")}==pin(read("stage_execution.py"))
assert set(carrier["payload"]["controls"])=={"CONFIG.json","control_common.py","qualify_owner.py"}
for name,row in carrier["payload"]["controls"].items():
 assert row["content"].encode()==read(name)
 assert {k:row[k] for k in ("bytes","sha256")}==pin(read(name))
request=json.loads(read("UNEXECUTED_STAGE_REQUEST.json"))
assert request["stdin"].encode()==carrier_raw
assert request["args"]==["-I","-B","-u","-c",read("OUTER_STAGE.py").decode()]
assert request["idempotency_key"]=="wsp-f64-tmpdir-execution-stage-20261215-5177-v3"
assert (request["host"],request["executable"],request["timeout_seconds"])==("ai395","/usr/bin/python3.14",50)
outer=read("OUTER_STAGE.py").decode()
assert str(pin(carrier_raw)["bytes"]) in outer and pin(carrier_raw)["sha256"] in outer
assert str(pin(read("stage_execution.py"))["bytes"]) in outer and pin(read("stage_execution.py"))["sha256"] in outer
assert carrier["payload"]["schema"]=="wsp-f64-tmpdir-execution-source.v1"
diff="".join(difflib.unified_diff(old.decode().splitlines(True),new.decode().splitlines(True),fromfile="executed_v2/qualify_owner.py",tofile="unexecuted_v3/qualify_owner.py"))
(r/"QUALIFIER_V2_TO_V3.diff").write_text(diff)
common_diff="".join(difflib.unified_diff(old_common.decode().splitlines(True),new_common.decode().splitlines(True),fromfile="executed_v2/control_common.py",tofile="unexecuted_v3/control_common.py"))
(r/"COMMON_V2_TO_V3.diff").write_text(common_diff)
out={"schema":"wsp-f64-tmpdir-amendment-static-check.v1","status":"PASS_SOURCE_ONLY",
 "sources":rows,"original_qualifier":pin(old),"new_qualifier":pin(new),
 "run_call_ASTs_unchanged":6,"test_names_unchanged":25,"config_exactly_unchanged":True,
 "common_exactly_one_resource_hunk":True,"common_diff":pin(common_diff.encode()),
 "child_file_bytes_max":{"before":67108864,"after":536870912},
 "historical_real_test_binary":reference["binary"],
 "request_carrier_stage_controls_full_binding":True,"carrier":pin(carrier_raw),
 "stage_request":pin(read("UNEXECUTED_STAGE_REQUEST.json")),
 "Rust_sources_changed":0,"source_snapshot_unchanged":stage["source_snapshot"],
 "diff":pin(diff.encode()),"owner_source_imports":0,"Rust_compiler":0,"Rust_tests":0,
 "native_calls":0,"H_calls":0,"models":0,"wall_seconds":time.monotonic()-t}
raw=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode();(r/"LOCAL_SOURCE_CHECK_RESULT.json").write_bytes(raw)
print(json.dumps({"status":out["status"],"result":pin(raw),"diff":pin(diff.encode()),"calls":6,"test_names":25}))

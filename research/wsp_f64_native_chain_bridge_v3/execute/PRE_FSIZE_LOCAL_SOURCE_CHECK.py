# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Static source-budget comparison. Never imports an execution owner or Rust."""
import ast,difflib,hashlib,json,pathlib,time
r=pathlib.Path(__file__).resolve().parent;t=time.monotonic()
def read(n):return (r/n).read_bytes()
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
rows=[]
for n in ("stage_execution.py","qualify_owner.py","control_common.py"):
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
assert pin(read("control_common.py"))=={"bytes":10810,"sha256":"4d27c57eb0a441f4b0a9acd88900edc6e93445621b4dadfbaf3ead8ffce089f5"}
assert pin(read("CONFIG.json"))=={"bytes":2866,"sha256":"a850916bc596977c3e5f9d765248ed02f56250ba76e4fa3909b30124623f126d"}
stage=json.loads(read("ORIGINAL_STAGE.json"))
assert stage["source_snapshot"]=={"bytes":2092897,"path":"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2/SOURCE_SNAPSHOT.json","sha256":"fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560"}
diff="".join(difflib.unified_diff(old.decode().splitlines(True),new.decode().splitlines(True),fromfile="executed_v2/qualify_owner.py",tofile="unexecuted_v3/qualify_owner.py"))
(r/"QUALIFIER_V2_TO_V3.diff").write_text(diff)
out={"schema":"wsp-f64-tmpdir-amendment-static-check.v1","status":"PASS_SOURCE_ONLY",
 "sources":rows,"original_qualifier":pin(old),"new_qualifier":pin(new),
 "run_call_ASTs_unchanged":6,"test_names_unchanged":25,"common_and_config_exactly_unchanged":True,
 "Rust_sources_changed":0,"source_snapshot_unchanged":stage["source_snapshot"],
 "diff":pin(diff.encode()),"owner_source_imports":0,"Rust_compiler":0,"Rust_tests":0,
 "native_calls":0,"H_calls":0,"models":0,"wall_seconds":time.monotonic()-t}
raw=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode();(r/"LOCAL_SOURCE_CHECK_RESULT.json").write_bytes(raw)
print(json.dumps({"status":out["status"],"result":pin(raw),"diff":pin(diff.encode()),"calls":6,"test_names":25}))

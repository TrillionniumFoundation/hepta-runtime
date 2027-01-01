import ast,hashlib,json,os,sys,time
from pathlib import Path
r=Path("/dev/shm/bd719729_wsp/native_norm90/package_r4")
t=time.monotonic_ns()
sha=lambda b:hashlib.sha256(b).hexdigest()
def desc(p):
 b=p.read_bytes();return {"path":str(p.relative_to(r)),"bytes":len(b),"sha256":sha(b)}
def save(p,v):
 b=(json.dumps(v,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
 with p.open("wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return desc(p)
src=[]
for p in sorted((r/"source").glob("*.py")):
 b=p.read_bytes();ast.parse(b,filename=str(p));src.append(desc(p))
oldp=ast.parse((r/"history/r3_source_norm90_phase.py").read_bytes())
newp=ast.parse((r/"source/norm90_phase.py").read_bytes())
def funcs(tree):return {n.name:n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
for name in ("decode_hex","fixtures","workload","check_value","check_measurements"):
 assert ast.dump(funcs(oldp)[name],include_attributes=False)==ast.dump(funcs(newp)[name],include_attributes=False)
oldg=funcs(ast.parse((r/"history/r3_source_bound_open_guard.py").read_bytes()))["BoundOpenGuard"]
newg=funcs(ast.parse((r/"source/bound_open_guard.py").read_bytes()))["BoundOpenGuard"]
for name in ("source_frame","authenticate_frame","source_open","reject"):
 assert ast.dump(funcs(oldg)[name],include_attributes=False)==ast.dump(funcs(newg)[name],include_attributes=False)
prev=json.loads((r/"history/r3_SOURCE_FREEZE.json").read_bytes())
unchanged=[d for d in prev["files"] if d["path"].startswith(("upstream_exact_norm/","declaration_r3/")) or d["path"] in ("source/norm90_worker.py","source/norm90_supervisor.py")]
for d in unchanged:assert desc(r/d["path"])==d
expected={"page.WORKLOAD.canonical.json":(26320,"92e4f776e90403543b8ed70bd7e9c105a8a86cc39cebaa496bd64a866888850e"),"merge.WORKLOAD.canonical.json":(97914,"66a46c4616cd2aa526a9b0c1530ad1a05003bfc6571f6eccd7a1b1c47aa31171")}
for name,(n,h) in expected.items():
 b=(r/name).read_bytes();assert len(b)==n and sha(b)==h and b.isascii() and not b.endswith(b"\n")
assert sha((r/"history/R3_INDEPENDENT_ACTUAL_PARTIAL_REVIEW.json").read_bytes())=="ea97a2fd2b703ad2112dbf110b27013d7195b6162f51b7b8bb19e27cf7875150"
cfg=json.loads((r/"CONFIG_TEMPLATES.json").read_bytes())
assert all("-v4" in cfg[p]["source_root"] for p in ("metadata","qualification"))
assert cfg["metadata"]["source_root"]==cfg["qualification"]["source_root"]
stat={"schema":"hepta.future-exact-norm.sdk-local-static-metadata.v4","status":"source_AST_and_exact_identity_pass","environment_scope":"local source-only check, not the frozen ROG runtime","local_python":sys.version,"local_executable":sys.executable,"source_AST_parses_this_final_check":5,"source_AST_parses_prior_draft":5,"original_metadata_functions_AST_parse_inputs":2,"original_metadata_functions_compiled_and_executed_namespace_during_transport_preparation":1,"sources":src,"original_phase_numerical_and_fixture_functions_AST_equal":["decode_hex","fixtures","workload","check_value","check_measurements"],"original_guard_loader_methods_AST_equal":["source_frame","authenticate_frame","source_open","reject"],"unchanged_original_files":unchanged,"canonical_workload_files":[desc(r/n) for n in expected],"SDK_imports":0,"SDK_calls":0,"Core_subject_parse_verify":0,"VM":0,"native":0,"models":0,"norm_oracle_recompute":0,"H_calls":0,"r4_actual_execution":False,"wall_seconds_prefix":(time.monotonic_ns()-t)/1e9}
save(r/"STATIC_METADATA_CHECK.json",stat)
excluded={"SOURCE_FREEZE.json","DELIVERY_MANIFEST.json"}
files=[desc(p) for p in sorted(r.rglob("*")) if p.is_file() and str(p.relative_to(r)) not in excluded]
assert 1<=len(files)<=128 and len({d["path"] for d in files})==len(files)
freeze={"schema":"hepta.future-exact-norm.sdk-source-freeze.v1","revision":4,"scope":"FIXED_90_PUBLIC_FIXTURES_ONLY","status":"SOURCE_ONLY_NO_R4_H_SDK_OR_SUBJECT_CORE_VM_NATIVE","SDK_commit":"329f2fa161091262ae6f24bff91256a66047e4f5","previous_source_tree":"0231a46fa6982523b98df4aa269ec9b0d8da7f93","previous_source_freeze_sha256":"7cf73cc8d8d87f19222a272024931cbdfb908605576168c0296acbc718d33856","previous_r2_r3_actual_failures_preserved":True,"r3_independent_review_sha256":"ea97a2fd2b703ad2112dbf110b27013d7195b6162f51b7b8bb19e27cf7875150","new_adapter_python_sources":5,"derived_assembly_files":2,"original_upstream_files_unchanged":23,"canonical_workload_files":2,"actual_new_H_SDK_calls":0,"actual_new_Core_subject_parse_verify":0,"actual_new_VM_cases":0,"actual_new_native_entries":0,"root_dispatch_only":True,"old_4_10_and_future_582_not_part_of_execution":True,"files":files,"file_count":len(files)}
fd=save(r/"SOURCE_FREEZE.json",freeze)
allfiles=files+[fd];allfiles.sort(key=lambda d:d["path"])
manifest={"schema":"hepta.future-exact-norm.sdk-delivery-manifest.v4","source_freeze":fd,"file_count_excluding_this_manifest":len(allfiles),"total_bytes_excluding_this_manifest":sum(d["bytes"] for d in allfiles),"files":allfiles,"source_only":True,"new_native_VM_H_or_SDK_execution":0,"historical_r3_state":"failed with completed page, preserved independently"}
md=save(r/"DELIVERY_MANIFEST.json",manifest)
print(json.dumps({"status":"metadata_source_freeze_completed","source_freeze":fd,"manifest":md,"bound_files":len(files),"complete_delivery_files":len(allfiles)+1,"total_delivery_bytes":sum(d["bytes"] for d in allfiles)+md["bytes"],"sources":src,"new_SDK_or_science":0},sort_keys=True))

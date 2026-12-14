import json,pathlib,hashlib,zipfile,stat,datetime,os
B=pathlib.Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1")
J=pathlib.Path("/home/qian-qi/.local/state/hepta-compute/jobs/95866511ee48fc42e03aa05595d087d2b24fce9ad1c22d2c65322db63f564863")
A=B/"recovered_cloud_outputs_v1";D=B/"actual_cloud_evidence_v1"
EXPECTED={
"wsp31_qvi_public_evidence.zip":{"bytes":39329,"sha256":"9d69f86e5d846c900e8bd57d4011570e49fae5f7bd4ab0ef82a8562b18b668ec"},
"wsp31_qvi_private_evidence.zip":{"bytes":2533292,"sha256":"041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe"},
"wsp31_qvi_attempt_receipt.json":{"bytes":3647,"sha256":"0385e206922e141e6cfcfb60ee3cad9273b5ba5ea8dd40c65e0af258ba2dcda5"}}
def ident(data):return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
def save(p,x):
 with p.open("x") as f:json.dump(x,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
def need(ok,why):
 if not ok:raise RuntimeError(why)
parents=("trained_raw","trained_anchored_folded")
run_allowed={"RUN_STARTED.json","NUMERIC_PROFILE.json","INPUT_BINDING.json","RESULTS.json","FAILURE.json","MANIFEST.json","COMPLETE.json"}
run_allowed.update("CASE_"+p+".json" for p in parents)
run_allowed.update(p+"__"+s+".json" for p in parents for s in ("BEFORE_BASELINE","BEFORE_LP","BEFORE_QP","BEFORE_CANDIDATE","DEADLINE_PARTIAL"))
private_allowed={"INPUT_AUDIT.json","RUNTIME_PROFILE.json"}
private_allowed.update(p+"__"+s for p in parents for s in ("baseline.npz","selection.json","lp.json","lp_upper.json","qp.json","candidate.hcsnq","actual_delta.json","qp_bound.json","candidate.npz"))
transport_allowed={"SOURCE_BINDING.json","ORIGINAL_INPUT_BINDING.json","DEPENDENCY_BINDING.json","PYTHON_VERSION.json","TRANSPORT_RECEIPT.json","LAUNCH_CONFIGURATION.json","python_version.stdout.log","python_version.stderr.log","dependency_install.stdout.log","dependency_install.stderr.log","science.stdout.log","science.stderr.log"}
public_allowed=transport_allowed|{"run/"+p for p in run_allowed}
full_manifest=A/"hepta-execution-manifest.json"
need(hashlib.sha256(full_manifest.read_bytes()).hexdigest()=="2ab10db5ac5cf6073af419adad6bd5f593292956aeb2826385fac284ce8547e0","Full original-version manifest pin differs")
fm=json.loads(full_manifest.read_bytes())
need(fm["request_id"]=="hc-95866511ee48fc42e03aa05595d087d2b24fce9a" and len(fm["files"])==37,"Full original-version manifest identity/count differs")
for item in fm["files"]:
 p=A/item["path"]
 need(p.resolve().is_relative_to(A) and not p.is_symlink(),"Unsafe full manifest path")
 need(ident(p.read_bytes())=={k:item[k] for k in ("bytes","sha256")},"Full fixed-version file hash differs: "+item["path"])
blobs={}
for name,expected in EXPECTED.items():
 p=A/name;s=p.lstat()
 need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"artifact is not single-link regular file: "+name)
 data=p.read_bytes();need(ident(data)==expected,"provider-log artifact identity mismatch: "+name);blobs[name]=data
receipt=json.loads(blobs["wsp31_qvi_attempt_receipt.json"])
need(receipt["request_id"]=="wsp31-qvi-repair-kaggle-20261214-5177-v1","receipt request changed")
need(receipt["protocol_sha256"]=="f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57","receipt scientific protocol changed")
need(receipt["source_commit"]=="798e28c5a0717a40a89762629edbf7be85417296","receipt source commit changed")
D.mkdir(mode=0o700,exist_ok=False)
save(D/"ARTIFACT_IDENTITY.json",{"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"artifacts":EXPECTED,"request_id":receipt["request_id"],"private_parameters_not_published":True,"model_or_solver_calls":0})
(D/"wsp31_qvi_attempt_receipt.json").write_bytes(blobs["wsp31_qvi_attempt_receipt.json"])
inventories={}
for key,scope,allow in (("wsp31_qvi_public_evidence.zip","public",public_allowed),("wsp31_qvi_private_evidence.zip","private",{"private_run/"+p for p in private_allowed})):
 root=D/scope;root.mkdir(mode=0o700)
 with zipfile.ZipFile(A/key) as z:
  entries=z.infolist();names=[e.filename for e in entries]
  need(len(entries)==len(set(names)) and len(entries)<=100,"duplicate/excessive ZIP members")
  need(sum(e.file_size for e in entries)<=268435456,"ZIP uncompressed cap")
  need(set(names)-{"ARTIFACT_MANIFEST.json"}<=allow,"unexpected ZIP member")
  for e in entries:
   p=pathlib.PurePosixPath(e.filename)
   need(not p.is_absolute() and all(x not in ("","..",".") for x in p.parts),"unsafe ZIP name")
   need(not e.is_dir() and not e.flag_bits&1 and not stat.S_ISLNK(e.external_attr>>16),"unsupported ZIP entry")
   need(e.file_size<=67108864,"member size cap")
  manifest=json.loads(z.read("ARTIFACT_MANIFEST.json"))
  need("files" in manifest,"artifact placeholder cannot stand for science")
  listed=manifest["files"]
  need(len(listed)==len({x["name"] for x in listed}),"duplicate manifest entry")
  need(set(names)-{"ARTIFACT_MANIFEST.json"}=={x["name"] for x in listed},"manifest member coverage")
  index={x["name"]:x for x in listed}
  for e in entries:
   data=z.read(e)
   if e.filename!="ARTIFACT_MANIFEST.json":
    need(ident(data)=={k:index[e.filename][k] for k in ("bytes","sha256")},"member identity mismatch: "+e.filename)
   target=root/e.filename;target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
   with target.open("xb") as f:f.write(data)
  inventories[scope]=listed
pub=D/"public";priv=D/"private/private_run"
config=json.loads((pub/"LAUNCH_CONFIGURATION.json").read_bytes())
pins=json.loads((B/"CLOUD_TRANSPORT_PINS.json").read_bytes())
need(config==pins,"executed config != frozen pins")
def verify_bindings(actual,expected,label):
 need(len(actual)==len(expected),label+" binding count differs")
 actual_index={x["path"]:x for x in actual};expected_index={x["path"]:x for x in expected}
 need(len(actual_index)==len(actual) and set(actual_index)==set(expected_index),label+" path coverage differs")
 for name,want in expected_index.items():
  got=actual_index[name]
  need(all(got[k]==want[k] for k in ("bytes","sha256","url")),label+" exact binding differs: "+name)
  need(got["authorization_headers_used"] is False,label+" was not anonymous: "+name)
source_binding=json.loads((pub/"SOURCE_BINDING.json").read_bytes())
source_prefix="https://raw.githubusercontent.com/"+pins["source_repository"]+"/"+pins["source_commit"]+"/"+pins["source_git_prefix"]+"/"
verify_bindings(source_binding["files"],[dict(x,url=source_prefix+x["path"]) for x in pins["source_files"]],"source")
need(source_binding["source_commit"]==pins["source_commit"],"source binding commit")
original_binding=json.loads((pub/"ORIGINAL_INPUT_BINDING.json").read_bytes())
verify_bindings(original_binding["files"],pins["original_public_inputs"],"original input")
need(original_binding["private_archive_required"] is False and original_binding["model_arrays_deserialized_during_fetch"]==0 and original_binding["official_test_arrays_read"]==0,"original input handling differs")
dependencies=json.loads((pub/"DEPENDENCY_BINDING.json").read_bytes())
need(dependencies["scipy_core"]=={k:pins["scipy_core"][k] for k in ("bytes","sha256")},"HiGHS ELF identity differs")
need(dependencies["pip_index_network_used"] is False,"index was used by dependency install")
need(dependencies["python"]["sha256"]==pins["python"]["sha256"] and dependencies["python"]["url"]==pins["python"]["url"] and dependencies["python"]["authorization_headers_used"] is False,"Python archive identity differs")
verify_bindings(dependencies["wheels"],[dict(x,path=x["filename"]) for x in pins["wheels"]],"wheel")
version=json.loads((pub/"PYTHON_VERSION.json").read_bytes())
need(version["version"]==pins["python"]["version"] and version["executable_sha256"]==pins["python"]["executable_sha256"],"Python ELF or version differs")
inner=json.loads((pub/"TRANSPORT_RECEIPT.json").read_bytes())
results=json.loads((pub/"run/RESULTS.json").read_bytes())
complete=json.loads((pub/"run/COMPLETE.json").read_bytes())
manifest=json.loads((pub/"run/MANIFEST.json").read_bytes())
need(complete["results_sha256"]==ident((pub/"run/RESULTS.json").read_bytes())["sha256"],"complete/result identity")
need(complete["manifest_sha256"]==ident((pub/"run/MANIFEST.json").read_bytes())["sha256"],"complete/manifest identity")
for scope,root,key in (("public",pub/"run","public_files"),("private",priv,"private_files")):
 for item in manifest[key]:
  p=root/item["name"];need(ident(p.read_bytes())=={k:item[k] for k in ("bytes","sha256")},"inner manifest identity: "+item["name"])
need(results["private_artifacts"]==manifest["private_files"],"private manifest/result differ")
need(results["protocol_sha256"]==receipt["protocol_sha256"],"science/result protocol identity")
need(receipt["scientific_status"]==results["status"]==complete["status"],"science status chain differs")
need(complete["accepted_cases"]==results["accepted_cases"],"accepted count chain differs")
need(complete["budget"]==results["budget"],"budget chain differs")
need(complete["actual_highs_run_calls"]==results["actual_highs_run_calls"],"solver count chain differs")
need(len(results["cases"])==results["completed_case_reports"],"case count differs")
need([c["parent"] for c in results["cases"]]==list(parents),"fixed case sequence differs")
need(sum(c["accepted"] for c in results["cases"])==results["accepted_cases"],"accepted count differs")
for c in results["cases"]:
 need(c==json.loads((pub/"run"/("CASE_"+c["parent"]+".json")).read_bytes()),"separate case report differs")
budget=results["budget"]
checks={
"artifact_manifest_integrity":True,
"full_original_version_manifest_37_payloads_verified":True,
"frozen_config_equal":True,
"inner_result_manifest_integrity":True,
"source_commit_fixed":True,
"protocol_fixed":True,
"full_forward_budget_respected":budget["original_oracle_batch_calls_attempted"]<=472 and budget["original_oracle_batch_calls_completed"]<=472,
"examples_budget_respected":budget["examples_attempted"]<=29976 and budget["examples_completed"]<=29976,
"solver_budget_respected":results["actual_highs_run_calls"]<=4,
"zero_backpropagation":budget["backpropagation_calls"]==0,
"zero_test_examples":budget["official_test_examples"]==0 and results["official_test_arrays_deserialized"]==0,
"no_live_parameter_writes":results["production_parameter_writes"]==0,
"no_old_private_archive_input":results["private_old_archive_scientific_input"] is False,
"packaging_errors_absent":not receipt["packaging_errors"],
"output_boundary_violations_absent":not receipt["output_boundary_violations"],
"one_scientific_child":sum(x["label"]=="science" for x in receipt["subprocesses"])==1,
"source_files_expected":receipt["source_files_expected"]==45,
"all_source_input_and_dependency_bindings_exact":True,
"input_files_expected":receipt["original_input_files_expected"]==14,
}
report={"schema":"wsp31-actual-collected-artifact-audit-v1","utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"checks":checks,"all_checks_passed":all(checks.values()),"archive_identities":EXPECTED,"public_files":inventories["public"],"private_file_identities":inventories["private"],"transport_receipt":receipt,"actual_scientific_summary":{k:results[k] for k in ("status","accepted_cases","completed_case_reports","failure","progress","budget","actual_highs_run_calls","wall_seconds","cpu_seconds")},"cases":[{"parent":c["parent"],"status":c["status"],"accepted":c["accepted"],"actual_highs_run_calls":c["actual_highs_run_calls"],"baseline_metrics":c.get("baseline_metrics"),"selection":c.get("selection"),"lp":c.get("lp"),"lp_upper":c.get("lp_upper"),"qp":c.get("qp"),"serialized_exact_primal":c.get("serialized_exact_primal"),"minimum_norm_certificate":c.get("minimum_norm_certificate"),"machine_gate":c.get("machine_gate"),"error":c.get("error")} for c in results["cases"]],"audit_model_forward_calls":0,"audit_solver_calls":0}
save(D/"COLLECTED_EVIDENCE_AUDIT.json",report)
print(json.dumps({"audit_directory":str(D),"audit_identity":ident((D/"COLLECTED_EVIDENCE_AUDIT.json").read_bytes()),"all_checks_passed":report["all_checks_passed"],"checks":checks,"science":report["actual_scientific_summary"],"cases":report["cases"],"transport_receipt":receipt},sort_keys=True,allow_nan=False),flush=True)

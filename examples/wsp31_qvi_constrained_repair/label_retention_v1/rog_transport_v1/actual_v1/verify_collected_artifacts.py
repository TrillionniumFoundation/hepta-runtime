from pathlib import Path,PurePosixPath
import hashlib,json,os,stat,zipfile
os.umask(0o077)
root=Path("/tmp/wsp31_label_actual_5177_v1")
private=(root/"private.part0").read_bytes()+(root/"private.part1").read_bytes()
assert len(private)==107630 and hashlib.sha256(private).hexdigest()=="9ee3866719b36df92fec43bef599c212bed276c2bf9d3ebfa2fbdfe92be2914d"
with (root/"private.zip").open("xb") as f:f.write(private)
audit={"schema":"wsp31-label-rog-collected-artifact-audit-v1","scientific_reruns":0,"solver_calls":0,"model_calls":0,"private_array_deserializations":0,"checks":{},"artifacts":[]}
for scope,filename,expected_sha,expected_size in (
 ("public","public.zip","aebac0386c80eb178aa035337a1240a981403e2e91",42179),
 ("private","private.zip","9ee3866719b36df92fec43bef599c212bed276c2bf9d3ebfa2fbdfe92be2914d",107630)):
 if scope=="public":expected_sha="aebac0386c80eb178aa035337a1240a981023025ea3470db81e4a553df3e5fa4"
 data=(root/filename).read_bytes()
 assert len(data)==expected_size and hashlib.sha256(data).hexdigest()==expected_sha
 out=root/scope;out.mkdir()
 with zipfile.ZipFile(root/filename) as archive:
  names=archive.namelist()
  assert len(names)==len(set(names)) and "ARTIFACT_MANIFEST.json" in names
  manifest=json.loads(archive.read("ARTIFACT_MANIFEST.json"))
  declared={x["name"]:x for x in manifest["files"]}
  assert set(names)==set(declared)|{"ARTIFACT_MANIFEST.json"}
  members=[]
  for info in archive.infolist():
   rel=PurePosixPath(info.filename)
   assert not rel.is_absolute() and ".." not in rel.parts and not info.is_dir()
   assert stat.S_IFMT(info.external_attr>>16)!=stat.S_IFLNK
   assert info.file_size<=67108864
   body=archive.read(info)
   identity={"name":info.filename,"bytes":len(body),"sha256":hashlib.sha256(body).hexdigest()}
   if info.filename!="ARTIFACT_MANIFEST.json":
    assert identity=={k:declared[info.filename][k] for k in ("name","bytes","sha256")}
   destination=out/Path(*rel.parts);destination.parent.mkdir(parents=True,exist_ok=True)
   with destination.open("xb") as f:f.write(body)
   members.append(identity)
  if scope=="public":assert manifest["parameter_arrays_included"] is False
 audit["artifacts"].append({"scope":scope,"bytes":len(data),"sha256":expected_sha,"members":members})
 audit["checks"][scope+"_archive_identity"]=True
 audit["checks"][scope+"_members_complete_unique_and_sha_bound"]=True
public=root/"public";private=root/"private"/"private_run"
result=json.loads((public/"run/RESULTS.json").read_bytes())
complete=json.loads((public/"run/COMPLETE.json").read_bytes())
manifest=json.loads((public/"run/MANIFEST.json").read_bytes())
receipt=json.loads((public/"TRANSPORT_RECEIPT.json").read_bytes())
assert complete["results_sha256"]==hashlib.sha256((public/"run/RESULTS.json").read_bytes()).hexdigest()
assert complete["manifest_sha256"]==hashlib.sha256((public/"run/MANIFEST.json").read_bytes()).hexdigest()
audit["checks"]["completion_results_and_manifest_hashes"]=True
for kind,base in (("public_files",public/"run"),("private_files",private)):
 for item in manifest[kind]:
  body=(base/item["name"]).read_bytes()
  assert len(body)==item["bytes"] and hashlib.sha256(body).hexdigest()==item["sha256"]
audit["checks"]["scientific_manifest_all_public_and_private_members"]=True
assert result["private_artifacts"]==manifest["private_files"]
audit["checks"]["result_private_artifact_list_matches"]=True
assert result["protocol_sha256"]==receipt["protocol_sha256"]=="a6226b3b8fa3036094586efbe627f1c886d27b6dc2ae1c3cd2391aba0cf9716d"
audit["checks"]["original_frozen_protocol"]=True
assert result["actual_highs_run_calls"]==2 and result["progress"]["lp_attempts"]==2 and result["progress"]["qp_attempts"]==0
audit["checks"]["two_lp_zero_qp"]=True
assert result["actual_new_baseline_forward_calls"]==0 and result["budget"]["full_model_evaluations"]==[]
assert all(result["budget"][key]==0 for key in ("backpropagation_calls","examples_attempted","examples_completed","official_test_examples","original_oracle_batch_calls_attempted","original_oracle_batch_calls_completed"))
audit["checks"]["zero_baseline_candidate_forward_test_and_backprop"]=True
assert result["accepted_cases"]==0 and all(not x["accepted"] and not x["private_candidate_written"] for x in result["cases"])
assert all(x["live_parameter_writes"]==0 for x in result["cases"])
audit["checks"]["zero_accepted_candidate_and_live_writes"]=True
assert receipt["packaging_errors"]==[] and receipt["output_boundary_violations"]==[]
assert result["failure"] is None and result["status"]=="FIXED_CASES_OBSERVED"
audit["checks"]["complete_observation_without_packaging_or_controller_error"]=True
for case in result["cases"]:
 body=(public/"run"/("CASE_"+case["parent"]+".json")).read_bytes()
 assert json.loads(body)==case
audit["checks"]["separate_cases_exactly_equal_result_cases"]=True
audit["case_statuses"]={x["parent"]:x["status"] for x in result["cases"]}
audit["case_bounds"]={x["parent"]:x["lp_upper"]["upper_bound"] for x in result["cases"]}
audit["all_checks_passed"]=all(audit["checks"].values())
raw=(json.dumps(audit,indent=2,sort_keys=True)+"\n").encode()
with (root/"COLLECTION_AUDIT.json").open("xb") as f:f.write(raw)
print(json.dumps({"audit_bytes":len(raw),"audit_sha256":hashlib.sha256(raw).hexdigest(),"checks":audit["checks"],"artifacts":[{"scope":x["scope"],"bytes":x["bytes"],"sha256":x["sha256"],"member_count":len(x["members"])} for x in audit["artifacts"]],"private_members":audit["artifacts"][1]["members"],"public_member_names":[x["name"] for x in audit["artifacts"][0]["members"]]},sort_keys=True))

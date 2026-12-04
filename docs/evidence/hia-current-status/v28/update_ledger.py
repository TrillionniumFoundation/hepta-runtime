"""Advance the published source ledger without transferring old acceptance."""
from pathlib import Path
import copy,hashlib,importlib.util,json
ROOT=Path(__file__).resolve().parent
OUT=ROOT/"out"
def pin(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(name):return json.loads((ROOT/name).read_bytes())
def save(name,value):
 path=OUT/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,indent=2,ensure_ascii=False,allow_nan=False)+"\n")
spec=importlib.util.spec_from_file_location("current_status",ROOT/"scripts/hia_current_status.py")
renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)
prior_raw=(ROOT/"prior-input-v27.json").read_bytes()
assert pin(prior_raw)["git_blob"]=="614cc5b20663e0bed7cd2bd253c389ecb63afc1e"
renderer_raw=(ROOT/"scripts/hia_current_status.py").read_bytes()
assert pin(renderer_raw)["git_blob"]=="2a29d4fef0a354458e3a42ae0c48a66f4130df94"
previous=renderer.load(ROOT/"prior-input-v27.json");data=copy.deepcopy(previous)
capture=read("api-capture.json");responses={r["path"]:r["response"] for r in capture["responses"]}
assert len(responses)==len(capture["responses"])==20
data["github_tracks"]=capture["tracks"]
data=renderer.refresh_github(data,lambda path:copy.deepcopy(responses[path]))
assert all(r["complete"] for r in data["github_snapshot"].values())
data["observed_at"]="2026-12-04T20:21:43Z"
data["github_snapshot_capture"]={"clock":capture["clock"],"complete_api_response_count":20,"raw_capture":pin((ROOT/"api-capture.json").read_bytes()),"scope":"Exact branch refs and full original job inventory at its recorded time; other retained reports have their own timestamps."}
data["frozen"]={"repositories":{"Hepta":"ab64d469e4ea90e8196cc8e2c95c499dd3e90dd9","hepta-runtime":"1159faf8602e7b34fe887af7f87222d88a332eb8"},"artifacts":{"compiler":None,"checker":None,"catalog":"bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26","runtime_image":None,"worker_sources":None}}
assert all(data["github_snapshot"][n]["candidate_head"]==sha for n,sha in data["frozen"]["repositories"].items())
data["retained_prior_ledgers"].append({"published_commit":"70a6edef0554792b27386842f9e878ae729770db",**pin(prior_raw),"path":"docs/evidence/hia-current-status/v28/prior-input-v27.json","scope":"All32 original V27 gate rows and every complete prior observation."})
data["retained_status_commits"].append("70a6edef0554792b27386842f9e878ae729770db")
additions={"Hepta":[47401315003,47406040839,47406040838,47406040806],"hepta-runtime":[47398060243,47412595047,47412595152]}
for track in previous["github_tracks"]:additions[track["repository"]].extend(track["run_ids"])
for name,ids in additions.items():data["retained_additional_workflow_ids"][name]=sorted(set(data["retained_additional_workflow_ids"][name]+ids))
facts=read("facts.json");records={}
for row in facts["reports"]:
 raw=(ROOT/row["file"]).read_bytes();actual=pin(raw)
 if row.get("git_blob"):assert actual["git_blob"]==row["git_blob"],row["file"]
 document=json.loads(raw)
 records[row["name"]]={"repo":"TrillionniumFoundation/"+row["repo"],"path_in_current_status_update":"docs/evidence/hia-current-status/v28/"+row["file"],**actual,"url":"https://api.github.com/repos/TrillionniumFoundation/"+row["repo"]+"/git/blobs/"+actual["git_blob"],"scope":"Complete report within its recorded source/domain; no inherited gate qualification."}
 data["new_complete_report_pins"].append(records[row["name"]])
 if row["name"]=="r9-final-source":
  assert document["tests_passed"]==195 and document["final_commit"]==data["frozen"]["repositories"]["hepta-runtime"]
  assert document["actual_current_tuple"]["runtime_catalog"]==document["actual_current_tuple"]["hepta_catalog"]
  assert document["actual_current_tuple"]["runtime_catalog"]["sha256"]==data["frozen"]["artifacts"]["catalog"]
 if row["name"]=="r10-component":assert document["passed"] and document["tests_passed"]==382
 if row["name"]=="f29-verified-failure":assert document["original_gate_result"]=="FAILURE"
observations=facts["observations"]
data["observations"]=[{"object":r["object"],"detail":r["detail"]} for r in observations]+previous["observations"]
data["corrections"].append({"kind":"v28_published_tuple_actual_original_outcomes","detail":"F29/D29/R9 are the actual published source identities. Source catalog is bound; four final artifact roles remain unknown. Formal/Record PASS coexists with verified/Core FAIL. R9 original195 PASS coexists with current source-admission FAIL. R10 component382 PASS is not current published R9 qualification. Original32 gate rows, all prior observations, budgets and closure rules are preserved."})
def evid(name):
 r=records[name];return {"evidence":r["url"],"evidence_sha256":r["sha256"]}
updates={
"source_bindings":("in_progress",[0,1,8],"r9-final-source"),
"elf_fixture":("unknown",[2,3],"f29-verified-failure"),
"native_cold":("failure",[3],"f29-verified-failure"),
"runtime_prepare":("unknown",[5,7],"r9-final-source"),
"runtime_collect":("failure",[6],"r10-component"),
"manifest":("unknown",[2,3],"f29-verified-failure"),
"payload_state":("in_progress",[0,1,5],"r9-final-source"),
"combined_interfaces":("in_progress",[5,6],"r10-component"),
"combined_cold":("failure",[3,7],"f29-verified-failure"),
"combined_install":("unknown",[5,6,8],"r9-final-source"),
"clean_build_install":("unknown",[8],"r9-final-source"),
"installed_source_rebuild":("unknown",[8],"r9-final-source"),
"public_tool_calls":("in_progress",[5,6],"r10-component"),
"cancel_restart":("not_run",[5,8],"r9-final-source"),
"isa_elf_abi_loaded_bytes":("in_progress",[2,8],"r9-final-source")}
old={r["id"]:r for r in previous["gates"]};assert len(old)==32
for row in data["gates"]:
 row["retained_v27_gate_observation"]=copy.deepcopy(old[row["id"]])
 if row["id"] in updates:
  conclusion,indices,name=updates[row["id"]]
  row.update(conclusion=conclusion,detail=" ".join(observations[i]["detail"] for i in indices),complete=False,frozen_sha256=None,elapsed_seconds=None,**evid(name))
  if row.get("original_budget_seconds") is not None:row["effective_budget_seconds"]=row["original_budget_seconds"]
 assert row["retained_v27_gate_observation"]==old[row["id"]]
by_id={r["id"]:r for r in data["gates"]};by_id["native_cold"]["elapsed_seconds"]=180.009340252
by_id["runtime_collect"].update(evidence="https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47398060243",evidence_sha256=None)
result=renderer.assess(data)
assert result["identity_complete"] is False and result["all_blockers_closed"] is False
assert len(result["requirements"])==10 and all(r["status"]=="OPEN" for r in result["requirements"])
assert all(by_id[n]["original_budget_seconds"]==seconds for n,seconds in renderer.ORIGINAL_SECONDS.items())
assert data["observations"][len(observations):]==previous["observations"]
assert data["retained_prior_ledgers"][:-1]==previous["retained_prior_ledgers"]
assert (ROOT/"scripts/hia_current_status.py").read_bytes()==renderer_raw
OUT.mkdir()
save("HIA_CURRENT_STATUS_INPUT.json",data);save("HIA_CURRENT_STATUS_RESULT.json",result)
page=renderer.render(data,result);(OUT/"HIA_CURRENT_STATUS.md").write_text(page)
review={"schema":"hepta.current-status.v28.update-review.v1","status":"PASS_LEDGER_CONSISTENCY_ONLY","prior_input":pin(prior_raw),"renderer":pin(renderer_raw),"original_gate_rows_retained":32,"original_observations_retained":len(previous["observations"]),"new_observations":len(observations),"complete_api_responses":20,"source_catalog_bound":True,"unknown_final_artifact_roles":[n for n,v in data["frozen"]["artifacts"].items() if v is None],"all_ten_requirements_open":True,"original_budgets_and_closure_unchanged":True,"native_executed_by_update":False,"main_merged_or_production_activated":False,"input":pin((OUT/"HIA_CURRENT_STATUS_INPUT.json").read_bytes()),"result":pin((OUT/"HIA_CURRENT_STATUS_RESULT.json").read_bytes()),"page":pin(page.encode())}
save("update-review.json",review);print(json.dumps(review),flush=True)

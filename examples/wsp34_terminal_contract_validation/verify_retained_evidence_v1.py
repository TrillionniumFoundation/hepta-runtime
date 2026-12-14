import hashlib,json,os,stat,zipfile
from pathlib import Path
from datetime import datetime,timezone

TASK=Path("/home/qian-qi/wsp34_terminal_contract_20261214_5177_v1")
ATTEMPT=TASK/"attempt_v1"
OUT=TASK/"post_audit_v1"
EXPECTED_ARCHIVE_SHA="cf034e2b774a80e5655c8ee1691265e0419e40fe90e527e908f9549a83776de9"
EXPECTED_PROTOCOL="39b0d106f1d36457239766304c1844500b9d62ff923377a89d36f81462e07d09"
EXPECTED_COMMIT="6490578d74392ec80276b3a54cc3cb0b3a405a48"
def digest(b): return hashlib.sha256(b).hexdigest()
def require(ok,message):
    if not ok: raise RuntimeError(message)
def regular_bytes(p):
    st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"not unique regular file: "+str(p))
    return p.read_bytes()
def jread(p): return json.loads(regular_bytes(p))
OUT.mkdir(exist_ok=False)
os.sched_setaffinity(0,{0})
archive=regular_bytes(ATTEMPT/"wsp34_complete_private_evidence.zip")
require(len(archive)==13009 and digest(archive)==EXPECTED_ARCHIVE_SHA,"archive identity mismatch")
manifest_bytes=regular_bytes(ATTEMPT/"EVIDENCE_MANIFEST.json")
manifest=json.loads(manifest_bytes)
require(manifest["schema"]=="wsp34-private-evidence-manifest-v1","manifest schema")
checks={}
member_records={}
with zipfile.ZipFile(ATTEMPT/"wsp34_complete_private_evidence.zip","r") as z:
    names=z.namelist()
    require(len(names)==len(set(names)),"duplicate members")
    require(set(names)==set(manifest["files"])|{"EVIDENCE_MANIFEST.json"},"member inventory mismatch")
    require(len(names)==10,"unexpected member count")
    for name in sorted(names):
        require(not name.startswith("/") and ".." not in Path(name).parts,"unsafe path")
        content=z.read(name)
        require(content==regular_bytes(ATTEMPT/name),"retained bytes mismatch: "+name)
        got={"bytes":len(content),"sha256":digest(content)}
        if name!="EVIDENCE_MANIFEST.json": require(got==manifest["files"][name],"member digest mismatch: "+name)
        else: require(content==manifest_bytes,"manifest readback mismatch")
        member_records[name]=got
checks["outer_archive_identity"]=True
checks["unique_complete_member_inventory"]=True
checks["all_10_members_match_retained_bytes"]=True
checks["all_9_manifest_member_identities"]=True
results=jread(ATTEMPT/"run/RESULTS.json")
run_manifest=jread(ATTEMPT/"run/MANIFEST.json")
complete=jread(ATTEMPT/"run/COMPLETE.json")
receipt=jread(ATTEMPT/"TRANSPORT_RECEIPT.json")
claim=jread(ATTEMPT/"ATTEMPT_CLAIM.json")
started=jread(ATTEMPT/"run/RUN_STARTED.json")
stdout=jread(ATTEMPT/"science.stdout.log")
for name,identity in run_manifest["files"].items():
    require(member_records["run/"+name]==identity,"run manifest mismatch: "+name)
checks["public_run_manifest_links"]=True
require(complete["results_sha256"]==member_records["run/RESULTS.json"]["sha256"],"results link")
require(complete["manifest_sha256"]==member_records["run/MANIFEST.json"]["sha256"],"manifest link")
checks["completion_links"]=True
require(results["private_certificates"]==member_records["private/CERTIFICATES.json"],"private certificate link")
checks["private_certificate_file_identity"]=True
for obj in (results,receipt,claim,started):
    require(obj["protocol_sha256"]==EXPECTED_PROTOCOL,"protocol binding")
for obj in (receipt,claim):
    require(obj["publication_commit"]==EXPECTED_COMMIT,"publication binding")
    require(obj["fixed_cpu_affinity"]==[0],"CPU binding")
    require(obj["science_hard_timeout_seconds"]==60,"timeout binding")
    require(obj["retry_permitted"] is False,"retry flag")
checks["published_protocol_and_execution_bounds"]=True
require(receipt["return_code"]==0 and receipt["timeout"] is False,"execution failure")
require(receipt["science_attempts"]==1 and receipt["science_process_started"] is True,"attempt count")
require(claim["science_attempts"]==0 and claim["science_process_started"] is False,"initial claim mutated")
require(receipt["original_inputs_unchanged"] is True,"original input preservation")
checks["single_successful_attempt_and_original_input_receipt"]=True
for obj in (results,receipt,complete):
    field="all_terminal_contracts_verified" if obj is receipt else "all_declared_contracts_verified"
    require(obj[field] is True,"contract not verified")
require(results["status"]==receipt["scientific_status"]==complete["status"]==stdout["status"]=="all_28_terminal_contracts_and_certificates_verified","status mismatch")
checks["all_result_statuses_agree"]=True
require(results["progress"]==receipt["actual_progress"]==stdout["progress"],"progress mismatch")
progress=results["progress"]
for name in ("checkpoint_loads","hidden_feature_arrays_materialized","model_forward_calls","native_calls","optimizer_calls","original_prepare_calls","parameter_writes"):
    require(progress[name]==0,"unexpected scientific action: "+name)
require(progress["full_state_scans_started"]==1 and progress["npz_arrays_materialized"]==6 and progress["states_scanned"]==progress["states_started"]==1004,"budget mismatch")
checks["scientific_counters_in_bounds"]=True
audit=results["audit"]
require(audit==stdout["audit"],"stdout audit mismatch")
for name in ("all_contract_states_passed","candidate_states","certificate_states","deterministic_regret_certificates","exact_three_action_sets","maximin_payoff_certificates","randomized_regret_certificates"):
    require(audit[name]==28,"certificate count mismatch: "+name)
for name in ("antisymmetry_checks","antisymmetry_passes","zero_stop_checks","zero_stop_passes"):
    require(audit[name]==56,"law contract count mismatch: "+name)
require(audit["stored_terminal_reward_equalities"]==6024,"reward readback count mismatch")
checks["contract_and_certificate_aggregate_counts"]=True
total=results["replayed_total"]
require(total["states"]==1004 and total["opposite_strict_labels"]==73 and total["opposite_with_continuation_legal"]==45 and total["opposite_without_continuation_legal"]==28,"original counts changed")
require(results["original_first_conflict_replayed"] is True,"first witness mismatch")
checks["original_wsp33_replay_counts"]=True
for name in ("all_policy_regret_claim","baseline_policy_improvement_claim","global_ndu_claim","model_quality_gain_claim","new_holdout","original_wsp28_wsp29_expected_hashes_changed","original_wsp33_results_changed","parameter_edit","production_adoption","unknown_law_claim"):
    require(results[name] is False,"scope flag: "+name)
checks["scope_flags_preserved"]=True
require(regular_bytes(ATTEMPT/"science.stderr.log")==b"","stderr not empty")
checks["stderr_empty"]=True
report={
 "schema":"wsp34-retained-evidence-integrity-review-v1",
 "utc":datetime.now(timezone.utc).isoformat(),
 "scientific_execution_job":"1a27519e25d-10ced-19b51",
 "publication_commit":EXPECTED_COMMIT,"protocol_sha256":EXPECTED_PROTOCOL,
 "archive":{"bytes":len(archive),"sha256":digest(archive),"private":True},
 "verified_archive_members":member_records,
 "checks":checks,"all_checks_passed":all(checks.values()),
 "mode":"metadata and retained public-evidence consistency only",
 "private_certificate_contents_recomputed":False,
 "private_certificate_content_published":False,
 "additional_original_state_scans":0,"additional_model_calls":0,
 "additional_solver_calls":0,"additional_native_calls":0,"additional_parameter_writes":0
}
raw=(json.dumps(report,indent=2,sort_keys=True,ensure_ascii=False)+"\n").encode()
with (OUT/"ARCHIVE_VERIFY.json").open("xb") as f:f.write(raw)
print(json.dumps({"path":str(OUT/"ARCHIVE_VERIFY.json"),"bytes":len(raw),"sha256":digest(raw),"all_checks_passed":True,"checks":len(checks),"archive_members":len(member_records),"private_contents_omitted":True},sort_keys=True))

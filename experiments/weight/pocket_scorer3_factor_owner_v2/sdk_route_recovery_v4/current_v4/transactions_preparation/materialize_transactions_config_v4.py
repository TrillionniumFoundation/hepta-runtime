# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create-only transaction configuration after independent actual code review.

No SDK import, native call, model call, SQL access or automatic next phase.
Original qualification store is retained, never reconstructed or modified here.
"""
import sys,time,signal,resource
START=time.monotonic()
DEADLINE=START+20.0
resource.setrlimit(resource.RLIMIT_CPU,(15,16))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def timeout(*_):
    raise TimeoutError("TRANSACTION_CONFIG_ABSOLUTE_20_SECONDS")
signal.signal(signal.SIGALRM,timeout)
signal.setitimer(signal.ITIMER_REAL,max(.001,DEADLINE-time.monotonic()))
import hashlib,json,os,stat
from pathlib import Path
ROOT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v4")
PYTHON="/home/qian-qi/.local/share/ndu-natural-residual-env-recovery-ca8ebade3ce1-v3/venv/bin/python"
FREEZE_SHA="a777f02994d0a91cb1111225b6e1d42355cac0d64be606baa4d03419e12297a7"
REVIEW_SHA="97d646713c4142d504ab272228dd533fd800ec4397933e843c95872a67435e53"
META_CONFIG_SHA="f5e25bad1bbcf7299392901d648d02373ab3f533e7d9ef178522ce78d38d066d"
META_ADMISSION_SHA="79f5cb37227dfaf5ac9ecd34afaeb46502857ef1bd6d1fe1226c4bc8d65eaee3"
PAYLOAD_SHA="c03652ce099545c04170750d952b5a11f184c22b93b898300156a92dc1cab3ec"
LIMIT=4*1024*1024
FILES=("CODE_QUALIFICATION_INDEPENDENT_REVIEW.json",
       "DIRECT_RIDGE.BINDING_ADMISSION.json","BP_FIXED_BRIER.BINDING_ADMISSION.json",
       "RUN_TRANSACTIONS_CONFIG.json","ROOT_TRANSACTIONS_ADMISSION.json")
def need(value,reason):
    if not value:raise ValueError(reason)
def due():
    if time.monotonic()>=DEADLINE:timeout()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def pairs(items):
    out={}
    for k,v in items:
        need(k not in out,"DUPLICATE_JSON_KEY");out[k]=v
    return out
def nonfinite(_):raise ValueError("NONFINITE_JSON")
def decode(raw):
    need(len(raw)<=LIMIT,"BOUNDED_JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite)
def ident(st):
    return st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns
def exact(d):
    due();p=Path(d["path"])
    need(p.is_absolute() and p.resolve()==p,"CANONICAL_NO_SYMLINK_INPUT")
    need(type(d["bytes"]) is int and 0<=d["bytes"]<=LIMIT,"BOUND_FILE_LENGTH")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==d["bytes"],"EXACT_REGULAR_FILE")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(LIMIT+1)
        after=os.fstat(fd)
        need(ident(before)==ident(after),"INPUT_MUTATED_DURING_READ")
    finally:os.close(fd)
    need(len(raw)==d["bytes"] and sha(raw)==d["sha256"],"EXACT_BYTES_AND_SHA")
    due();return raw
def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def create(name,raw):
    due();p=ROOT/name
    need(p.parent==ROOT and ROOT.resolve()==ROOT and len(raw)<=LIMIT,"FIXED_BOUNDED_CREATE")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    sync_dir(ROOT)
    d={"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
    exact(d);due();return d
def no_execution(event,args):
    if event=="import" and args and str(args[0]).split(".")[0] in {
        "hepta","torch","numpy","scipy","ctypes","subprocess","random","secrets"
    }:raise PermissionError("CONFIG_MATERIALIZATION_NO_SDK_MODEL_OR_RANDOM_IMPORT")
    if event in {"subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn","os.exec",
        "ctypes.dlopen","socket.connect","socket.bind"}:
        raise PermissionError("CONFIG_MATERIALIZATION_NO_CHILD_NETWORK_OR_NATIVE")
sys.addaudithook(no_execution);os.umask(0o077)

def main():
    due()
    need(tuple(sys.version_info[:3])==(3,12,3) and sys.executable==PYTHON,"FIXED_PYTHON")
    need(sys.flags.isolated==1 and sys.dont_write_bytecode,"ISOLATED_NO_PYC")
    need(sys.platform=="linux" and os.uname().machine=="x86_64" and sys.byteorder=="little","FIXED_PLATFORM")
    raw=sys.stdin.buffer.read(LIMIT+1)
    need(len(raw)<=LIMIT and sha(raw)==PAYLOAD_SHA,"EXACT_BOUNDED_STDIN")
    p=decode(raw)
    need(p["schema"]=="hepta.pocket768.sdk-transactions-materialization.v4","SCHEMA")
    need(p["task_root"]==str(ROOT) and p["transactions_dispatch_owner"]=="root_only","ROOT_ONLY")
    need(p["automatic_next_phase"] is False and p["scientific_execution_this_request"] is False,"NO_EXECUTION")
    need(ROOT.is_dir() and ROOT.resolve()==ROOT,"EXISTING_CANONICAL_TASK_ROOT")
    need(not os.path.lexists(ROOT/"transactions_once")
         and not os.path.lexists(ROOT/"transactions_once.external"),"NEVER_DISPATCHED_TRANSACTIONS")
    need((ROOT/"native_service").is_dir() and (ROOT/"native_service").resolve()==ROOT/"native_service",
         "EXISTING_QUALIFIED_PRIVATE_STORE_ONLY")
    names=set(FILES)|{"TRANSACTIONS_CONFIG_STAGING_INTENT.json","TRANSACTIONS_CONFIG_MATERIALIZATION.json"}
    need(all(not os.path.lexists(ROOT/n) for n in names),"NEW_TRANSACTION_CONFIG_ONLY")
    frozen=p["source_freeze"];reviewd=p["source_review"]
    need(frozen=={"path":str(ROOT/"SOURCE_FREEZE.json"),"bytes":6547,"sha256":FREEZE_SHA},"FIXED_V4_FREEZE")
    freeze=decode(exact(frozen))
    need(freeze["revision"]==4 and len(freeze["files"])==13,"V4_13_BOUND_SOURCE_FILES")
    closure=[]
    for d in freeze["files"]:
        rel=Path(d["path"])
        need(rel.name==str(rel) and not rel.is_absolute(),"FLAT_FROZEN_SOURCE")
        item={"path":str(ROOT/"source"/rel),"bytes":d["bytes"],"sha256":d["sha256"]}
        exact(item);closure.append(item)
    need(len({d["path"] for d in closure})==13,"UNIQUE_SOURCE_CLOSURE")
    need(reviewd=={"path":str(ROOT/"INDEPENDENT_SOURCE_REVIEW.json"),"bytes":10063,"sha256":REVIEW_SHA},
         "EXACT_V4_SOURCE_REVIEW")
    source_review=decode(exact(reviewd))
    need(source_review["schema"]=="hepta.pocket768.sdk-route-source-review.v1"
         and source_review["review_pass"] is True and source_review["source_freeze_sha256"]==FREEZE_SHA
         and source_review["revision"]==4,"SOURCE_REVIEW_PASS")

    qd=p["qualification_result"];td=p["qualification_external_terminal"]
    need(qd["path"]==str(ROOT/"code_once"/"RESULT.json")
         and td["path"]==str(ROOT/"code_once.external"/"EXTERNAL_TERMINAL.json"),"ORIGINAL_QUALIFICATION_PATHS")
    q=decode(exact(qd));terminal=decode(exact(td))
    need(q["schema"]=="hepta.pocket768.sdk-code-qualification.v1"
         and q["status"]=="completed_isolated_code_qualification"
         and q["counts_finalized"] is True and q["source_input_environment_postcheck"] is True,
         "ACTUAL_CODE_QUALIFICATION_COMPLETE")
    need(q["private_service_root"]==str(ROOT/"native_service")
         and q["all_qualification_leases_released"] is True,"SAME_PRIVATE_STORE_AND_RELEASED_PRIOR_LEASES")
    expected_counts={"service_constructor_attempts":1,"service_constructor_completed":1,
        "compile_entries":4,"native_runner_entries":4,"reference_runner_entries":4,
        "sdk_acquire_attempts":2,"sdk_acquire_completed":2,"sdk_release_attempts":2,
        "sdk_release_completed":2,"target_native_confirmed_calls":4,
        "new_training_steps":0,"new_head_calls":0}
    need(q["actual_route_counts"]==expected_counts and q["counts"]==expected_counts,"EXACT_QUALIFICATION_COUNTS")
    need(q["new_reference_cases"]==q["new_target_native_calls"]==4
         and q["new_emit_calls"]==q["new_encoding_recompiles"]==2
         and q["new_linker_calls_expected_from_original_source"]==4,
         "TWO_SUBJECTS_FOUR_VM_FOUR_NATIVE_FOUR_BUILD_ENTRIES")
    need(q["production_adoption_count"]==q["new_candidates_selected"]==0
         and q["installed_service_modified"] is False
         and q["model_quality_or_return_improvement_claimed"] is False,"CODE_ONLY_PRIOR_SCOPE")
    need(q["input_access_audit"]["unbound_task_refusals"]==0
         and q["input_access_audit"]["frozen_write_refusals"]==0,"NO_UNBOUND_QUALIFICATION_ACCESS")
    need(set(q["subjects"])=={"page","transition"},"TWO_FIXED_SUBJECTS")
    for label in ("page","transition"):
        subject=q["subjects"][label]
        need(subject["label"]==label and subject["slot"]=="pocket768-bd719729-isolated-sdk-v1/"+label,
             "EXACT_PRIVATE_SUBJECT_SLOT")
        need(subject["counts"]=={"native_confirmed_calls":2,"VM_reference_confirmed_cases":2}
             and subject["release_result"]["released"] is True,"ACTUAL_PER_SUBJECT_RETURN_AND_RELEASE")
        need(subject["evaluation"]["report_complete"] is True
             and subject["evaluation"]["planned_workload_complete"] is True
             and subject["evaluation"]["termination_confirmed"] is True
             and subject["evaluation"]["outcome"]=="unchanged","FIXED_UNCHANGED_SUBJECT")
    qconfigd=q["phase_config"];qadmissiond=q["root_admission"]
    need(qconfigd["path"]==str(ROOT/"RUN_QUALIFICATION_CONFIG.json")
         and qadmissiond["path"]==str(ROOT/"ROOT_QUALIFICATION_ADMISSION.json"),"ORIGINAL_QUALIFICATION_SCOPE_PATHS")
    qconfig=decode(exact(qconfigd));qadmission=decode(exact(qadmissiond))
    need(qconfig["phase"]=="qualification" and qconfig["revision"]==4
         and qconfig["source_freeze"]==frozen and qconfig["source_review"]==reviewd
         and qconfig["output_root"]==str(ROOT/"code_once")
         and qconfig["service_root"]==str(ROOT/"native_service"),"QUALIFIED_FROZEN_SOURCE")
    need(qadmission["schema"]=="hepta.pocket768.sdk-root-phase-admission.v1"
         and qadmission["phase"]=="qualification"
         and qadmission["run_config_sha256"]==qconfigd["sha256"]
         and qadmission["source_freeze_sha256"]==FREEZE_SHA
         and qadmission["maximum_target_native_calls"]==4
         and qadmission["production_adoption_admitted"] is False,"QUALIFICATION_ROOT_ADMISSION")
    need(terminal["schema"]=="hepta.pocket768.sdk-external-terminal.v1"
         and terminal["phase"]=="qualification" and terminal["status"]=="completed"
         and terminal["exit_code"]==0 and terminal["owner_success_exit_planned"]==0
         and terminal["worker_reaped"] is True and terminal["worker_observed_with_WNOWAIT"] is True
         and terminal["owned_worker_group_cleanup_once"] is True and terminal["deadline_pass"] is True
         and terminal["all_target_subprocesses_known_terminal"] is True,"QUALIFICATION_REAL_OUTER_SUCCESS")
    need(terminal["result"]==qd and terminal["source_freeze"]==frozen
         and terminal["run_config_sha256"]==qconfigd["sha256"]
         and terminal["root_admission_sha256"]==qadmissiond["sha256"],"QUALIFICATION_PHYSICAL_SCOPE")

    rows=p["files"]
    need(type(rows) is list and len(rows)==5 and {d["path"] for d in rows}==set(FILES),"FIVE_NEW_BOUND_FILES")
    docs={};descs={}
    for d in rows:
        value=d["raw"].encode()
        need(len(value)==d["bytes"] and sha(value)==d["sha256"] and len(value)<=LIMIT,"EXACT_NEW_TEXT")
        docs[d["path"]]=value
        descs[d["path"]]={"path":str(ROOT/d["path"]),"bytes":d["bytes"],"sha256":d["sha256"]}
    qr=decode(docs[FILES[0]])
    need(qr["schema"]=="hepta.pocket768.sdk-code-qualification-review.v1"
         and qr["review_pass"] is True and qr["qualification_result_sha256"]==qd["sha256"],
         "ACTUAL_INDEPENDENT_QUALIFICATION_REVIEW")
    child_sha="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
    numeric_sha="97799322bf7432bfcacdd5c43575d3d7c8133b30934bc6bdbf5cb662f89350a9"
    selected={"DIRECT_RIDGE":"02c7c02a25a8326ebc491ac0e3d96f202359c561bee89feec25ad152e4132d86",
              "BP_FIXED_BRIER":"9b2b4be00825c0767f614de6eb310839bd8605f10d63eeb6309b119152f40ceb"}
    for label,selected_sha in selected.items():
        admission=decode(docs[label+".BINDING_ADMISSION.json"])
        need(admission["schema"]=="hepta.pocket.scorer3.native-binding-admission.v1"
             and admission["review_pass"] is True and admission["scientific_execution_admitted"] is True
             and admission["candidate_adapter_sha256"]==selected_sha
             and admission["starting_child_adapter_sha256"]==child_sha
             and admission["numeric_contract_sha256"]==numeric_sha
             and admission["production_adoption_admitted"] is False,"INDEPENDENT_SAVED_CANDIDATE_ONLY_ADMISSION")
    config=decode(docs[FILES[3]]);admission=decode(docs[FILES[4]])
    need(config["schema"]=="hepta.pocket768.sdk-route-config.v1"
         and config["phase"]=="transactions" and config["revision"]==4,"TRANSACTIONS_CONFIG")
    need(config["source_root"]==str(ROOT/"source") and config["output_root"]==str(ROOT/"transactions_once")
         and config["service_root"]==str(ROOT/"native_service"),"NEW_PHASE_SAME_QUALIFIED_STORE")
    for key in ("owner_root","source_freeze","source_review","compiler_freeze",
                "input_binding","compiler_resource_supplement","preflight"):
        need(config[key]==qconfig[key],"UNCHANGED_QUALIFIED_INPUT_"+key)
    need(config["qualification_result"]==qd and config["qualification_external_terminal"]==td
         and config["qualification_independent_review"]==descs[FILES[0]],"QUALIFICATION_EXACT_DESCRIPTOR_CHAIN")
    for label in selected:
        need(config["candidate_admissions"][label]==descs[label+".BINDING_ADMISSION.json"],
             "CANDIDATE_ADMISSION_EXACT_DESCRIPTOR")
        need(config["numeric_contracts"][label]=={"path":str(ROOT/"source/NUMERIC_CONTRACT.json"),
             "bytes":1420,"sha256":numeric_sha},"SAME_ORIGINAL_NUMERIC_CONTRACT")
    need(admission["schema"]=="hepta.pocket768.sdk-root-phase-admission.v1"
         and admission["phase"]=="transactions" and admission["revision"]==4
         and admission["run_config_sha256"]==descs[FILES[3]]["sha256"]
         and admission["source_freeze_sha256"]==FREEZE_SHA
         and admission["source_review_sha256"]==REVIEW_SHA,"ROOT_TRANSACTION_SCOPE")
    need(admission["qualification_result"]==qd and admission["qualification_external_terminal"]==td
         and admission["qualification_independent_review"]==descs[FILES[0]]
         and admission["candidate_admissions"]==config["candidate_admissions"],"ROOT_ACTUAL_INDEPENDENT_BINDINGS")
    need(admission["metadata_execution_admitted"] is True and admission["scientific_execution_admitted"] is True
         and admission["transactions_execution_admitted"] is True
         and admission["maximum_target_native_calls"]==10
         and admission["maximum_VM_reference_cases"]==admission["maximum_compile_entries"]==0
         and admission["production_adoption_admitted"] is False
         and admission["execution_owner"]=="root_only","ROOT_TEN_CALLS_ZERO_ADOPTION_SCOPE")
    need(admission["original_v3_running_evaluate_request_replayed_retired_or_modified"] is False
         and admission["original_v3_historical_target_native_completed_calls"] is None,"PRESERVE_PRIOR_UNKNOWN_SCOPE")
    due()
    create("TRANSACTIONS_CONFIG_STAGING_INTENT.json",wire({
        "schema":"hepta.pocket768.sdk-transactions-config-intent.v4",
        "idempotency_key":"wsp-bd719729-pocket768-sdk-transactions-config-v4",
        "payload_sha256":PAYLOAD_SHA,"qualification_result":qd,"qualification_external_terminal":td,
        "source_freeze_sha256":FREEZE_SHA,"configuration_sha256":descs[FILES[3]]["sha256"],
        "root_admission_sha256":descs[FILES[4]]["sha256"],"pid":os.getpid(),"ppid":os.getppid(),
        "deadline_monotonic_seconds":DEADLINE,"transactions_dispatched":False}))
    output=[create(name,docs[name]) for name in FILES]
    for d in closure:exact(d)
    for d in (frozen,reviewd,qd,td,qconfigd,qadmissiond):exact(d)
    sync_dir(ROOT);due()
    receipt={
        "schema":"hepta.pocket768.sdk-transactions-config-materialization.v4",
        "status":"completed_create_only_transaction_configuration",
        "qualification_result":qd,"qualification_external_terminal":td,
        "source_freeze_sha256":FREEZE_SHA,"source_review_sha256":REVIEW_SHA,
        "payload_sha256":PAYLOAD_SHA,"created_files":output,
        "transactions_dispatched":False,"target_native_calls":0,"VM_reference_calls":0,
        "compiler_calls":0,"SDK_imports":0,"service_constructor_attempts":0,
        "lease_acquisitions":0,"model_or_head_or_training_calls":0,
        "Python_supplied_source_execution":0,"Python_source_AST_parses":0,"SQL_database_opens":0,
        "source_inputs_verified_before_and_after":13,"additional_phase_input_writes":5,
        "task_files_created_including_intent_and_this_receipt":7,
        "python":sys.version,"executable":sys.executable,
        "wall_seconds":20,"CPU_soft_hard_seconds":[15,16],"AS_bytes":268435456,
        "elapsed_before_receipt_fsync_seconds":time.monotonic()-START,
        "failure_semantics":"Partial created files retained; no replay, SQL mutation or next-phase dispatch."}
    encoded=wire(receipt);created=create("TRANSACTIONS_CONFIG_MATERIALIZATION.json",encoded)
    due();print(json.dumps({"status":receipt["status"],"receipt":created,
        "transactions_dispatched":False,"elapsed_including_fsync_seconds":time.monotonic()-START},
        sort_keys=True,allow_nan=False),flush=True);due()
if __name__=="__main__":main()

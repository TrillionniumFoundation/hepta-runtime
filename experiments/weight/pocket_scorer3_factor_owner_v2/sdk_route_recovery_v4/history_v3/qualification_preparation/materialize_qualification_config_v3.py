# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create-only qualification configuration, after real metadata success.

Does not import any supplied module or create an HIA service/lease. Root owns
the separate qualification request. All input identities are payload-bound.
"""
import sys,time,signal,resource
START=time.monotonic()
DEADLINE=START+20.0
resource.setrlimit(resource.RLIMIT_CPU,(15,16))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def timeout(*_):
    raise TimeoutError("QUALIFICATION_CONFIG_ABSOLUTE_20_SECONDS")
signal.signal(signal.SIGALRM,timeout)
signal.setitimer(signal.ITIMER_REAL,max(.001,DEADLINE-time.monotonic()))
import hashlib,json,os,stat
from pathlib import Path
ROOT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v3")
PYTHON="/home/qian-qi/.local/share/ndu-natural-residual-env-recovery-ca8ebade3ce1-v3/venv/bin/python"
FREEZE_SHA="d78b4bca455b96757c2a0ec9d9be386c156dc7a0c942c00755e07f0784bb9424"
REVIEW_SHA="8b34e232163c7ec78b81ad7f686c37db1b5ca5f19b6cd6b7913250e8956e0ed5"
META_CONFIG_SHA="785a28e77d1b8d9290da6957d6319c0d4f7408d38a3477934745807479076c67"
META_ADMISSION_SHA="732cb9fc4d7902cbc9df95376df28b82412f12e8be121b90d0918f9b175f6a3a"
PAYLOAD_SHA="9553d76aefa30667a22150c34f72fa9b4e1e59a752b038275ebe8ab3da75b639"
LIMIT=4*1024*1024
FILES=("RUN_QUALIFICATION_CONFIG.json","ROOT_QUALIFICATION_ADMISSION.json")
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
    need(p["schema"]=="hepta.pocket768.sdk-qualification-materialization.v3","SCHEMA")
    need(p["task_root"]==str(ROOT) and p["qualification_dispatch_owner"]=="root_only","ROOT_ONLY")
    need(p["automatic_next_phase"] is False and p["scientific_execution_this_request"] is False,"NO_EXECUTION")
    need(ROOT.is_dir() and ROOT.resolve()==ROOT,"EXISTING_CANONICAL_TASK_ROOT")
    need(not os.path.lexists(ROOT/"code_once") and not os.path.lexists(ROOT/"code_once.external")
         and not os.path.lexists(ROOT/"native_service"),"NEVER_DISPATCHED_QUALIFICATION_ROOTS")
    names=set(FILES)|{"QUALIFICATION_CONFIG_STAGING_INTENT.json","QUALIFICATION_CONFIG_MATERIALIZATION.json"}
    need(all(not os.path.lexists(ROOT/n) for n in names),"NEW_CONFIG_MATERIALIZATION_ONLY")
    frozen=p["source_freeze"];reviewd=p["source_review"]
    need(frozen["path"]==str(ROOT/"SOURCE_FREEZE.json") and frozen["bytes"]==4948
         and frozen["sha256"]==FREEZE_SHA,"FIXED_V3_FREEZE")
    freeze=decode(exact(frozen))
    need(freeze["revision"]==3 and len(freeze["files"])==13,"V3_13_BOUND_SOURCE_FILES")
    closure=[]
    for d in freeze["files"]:
        rel=Path(d["path"])
        need(rel.name==str(rel) and not rel.is_absolute(),"FLAT_FROZEN_SOURCE")
        item={"path":str(ROOT/"source"/rel),"bytes":d["bytes"],"sha256":d["sha256"]}
        exact(item);closure.append(item)
    need(len({d["path"] for d in closure})==13,"UNIQUE_SOURCE_CLOSURE")
    need(reviewd["path"]==str(ROOT/"INDEPENDENT_SOURCE_REVIEW.json") and reviewd["bytes"]==10865
         and reviewd["sha256"]==REVIEW_SHA,"EXACT_V3_REVIEW")
    review=decode(exact(reviewd))
    need(review["schema"]=="hepta.pocket768.sdk-route-source-review.v1"
         and review["review_pass"] is True and review["source_freeze_sha256"]==FREEZE_SHA
         and review["revision"]==3,"REVIEW_PASS")
    md=p["metadata_result"];td=p["metadata_external_terminal"]
    need(md["path"]==str(ROOT/"metadata_once"/"RESULT.json")
         and td["path"]==str(ROOT/"metadata_once.external"/"EXTERNAL_TERMINAL.json"),"ORIGINAL_METADATA_PATHS")
    result=decode(exact(md));terminal=decode(exact(td))
    need(result["schema"]=="hepta.pocket768.sdk-metadata.v1"
         and result["status"]=="completed_source_environment_metadata"
         and result["counts_finalized"] is True and result["source_input_environment_postcheck"] is True,
         "ACTUAL_METADATA_SUCCESS_RESULT")
    need(result["python"]==sys.version and result["executable"]==sys.executable,"SAME_COMPLETE_PYTHON")
    need(result["phase_config"]["sha256"]==META_CONFIG_SHA and result["root_admission"]["sha256"]==META_ADMISSION_SHA,
         "ORIGINAL_METADATA_SCOPE")
    counts=result["actual_route_counts"]
    need(counts["service_constructor_attempts"]==counts["service_constructor_completed"]==1
         and result["service_constructor_attempts"]==result["service_instantiations"]==1,"ONE_COMPLETED_METADATA_SERVICE")
    for key in ("compile_entries","native_runner_entries","reference_runner_entries","sdk_acquire_attempts",
                "sdk_acquire_completed","sdk_release_attempts","sdk_release_completed",
                "target_native_confirmed_calls","new_training_steps","new_head_calls"):
        need(counts[key]==0,"ZERO_METADATA_TARGET_WORK_"+key)
    need(result["compiler_calls"]==result["target_native_calls"]==result["lease_acquisitions"]==0
         and result["original_SQL_lease_rows"]==0,"NO_PRIOR_TARGET_OR_LEASE")
    need(result["input_access_audit"]["unbound_task_refusals"]==0
         and result["input_access_audit"]["frozen_write_refusals"]==0,"METADATA_ACCESS_POSTCHECK")
    need(terminal["schema"]=="hepta.pocket768.sdk-external-terminal.v1"
         and terminal["phase"]=="metadata" and terminal["status"]=="completed"
         and terminal["exit_code"]==0 and terminal["owner_success_exit_planned"]==0
         and terminal["worker_reaped"] is True and terminal["worker_observed_with_WNOWAIT"] is True
         and terminal["owned_worker_group_cleanup_once"] is True and terminal["deadline_pass"] is True
         and terminal["all_target_subprocesses_known_terminal"] is True,
         "ACTUAL_METADATA_OUTER_SUCCESS")
    need(terminal["result"]==md and terminal["source_freeze"]==frozen
         and terminal["run_config_sha256"]==META_CONFIG_SHA and terminal["root_admission_sha256"]==META_ADMISSION_SHA,
         "METADATA_PHYSICAL_SOURCE_CHAIN")
    installation=result["installation"]
    need(installation["compiler_source_freeze"]["sha256"]=="f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee",
         "ORIGINAL_492_COMPILER")
    need(installation["resource_resolution"]["mode"]=="SOURCE_CHECKOUT"
         and installation["resource_resolution"]["SDK_source_modified"] is False,"ORIGINAL_CHECKOUT_RESOLUTION")
    need(all(installation["selectors_none"].values())
         and installation["profile_bodies"]["compiler"]["backend"]=="hia-direct"
         and installation["profile_bodies"]["backend"]["self_hosted"] is False,"ACTUAL_DIRECT_PROFILE")
    configrow=p["configuration"];adrow=p["root_admission"]
    need(configrow["path"]==FILES[0] and adrow["path"]==FILES[1],"ONLY_TWO_CREATE_TARGETS")
    docs={}
    for d in (configrow,adrow):
        value=d["raw"].encode()
        need(len(value)==d["bytes"] and sha(value)==d["sha256"] and len(value)<=LIMIT,"EXACT_NEW_TEXT")
        docs[d["path"]]=value
    config=decode(docs[FILES[0]]);admission=decode(docs[FILES[1]])
    need(config["schema"]=="hepta.pocket768.sdk-route-config.v1" and config["revision"]==3
         and config["phase"]=="qualification","QUALIFICATION_CONFIG")
    need(config["source_root"]==str(ROOT/"source") and config["output_root"]==str(ROOT/"code_once")
         and config["service_root"]==str(ROOT/"native_service"),"FIXED_NEW_PHASE_ROOTS")
    need(config["preflight"]==md and config["source_freeze"]==frozen and config["source_review"]==reviewd,
         "ACTUAL_PREFLIGHT_SOURCE_DESCRIPTORS")
    need(config["compiler_freeze"]==installation["compiler_source_freeze"]
         and config["input_binding"]==installation["original_input_environment_binding"]
         and config["compiler_resource_supplement"]==installation["resource_resolution"]["compiler_resource_supplement"],
         "UNCHANGED_COMPILER_INPUT_SUPPLEMENT")
    need(admission["schema"]=="hepta.pocket768.sdk-root-phase-admission.v1"
         and admission["revision"]==3 and admission["phase"]=="qualification"
         and admission["run_config_sha256"]==configrow["sha256"]
         and admission["source_freeze_sha256"]==FREEZE_SHA
         and admission["source_review_sha256"]==REVIEW_SHA,"ROOT_QUALIFICATION_SCOPE")
    need(admission["metadata_result"]==md and admission["metadata_external_terminal"]==td,
         "ROOT_ACTUAL_METADATA_BINDINGS")
    need(admission["metadata_execution_admitted"] is True and admission["scientific_execution_admitted"] is True
         and admission["maximum_target_native_calls"]==4 and admission["production_adoption_admitted"] is False,
         "ROOT_EXPLICIT_FOUR_TARGET_CALL_SCOPE")
    need(admission["maximum_VM_reference_cases"]==4 and admission["maximum_compile_entries"]==4
         and admission["transactions_execution_admitted"] is False
         and admission["execution_owner"]=="root_only","QUALIFICATION_ONLY_COUNTS")
    need(admission["metadata_authoritative_job_id"]=="1a2d0c03ddc-5600-28c"
         and admission["metadata_authoritative_status"]=="succeeded"
         and admission["metadata_authoritative_exit_code"]==0,
         "ROOT_RECORDED_AUTHORITATIVE_METADATA_OUTCOME")
    due()
    create("QUALIFICATION_CONFIG_STAGING_INTENT.json",wire({
        "schema":"hepta.pocket768.sdk-qualification-config-intent.v3",
        "idempotency_key":"wsp-bd719729-pocket768-sdk-qualification-config-v3",
        "payload_sha256":PAYLOAD_SHA,"metadata_result":md,"metadata_external_terminal":td,
        "source_freeze_sha256":FREEZE_SHA,"configuration_sha256":configrow["sha256"],
        "root_admission_sha256":adrow["sha256"],"pid":os.getpid(),"ppid":os.getppid(),
        "deadline_monotonic_seconds":DEADLINE,"qualification_dispatched":False}))
    output=[create(name,docs[name]) for name in FILES]
    for d in closure:exact(d)
    exact(frozen);exact(reviewd);exact(md);exact(td)
    sync_dir(ROOT);due()
    receipt={
        "schema":"hepta.pocket768.sdk-qualification-config-materialization.v3",
        "status":"completed_create_only_qualification_configuration",
        "metadata_result":md,"metadata_external_terminal":td,
        "root_authoritative_observation_is_external_to_this_checker":True,
        "source_freeze_sha256":FREEZE_SHA,"source_review_sha256":REVIEW_SHA,
        "payload_sha256":PAYLOAD_SHA,"created_files":output,
        "qualification_dispatched":False,"target_native_calls":0,"VM_reference_calls":0,
        "compiler_calls":0,"SDK_imports":0,"service_constructor_attempts":0,
        "lease_acquisitions":0,"model_or_head_or_training_calls":0,
        "Python_supplied_source_execution":0,"Python_source_AST_parses":0,
        "source_inputs_verified_before_and_after":13,"additional_phase_input_writes":2,
        "task_files_created_including_intent_and_this_receipt":4,
        "python":sys.version,"executable":sys.executable,
        "wall_seconds":20,"CPU_soft_hard_seconds":[15,16],"AS_bytes":268435456,
        "elapsed_before_receipt_fsync_seconds":time.monotonic()-START,
        "failure_semantics":"Partial created files are retained; no replay or next-phase dispatch."}
    encoded=wire(receipt);created=create("QUALIFICATION_CONFIG_MATERIALIZATION.json",encoded)
    due();print(json.dumps({"status":receipt["status"],"receipt":created,
        "qualification_dispatched":False,"elapsed_including_fsync_seconds":time.monotonic()-START},
        sort_keys=True,allow_nan=False),flush=True);due()
if __name__=="__main__":main()

"""Freeze one source/data contract; never loads an ELF or computes a head."""
from pathlib import Path
import ast, datetime, hashlib, json, os, resource, signal, stat, sys, time
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent
TOP=BASE.parent
KEY="wsp601614-quantized13452-native-policy-transfer-20261220-v1"
RUN=Path("/tmp/wsp601614-quantized13452-native-policy-transfer-run-20261220-v1")
CLAIM=BASE/"quantized13452_execution_claim_v1"
START=time.monotonic();CPU=time.process_time()
def need(value,label):
    if not value:raise ValueError(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def read(path,cap=32<<20):
    path=Path(path);need(path.is_absolute() and path.resolve()==path,"absolute non-symlink input")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,"bounded single-link file")
        chunks=[];count=0
        while True:
            part=os.read(fd,min(65536,cap+1-count))
            if not part:break
            count+=len(part);need(count<=cap,"read cap");chunks.append(part)
        b=os.fstat(fd);fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")
        need(all(getattr(a,k)==getattr(b,k) for k in fields),"stable read")
        raw=b"".join(chunks);need(len(raw)==a.st_size,"complete read");return raw
    finally:os.close(fd)
def write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        data=memoryview(raw)
        while data:
            n=os.write(fd,data);need(n>0,"complete write");data=data[n:]
        os.fsync(fd)
    finally:os.close(fd)
def pin(path,relative=True):
    raw=read(path)
    return {"path":str(path.relative_to(ROOT)) if relative else str(path),"bytes":len(raw),"sha256":sha(raw)}
def verify(item,relative=True):
    raw=read(ROOT/item["path"] if relative else Path(item["path"]))
    need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"frozen source "+item["path"])
    return raw
def copy_exact(src,name,length,digest):
    raw=read(src)
    need((len(raw),sha(raw))==(length,digest),"reference source exact")
    write(ROOT/name,raw)
    return pin(ROOT/name)
def main():
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.alarm(20)
    need(not RUN.exists() and not RUN.is_symlink() and not CLAIM.exists() and not CLAIM.is_symlink(),"new native event never started")
    for name in ("FREEZE_INTENT.json","PROTOCOL_FROZEN.json","REQUEST_FROZEN.json","READY_FOR_ROOT_REVIEW.json"):
        need(not (ROOT/name).exists(),"create-only source freeze")
    write(ROOT/"FREEZE_INTENT.json",canonical({"execution_key":KEY,"freezer":pin(Path(__file__)),
          "started_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"native_calls":0,
          "compiler_calls":0,"scientific_key_claimed":False}))
    binding_raw=read(ROOT/"DATA_BINDING_RESULT.json",131072)
    need((len(binding_raw),sha(binding_raw))==(83404,"63b38dfdfaea37a448a095606a239f5f2554966dd5709a3626379afb2da38b01"),"original completed input binding")
    binding=json.loads(binding_raw)
    need(binding["passed"] is True and binding["key"]==KEY and binding["states"]==13452,"one successful prior data binding")
    need(len(binding["input_files"])==118 and sum(x["bytes"] for x in binding["input_files"])==9217387,"full118 inputs")
    need(len({x["path"] for x in binding["input_files"]})==118,"unique inputs")
    for x in binding["input_files"]:verify(x)
    for x in binding["source_reads"]:verify(x,False)
    need(len(binding["batches"])==7 and [x["rows"] for x in binding["batches"]]==[2048]*6+[1164],"fixed contiguous7 batches")
    need(binding["new_parameter_roundings"]==0 and binding["frozen_F32_words_lifted_exactly"]==147,"existing exact quantized words")
    refroot=ROOT/"reference_sources";refroot.mkdir(mode=0o700,exist_ok=False)
    references=[
        copy_exact(TOP/"Hepta_Native_Dtype_And_Value_Transfer_20261220_ZH.md",
                   "reference_sources/NATIVE_DTYPE_AND_VALUE_TRANSFER_ZH.md",8032,
                   "baf5a02fae44dde407691fceed829e6eb6460712c7dc3f175bdc2282144c1071"),
        copy_exact(BASE/"f64_bridge_execution_preparation_v1/launch_f64_once.py",
                   "reference_sources/QUALIFIED_F64_27_LAUNCHER.py",23139,
                   "70ead21b76317ddc4fafd055233ea22a8c9b96e9c70abac52b886602b47ca07b"),
        copy_exact(BASE/"f64_bridge_execution_preparation_v1/PROTOCOL_FROZEN.json",
                   "reference_sources/QUALIFIED_F64_27_PROTOCOL.json",18748,
                   "87eea5862326dfe7b9bc543490e3d8f311f396d136df55e3ce355877c3189b18")]
    previous=json.loads(read(ROOT/"reference_sources/QUALIFIED_F64_27_PROTOCOL.json"))
    host={k:previous["host_files"][k] for k in ("fenv_header","libc","libm","python","timeout")}
    for x in host.values():verify(x,False)
    driver_names=["native_transfer.py","launch_transfer_once.py","transfer_integrity.py","io_support.py"]
    prep_names=["prepare_inputs_once.py","prepare_protocol_once.py","EXECUTION_METHOD_ZH.md",
                "LAUNCHER_PROVENANCE_DIFF.diff","ARGMAX_RESTORATION_RECEIPT.json",
                "ARGMAX_GIT_IMPORTS.json","HEAD_RESTORATION_RECEIPT.json"]
    for name in driver_names+["prepare_inputs_once.py","prepare_protocol_once.py"]:
        ast.parse(read(ROOT/name),filename=name)
    drivers=[pin(ROOT/n) for n in driver_names]
    preparation=[pin(ROOT/n) for n in prep_names]+references
    retained=[pin(q) for sub in ("retained_argmax","retained_head") for q in sorted((ROOT/sub).rglob("*")) if q.is_file()]
    need(len(retained)==15,"exact15 retained source/receipt/ELF files")
    head=next(x for x in retained if x["path"]=="retained_head/saved_head_seq48.so")
    argmax=next(x for x in retained if x["path"]=="retained_argmax/kernel/f64_first_legal_argmax.so")
    need(head["sha256"]=="a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d" and
         argmax["sha256"]=="d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24","unchanged qualified kernels")
    p={"schema":"hepta.quantized13452.native-policy-transfer.protocol.v1","execution_key":KEY,
       "preparation_root":str(ROOT),"execution_root":str(RUN),"durable_claim_root":str(CLAIM),
       "driver_files":drivers,"preparation_sources":preparation,"retained_files":retained,
       "data_binding":pin(ROOT/"DATA_BINDING_RESULT.json"),"input_files":binding["input_files"],
       "original_sources":binding["source_reads"],"host_files":host,"kernels":{"head":head,"argmax":argmax},
       "batches":binding["batches"],"expected_actions":binding["expected_actions"],
       "expected_scores":binding["expected_scores"],"expected_masks":binding["expected_masks"],
       "candidate_model_sha256":binding["model_sha256"],
       "candidate_head196_raw_sha256":binding["candidate_head196_raw_sha256"],
       "hidden_raw_sha256":binding["hidden_raw_sha256"],"masks_bool_raw_sha256":binding["masks_bool_raw_sha256"],
       "original_body_canonical_sha256":binding["original_body_canonical_sha256"],
       "original_quantized_candidate_commit":"87928fb77bf39317b7ffb37c2059b89ae47bed71",
       "original_argmax_qualified_commit":"3379a78a6eb33d08539ad770fac4e6da59d40e81",
       "original_quantized_archive_Library_file_id":"libfile_fde3_f-e4f406a3b67c81918843ef5a7273e634_8da960a3c0b48191a74898256d846263",
       "original_R3_archive_Library_file_id":"libfile_fde3_f-efbdaddf1cb88191bb53414202691420_8da960a3c0b48191a74898256d846263",
       "saved_states":13452,"saved_worlds":33,"original_value_documents":33,"inherited_world_law_evaluations":66,
       "native_count":14,"native_head_count":7,"native_argmax_count":7,"native_rows_per_role":13452,
       "head_export":"hia_saved_head_seq48_v1","argmax_export":"hia_f64_first_legal_argmax_v1",
       "native_C_signature":"uint32(pointer,uint64,pointer,uint64)",
       "head_parameter_ABI":"147 existing F32 bit words zero-extended to uint64, decoded and widened exactly",
       "head_accumulation":"48 separate sequential F64 multiplies and adds from +0, then separate bias add",
       "head_native_row_cap":2048,"argmax_native_row_cap":4096,"batch_sizes":[2048]*6+[1164],
       "tie_policy":"numeric maximum among legal actions, earliest legal index; -0 and +0 compare equal",
       "target_ELF_load_count":2,"process_global_fenv_handle_count":1,
       "glibc_fegetenv_calls":42,"glibc_fesetenv_calls":14,
       "launcher_prctl_parent_death_guard_calls":1,
       "fenv_qualification_scope":"MXCSR equality before/after/restore; retain raw32B without asserting whole-fenv equality",
       "source_defined_F64_mul_add_ops":3914532,"source_defined_F32_widen_ops":1977444,
       "operation_counts_are_not_hardware_trace":True,
       "same_non_Q_literals":True,"same_Belief49_F64_words":True,
       "fixed_terminal_words_copied_and_checked":40356,"fixed_saved_law_output_F64_words_bound":591888,
       "expected_action_bytes":13452,"original_scores_are_diagnostics_not_native_head_reference":True,
       "numeric_error_bound_evaluations":0,"host_argmax_calls":0,"head_reference_calls":0,
       "native_policy_mismatch_behavior":"complete the unchanged7 batches and report all mismatches; no new candidate/rows",
       "native_refusal_or_memory_violation_behavior":"stop at original attempt, preserve receipts; no retry",
       "value_transfer_acceptance":"all13452 native actions exactly equal original saved policy under identical H/masks/fixed outputs/world/DAG/laws, and launcher resource/custody gates pass",
       "value_transfer_does_not_require_all_score_bit_identity":True,
       "original_DP_results_reused_only_after_complete_action_identity":True,
       "CPU_hard_seconds_per_worker":30,"CPU_complete_worker_pass_seconds":30,
       "CPU_watchdog":"nominal50ms PPID/PID-start tracking; sampled threshold30s; completed wait4 and worker CPU each <=30",
       "wall_seconds":45,"outer_seconds":55,"termination_collection_seconds":5,
       "AS_bytes_per_worker":512<<20,"FSIZE_bytes_per_file":8<<20,
       "launcher_own_CPU_hard_seconds":10,"launcher_AS_bytes":256<<20,
       "cpu":8,"nice":15,"minimum_output_free_bytes":32<<20,"minimum_durable_free_bytes":1<<20,
       "maximum_observed_live_tree_members":1,"maximum_distinct_worker_identities":1,
       "additional_child_processes_permitted":0,"memory_peak_scope":"process maxima and sampled RSS, no cgroup claim",
       "preparation_library_retention_required_before_fork":True,
       "preparation_event":"one completed exact serialization, CPU1.14737209s/wall1.4354060449986719s; no forward/native",
       "parameter_roundings":0,"new_candidates":0,"assembly_calls":0,"emit_calls":0,"compile_calls":0,"link_calls":0,
       "kernel_generation_calls":0,"H_body_capture_calls":0,"Actor_calls":0,"DP_calls":0,
       "optimizer_calls":0,"training_steps":0,"weight_patch_calls":0,"owner_publications":0,"MCP_calls":0,
       "old_24_cases_repeated":0,"old_27_cases_repeated":0,"old_59_cases_repeated":0,"old_684_builds_repeated":0,
       "original_36364_constraints_repeated":0,"original_8202_group_partition_repeated":0,
       "fresh_or_OOS_inputs_read":0,"candidate_adaptation_after_Fresh":False,
       "complete_current_platform_body_forward_qualified_by_this_gate":False,
       "actual_typed_weight_patch_qualified_by_this_gate":False,"owner_MCP_publication_qualified_by_this_gate":False,
       "global_NDU_objective_optimized":False,"NDU_quality_admission":False,"production_admission":False,
       "failure_policy":"unique persistent key; unknown/timeout/process loss permits read-only reconciliation only, not restart"}
    raw=canonical(p);need(len(raw)<=131072,"launcher protocol read cap")
    write(ROOT/"PROTOCOL_FROZEN.json",raw)
    request={"execution_key":KEY,"protocol_sha256":sha(raw),
             "argv":[host["timeout"]["path"],"--signal=KILL","55s",host["python"]["path"],"-I","-S",
                     str(ROOT/"launch_transfer_once.py"),str(ROOT/"PROTOCOL_FROZEN.json"),sha(raw),str(RUN)],
             "execute_only_after_final_root_review":True,"repeat_after_unknown":False}
    write(ROOT/"REQUEST_FROZEN.json",canonical(request))
    need(not RUN.exists() and not CLAIM.exists(),"source freeze did not claim execution")
    ready={"status":"SOURCE_AND_INPUTS_FROZEN_NATIVE_NOT_EXECUTED","execution_key":KEY,
           "protocol":pin(ROOT/"PROTOCOL_FROZEN.json"),"request":pin(ROOT/"REQUEST_FROZEN.json"),
           "driver_files":drivers,"preparation_sources":preparation,"retained_file_count":len(retained),
           "input_file_count":118,"input_bytes":9217387,"native_calls_executed":0,"build_calls_executed":0,
           "scientific_key_claimed":False,"request_root_review_required":True,"Library_retention_required_before_execution":True,
           "source_freeze_CPU_seconds":time.process_time()-CPU,"source_freeze_wall_seconds":time.monotonic()-START}
    write(ROOT/"READY_FOR_ROOT_REVIEW.json",canonical(ready))
    signal.alarm(0)
    print(json.dumps(ready,sort_keys=True),flush=True)
if __name__=="__main__":main()


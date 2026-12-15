"""One fixed66-call label verification. No training, model, solver or host reference value DP.
Run only under a separately frozen existing HeptaCompute owner with hard120s reap.
Executor/provider/path identities are supplied by the actual reviewed binding.
"""
from pathlib import Path
import argparse, hashlib, json, os, resource, signal, stat, struct
import sys, time, traceback

HERE=Path(__file__).resolve().parent
PYTHON_FILES={"common.py","inputs.py","view.py","api.py","contract.py","world.py","program.py","encode.py","certificates.py","authority.py","cohort.py","native_calls.py","run_native.py"}
LIMITS={"cpu_cores":1,"memory_bytes":1073741824,"CPU_seconds":60,
        "scientific_acceptance_seconds":90,"finalization_alarm_seconds":105,
        "external_hard_wall_seconds":120}

def must(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def valid_sha(s):
    return type(s) is str and len(s)==64 and set(s)<=set("0123456789abcdef")
def decode_control(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            must(k not in d,"duplicate control key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite control JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def stable(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def read_control(path,expected_sha,limit):
    p=Path(path);must(p.is_absolute() and valid_sha(expected_sha),"control path/hash")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        must(stat.S_ISREG(a.st_mode) and 0<a.st_size<=limit,"bounded regular control file")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(limit+1)
        must(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),"control file changed")
        must(len(raw)==a.st_size and sha(raw)==expected_sha,"control identity")
        return raw
    finally:os.close(fd)
def verify_sources(external_sha):
    seal_raw=read_control(HERE/"SOURCE_SEAL.json",external_sha,1024*1024)
    seal=decode_control(seal_raw)
    must(seal["schema"]=="q32-fixed-label66-source-seal-v1","source seal schema")
    files=seal["files"]
    must(type(files) is dict and 6<=len(files)<=32,"source extent")
    must({p.name for p in HERE.iterdir()}==set(files)|{"SOURCE_SEAL.json"},
         "source directory contains exactly the sealed flat files")
    raw_by_name={}
    for name,rr in files.items():
        must(type(name) is str and Path(name).name==name and name not in (".",".."),
             "flat source role")
        must(set(rr)=={"bytes","sha256"} and type(rr["bytes"]) is int
             and 0<rr["bytes"]<=1024*1024,"source identity schema")
        raw=read_control(HERE/name,rr["sha256"],1024*1024)
        must(len(raw)==rr["bytes"],"source exact bytes");raw_by_name[name]=raw
    must({n for n in files if n.endswith(".py")}==PYTHON_FILES,"exact sealed Python modules")
    return seal,raw_by_name,len(files)+1
def hash_executable(path,expected):
    p=Path(path)
    must(p.is_absolute() and p.resolve()==Path(sys.executable).resolve(),
         "actual Python executable path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        must(stat.S_ISREG(a.st_mode) and 0<a.st_size<=64*1024*1024,
             "bounded executable")
        h=hashlib.sha256();size=0
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                b=f.read(1024*1024)
                if not b:break
                h.update(b);size+=len(b)
        must(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),
             "executable unchanged")
        must(valid_sha(expected) and h.hexdigest()==expected and size==a.st_size,
             "actual executable SHA")
        return {"bytes":size,"sha256":h.hexdigest()}
    finally:os.close(fd)
def inside(a,b):return a==b or b in a.parents
def bound_paths(binding):
    names=("private_zip","public_root","out_dir","python_executable","native_image")
    pp={n:Path(binding[n]) for n in names}
    must(all(p.is_absolute() and ".." not in p.parts for p in pp.values()),
         "absolute binding paths")
    out=pp["out_dir"];public=pp["public_root"]
    must(out.name=="q32_fixed_label66_attempt_v1"
         and out.parent.resolve()==out.parent
         and stat.S_ISDIR(out.parent.lstat().st_mode),"fixed independent output parent")
    must(public.resolve()==public and stat.S_ISDIR(public.lstat().st_mode),
         "real public root")
    must(not inside(out,public) and not inside(public,out)
         and not inside(out,HERE) and not inside(HERE,out),"disjoint immutable inputs/output")
    for p in (pp["private_zip"],pp["python_executable"],pp["native_image"]):
        must(not inside(p,out),"input must be outside new output")
    return pp
def alarm_handler(_signum,_frame):raise TimeoutError("finalization alarm")
def make_parser():
    p=argparse.ArgumentParser()
    p.add_argument("--binding",required=True)
    p.add_argument("--binding-sha256",required=True)
    p.add_argument("--source-seal-sha256",required=True)
    return p

def main():
    started=time.monotonic();cpu_started=time.process_time()
    phase="bootstrap";claimed=False;complete_written=False
    output=None;reader=None;out=None;c=None;native=None;metadata={}
    def elapsed():return time.monotonic()-started
    def check():
        if elapsed()>90:raise TimeoutError("scientific acceptance deadline")
    try:
        args=make_parser().parse_args()
        must(sys.platform=="linux" and sys.implementation.name=="cpython" and
             sys.version_info[:3]==(3,13,18) and os.uname().machine=="x86_64" and
             sys.byteorder=="little" and struct.calcsize("P")==8,
             "observed Colab Linux x86_64 CPython3.13.18 borrowed-byte ABI")
        must(sys.float_info.radix==2 and sys.float_info.mant_dig==53 and
             sys.float_info.max_exp==1024 and struct.calcsize("d")==8,
             "original binary64 JSON scalar decoding")
        os.umask(0o077);sys.dont_write_bytecode=True
        resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
        resource.setrlimit(resource.RLIMIT_CPU,(60,60))
        resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        signal.signal(signal.SIGALRM,alarm_handler)
        signal.setitimer(signal.ITIMER_REAL,max(.001,105-elapsed()))
        binding_raw=read_control(Path(args.binding),args.binding_sha256,65536)
        binding=decode_control(binding_raw)
        must(binding["schema"]=="q32-fixed-label66-binding-v1" and
             binding["source_seal_sha256"]==args.source_seal_sha256,
             "external binding schema/source seal")
        seal,files,source_reads=verify_sources(args.source_seal_sha256)
        protocol_raw=files["PROTOCOL_FROZEN.json"]
        must(sha(protocol_raw)==binding["protocol_sha256"],"protocol identity")
        protocol=decode_control(protocol_raw)
        must(protocol["status"]=="FROZEN_SOURCE_NO_EXECUTION" and
             protocol["limits"]==LIMITS,"frozen execution budget")
        must(not {"common","api","contract","reference","cases"}.intersection(sys.modules),
             "no module shadowing before frozen import")
        sys.path.insert(0,str(HERE))
        from common import (need,parse,record,encoded,durable_bytes,syncdir,regular_bytes,
             fresh_counts,bump,ZERO_CALLS,WORLDS,Output)
        from inputs import SelectedInputs
        from program import Program
        from cohort import prepare
        from authority import verify_authority,IMAGE,ENTRY
        from native_calls import RecordingNative,execute
        c=fresh_counts();c["source_reads"]=source_reads
        must(protocol["world_order"]==list(WORLDS),"frozen world order")
        controls=protocol["control_identities"]
        must(set(protocol["source_identities"])==PYTHON_FILES,"protocol exact module owner")
        for name in PYTHON_FILES:
            must(record(files[name])==protocol["source_identities"][name],"module crosslink")
        for name in ("ORIGINAL_INPUT_MANIFEST.json","INPUT_SELECTION.json"):
            must(record(files[name])==controls[name],"fixed data control identity")
        manifest=parse(files["ORIGINAL_INPUT_MANIFEST.json"])
        selection=parse(files["INPUT_SELECTION.json"])
        must(selection["original_manifest"]==controls["ORIGINAL_INPUT_MANIFEST.json"]
             ==binding["original_manifest"],"original input manifest owner")
        for kind in ("witness","plan"):
            must(binding["label_program"][kind]["identity"]==
                 protocol["existing_label_program"][kind],"fixed actual label artifact identity")
        pp=bound_paths(binding);out=pp["out_dir"]
        must(not inside(Path(args.binding).resolve(),out),"binding outside output")
        for path in [*(z["path"] for z in binding["label_program"].values()),
                     *binding["kernel_authority_paths"].values()]:
            p=Path(path)
            must(p.is_absolute() and ".." not in p.parts and not inside(p,out),
                 "original authority/program paths outside output")
        owner=binding["execution_owner"];rid=owner["runtime_identity"]
        must(owner["provider"] in ("colab","kaggle","rog","local") and
             type(owner["context_label"]) is str and 0<len(owner["context_label"])<=256,
             "explicit actual executor, no implied local or Colab")
        must(rid["kind"] in ("heptacompute_image_digest","root_observed_runtime_manifest")
             and valid_sha(rid["sha256"]),"typed actual runtime identity")
        cpu=binding["cpu_id"]
        must(type(cpu) is int and cpu in os.sched_getaffinity(0),"approved available CPU")
        os.sched_setaffinity(0,{cpu})
        must(os.sched_getaffinity(0)=={cpu},"one actual CPU")
        must(str(pp["python_executable"])==protocol["runtime"]["python_executable_path"],
             "frozen observed Colab executable path")
        exe=hash_executable(pp["python_executable"],binding["python_executable_sha256"])
        must(exe==protocol["runtime"]["python_executable_identity"],
             "frozen observed CPython3.13.18 ELF identity")
        metadata={"binding":record(binding_raw),"source_seal_sha256":args.source_seal_sha256,
          "protocol":record(protocol_raw),"actual_executable":exe,
          "execution_owner":owner,"source_control_reads":source_reads,
          "actual_runtime":{"implementation":sys.implementation.name,
            "python":list(sys.version_info[:3]),"os_uname":list(os.uname()),
            "cpu_affinity":sorted(os.sched_getaffinity(0)),
            "RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),
            "RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU))},
          "runtime_scope":"new integer ABI and stdlib Fraction execution profile;"
                          "original NUMERIC_PROFILE is data provenance only, no original-H identity",
          "original_166_payload_reads_exclude_authority_program_executable_image_source_IO":True}
        check();phase="exclusive_output_claim"
        out.mkdir(mode=0o700,exist_ok=False);claimed=True
        syncdir(out.parent);syncdir(out)
        attempt_identity=durable_bytes(out/"ATTEMPT.json",encoded({
          "schema":"q32-fixed-label66-attempt-v1","intent_id":protocol["intent_id"],
          "binding":metadata["binding"],"source_seal_sha256":args.source_seal_sha256,
          "protocol":metadata["protocol"],"pid":os.getpid(),"output_claim_exclusive":True,
          "automatic_retry":False,"production":False,"parameter_operation":False}))
        output=Output(out/"evidence",c)
        output.save("STARTED.json",{"schema":"q32-fixed-label66-started-v1",
           "metadata":metadata,"limits":LIMITS,"external_owner_hard120_required":True,
           "scope":"original64 A plus2 fixed legal-mask label graphs; no NN weight realization"})
        phase="existing_authority_and_label_program"
        authority=verify_authority(binding["kernel_authority_paths"],c)
        program=Program(binding,manifest,c)
        output.save("AUTHORITY.json",authority)
        phase="full_source_cohort_preparation"
        reader=SelectedInputs(pp["private_zip"],pp["public_root"],manifest,selection,c,check)
        prepared,source_proof,source_ref=prepare(reader,program,selection,output,c,check)
        input_receipt=reader.finish();reader.close();reader=None
        phase="pre_native_complete_input_gate"
        expected={"worlds_started":32,"worlds_completed":32,"states_loaded":15066,
          "data_file_reads_started":166,"data_file_reads_completed":166,
          "public_data_reads_started":38,"public_data_reads_completed":38,
          "private_member_reads_started":128,"private_member_reads_completed":128,
          "data_payload_bytes_completed":41092689,
          "private_zip_hash_passes_started":1,"private_zip_hash_passes_completed":1,
          "private_zip_bytes_hashed":26181794,"private_central_directory_entries":192,
          "selected_private_CRC_completed":128,"JSON_decodes_started":166,
          "JSON_decodes_completed":166,"first_tie_rows":15066,"legal_mask_rows":15066,
          "consumed_view_rows":15066,"law_state_rows_started":30132,
          "law_state_rows_completed":30132,"baseline_value_residual_rows":30132,
          "baseline_flow_residual_rows":30132,"retained_value_delta_rows":30132,
          "retained_baseline_states":30132,"packet_encodes":128,
          "unchanged_label_aliases":62,"candidate_label_checks":15066,
          "program_metadata_reads":2,"kernel_authority_reads":2}
        must(all(c[k]==v for k,v in expected.items()),"complete input preparation counters")
        must(c["native_call_intents"]==c["native_call_returns"]==0,"zero early native")
        output.save("PRE_NATIVE_INPUT_COMPLETE.json",{
           "schema":"q32-fixed-label66-all-inputs-complete-v1","input_receipt":input_receipt,
           "fixed_program":program.identity,"source_antichain_proof":source_ref,
           "counts":dict(c),"all_original_rows_validated_before_image_load":True})
        phase="original_image_copy_and_load"
        bump(c,"image_hash_passes_started")
        image_raw=regular_bytes(pp["native_image"],IMAGE,65536)
        bump(c,"image_bytes_hashed",len(image_raw));bump(c,"image_hash_passes_completed")
        must(image_raw[:6]==b"\x7fELF\x02\x01" and
             struct.unpack_from("<H",image_raw,18)[0]==62,"frozen ELF64 LSB x86_64")
        image_copy=output.raw("private/q32_branch_dag.so",image_raw)
        bump(c,"image_hash_passes_started")
        native=RecordingNative(output.root/"private",
            {"native_image_sha256":IMAGE["sha256"],"entry":ENTRY})
        bump(c,"image_bytes_hashed",len(image_raw));bump(c,"image_hash_passes_completed")
        check();phase="fixed66_native_calls"
        private_result,summary=execute(prepared,native,output,c,check,source_proof)
        phase="complete_numeric_counter_gate"
        must(native.attempted_calls==native.returned_calls==66 and
          c["native_call_intents"]==c["native_call_returns"]==66 and
          c["A_calls"]==64 and c["changed_label_calls"]==2 and
          c["native_output_decodes"]==66 and c["all_state_A_containment_checks"]==30132 and
          c["local_changed_integer_checks"]==2 and c["root_candidate_scalar_derivations"]==2,
          "exact native and certificate counters")
        changed_states=sum(len(p["values"]) for p in prepared if p["changed"])
        must(c["native_output_states"]==30132+changed_states and
          c["changed_label_states"]==c["changed_state_interval_rows"]==
          c["all_state_integer_comparisons"]==changed_states,"all returned states covered")
        must(all(c[k]==0 for k in ZERO_CALLS),"forbidden operation counters")
        bump(c,"image_hash_passes_started")
        must(regular_bytes(output.root/"private/q32_branch_dag.so",IMAGE,65536)==image_raw,
             "loaded immutable image retained after all calls")
        bump(c,"image_bytes_hashed",len(image_raw));bump(c,"image_hash_passes_completed")
        must(c["image_hash_passes_started"]==c["image_hash_passes_completed"]==3 and
             c["image_bytes_hashed"]==3*IMAGE["bytes"],"three explicit image verification passes")
        check();accepted_at=elapsed();scientific_counts=dict(c)
        scientific_cpu=time.process_time()-cpu_started
        phase="finalization"
        private_id=output.save("private/ROOT_COMPARISON.json",private_result)
        result={"schema":"q32-fixed-label66-result-v1",
          "status":"COMPLETE_FIXED_LABEL_NUMERIC_VALIDATION_NO_WEIGHT_ADOPTION",
          "metadata":metadata,"kernel_authority":authority,"input_receipt":input_receipt,
          "program":program.identity,"source_antichain_proof":source_ref,
          "private_root_comparison":private_id,"summary":summary,
          "image_copy":image_copy,"native_binding":{"entry":ENTRY,"image":IMAGE},
          "science_acceptance_elapsed_seconds":accepted_at,
          "science_acceptance_CPU_seconds":scientific_cpu,
          "counts_at_scientific_acceptance":scientific_counts,
          "counter_definitions":{"native_call_intents":"durable intent upper bound before FFI",
            "native_call_returns":"wrapper actual returns; full uint64 retained",
            "packet_encodes":"64 A plus64 label packets, including62 exact aliases",
            "JSON_decodes_started":"original166 data payloads only; nine successful control/program/authority JSON parses separate",
            "new_host_value_DP_calls":"independent host exact or rounded value DP; excludes66 native calls",
            "private_zip_bytes_hashed":"one whole26MB pass, separate from166 logical payload reads",
            "image_hash_passes_started":"original input, existing API load, retained copied image"},
          "certificate_scope":{"A":"all retained exact V contained by row-residual plus kernel bounds",
            "changed_labels":"no complete exact V; universal floor/reward/rounding bound plus source root scalar",
            "unchanged62":"same original P/b/policy/mapping and identical packet, no repeated native call",
            "integer_monotonicity":"separate from original-value intervals and strict root gain",
            "law":"each original normalized point law fixed over entire trajectory",
            "raw_law_value_robust_true_law_CVaR_or_generalization":False},
          "target_is_fixed_labels_not_Q147_weight_candidate":True,
          "new_fullforward_Haudit_training_or_weight_edit":False,
          "previously_exposed32_worlds_are_fresh_holdout":False,
          "full_pipeline_or_objective_planner_is_HIA":False,"production":False}
        result_id=output.save("RESULTS.json",result)
        manifest_id=output.save("MANIFEST.json",{
          "schema":"q32-fixed-label66-output-manifest-v1","files":dict(output.files),
          "ATTEMPT":attempt_identity,"private_payloads_must_not_be_publicly_published":True,
          "scope":"prior completed files, excludes this MANIFEST and COMPLETE"})
        must(elapsed()<=105,"COMPLETE admission before finalization alarm")
        complete={"schema":"q32-fixed-label66-complete-v1","status":result["status"],
          "RESULTS":result_id,"MANIFEST":manifest_id,"ATTEMPT":attempt_identity,
          "source_seal_sha256":args.source_seal_sha256,"binding":metadata["binding"],
          "science_acceptance_elapsed_seconds":accepted_at,
          "COMPLETE_write_admission_elapsed_seconds":elapsed(),
          "fsync_by_scientific90s_claim":False,
          "internal_alarm105s_external_hard120s":True,
          "external_owner_zero_exit_and_deadline_receipt_required":True,
          "all_required_payload_files_durable_before_COMPLETE":True,
          "counts_before_COMPLETE":dict(c),"production":False}
        complete_id=output.save("COMPLETE.json",complete)
        complete_written=True;signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({"status":result["status"],"COMPLETE":complete_id,
          "native_calls_returned":native.returned_calls,"elapsed_seconds":elapsed(),
          "CPU_seconds":time.process_time()-cpu_started,
          "science_acceptance_elapsed_seconds":accepted_at}),flush=True)
        return 0
    except BaseException as exc:
        signal.setitimer(signal.ITIMER_REAL,0)
        failure={"schema":"q32-fixed-label66-failure-v1","status":"INCOMPLETE",
          "phase":phase,"error_type":type(exc).__name__,"elapsed_seconds":elapsed(),
          "CPU_seconds":time.process_time()-cpu_started,"output_claim_created":claimed,
          "COMPLETE_write_finished":complete_written,"counts":None if c is None else dict(c),
          "native_wrapper_attempted":0 if native is None else native.attempted_calls,
          "native_wrapper_returned":0 if native is None else native.returned_calls,
          "last_full_uint64_status":None if native is None or native.last is None
                                    else str(native.last["status"]),
          "automatic_retry":False,"incomplete_does_not_mean_infeasible_or_safe":True,
          "durable_progress_only_lower_bound_on_interrupted_work":True,
          "early_failure_or_disk_refusal_may_prevent_failure_receipt":True}
        if not complete_written:
            if output is not None:
                failure["completed_payload_identities"]=dict(output.files)
                try:output.save("FAILURE.json",failure)
                except BaseException:pass
                try:output.save("private/FAILURE_DETAILS.json",{
                  "phase":phase,"error_type":type(exc).__name__,"message":str(exc)[:8192],
                  "traceback":traceback.format_exc()[-32768:]})
                except BaseException:pass
            elif claimed:
                try:durable_bytes(out/"FAILURE_EARLY.json",encoded(failure))
                except BaseException:pass
        try:print(json.dumps({"status":"INCOMPLETE","phase":phase,
            "error_type":type(exc).__name__,"claim_created":claimed,
            "COMPLETE_write_finished":complete_written,
            "native_wrapper_attempted":failure["native_wrapper_attempted"],
            "native_wrapper_returned":failure["native_wrapper_returned"],
            "automatic_retry":False}),flush=True)
        except BaseException:pass
        return 1
    finally:
        if reader is not None:
            try:reader.close()
            except BaseException:pass

if __name__=="__main__":
    raise SystemExit(main())

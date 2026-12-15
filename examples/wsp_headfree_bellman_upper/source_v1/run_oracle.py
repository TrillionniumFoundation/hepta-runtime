"""One64-law exact evaluator upper bound; no model/weights/native or parameter optimization.
Existing HeptaCompute owner provides the independent hard120s process deadline.
"""
from pathlib import Path
import argparse, hashlib, json, os, resource, signal, stat, struct
import sys, time, traceback

HERE=Path(__file__).resolve().parent
PYTHON_FILES={"audit_common.py","audit_view.py","oracle_inputs.py","fixed_label.py","oracle_common.py","oracle_world.py","oracle_dp.py","oracle_cohort.py","run_oracle.py"}
LIMITS={"cpu_cores":1,"memory_bytes":1073741824,"CPU_seconds":60,
        "scientific_acceptance_seconds":80,"finalization_alarm_seconds":90,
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
    must(seal["schema"]=="headfree-oracle64-source-seal-v1","source seal schema")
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
    must({n for n in files if n.endswith(".py")}==PYTHON_FILES,"exact frozen Python modules")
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
    names=("private_zip","public_root","out_dir","python_executable")
    pp={n:Path(binding[n]) for n in names}
    must(all(p.is_absolute() and ".." not in p.parts for p in pp.values()),
         "absolute binding paths")
    out=pp["out_dir"];public=pp["public_root"]
    must(out.name=="headfree_oracle64_attempt_v1"
         and out.parent.resolve()==out.parent
         and stat.S_ISDIR(out.parent.lstat().st_mode),"fixed independent output parent")
    must(public.resolve()==public and stat.S_ISDIR(public.lstat().st_mode),
         "real public root")
    must(not inside(out,public) and not inside(public,out)
         and not inside(out,HERE) and not inside(HERE,out),"disjoint immutable inputs/output")
    for p in (pp["private_zip"],pp["python_executable"]):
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
    output=None;reader=None;out=None;c=None;metadata={}
    def elapsed():return time.monotonic()-started
    def check():
        if elapsed()>80:raise TimeoutError("scientific acceptance deadline80s")
    try:
        args=make_parser().parse_args()
        must(sys.platform=="linux" and sys.implementation.name=="cpython" and
             sys.version_info[:3] in ((3,12,16),(3,13,18)),"one of the two observed approved Linux CPython profiles")
        must(sys.float_info.radix==2 and sys.float_info.mant_dig==53 and
             sys.float_info.max_exp==1024 and struct.calcsize("d")==8,
             "stored binary64 scalar roundtrip")
        os.umask(0o077);sys.dont_write_bytecode=True
        resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
        resource.setrlimit(resource.RLIMIT_CPU,(60,60))
        resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        signal.signal(signal.SIGALRM,alarm_handler)
        signal.setitimer(signal.ITIMER_REAL,max(.001,90-elapsed()))
        args_binding=Path(args.binding)
        binding_raw=read_control(args_binding,args.binding_sha256,65536)
        binding=decode_control(binding_raw)
        must(binding["schema"]=="headfree-oracle64-binding-v1" and
             binding["source_seal_sha256"]==args.source_seal_sha256,
             "external binding/schema/source")
        seal,files,source_reads=verify_sources(args.source_seal_sha256)
        protocol_raw=files["PROTOCOL_FROZEN.json"]
        must(sha(protocol_raw)==binding["protocol_sha256"],"frozen protocol")
        protocol=decode_control(protocol_raw)
        must(protocol["status"]=="FROZEN_SOURCE_NO_EXECUTION" and
             protocol["limits"]==LIMITS,"frozen64 DP budget")
        must(not {"audit_common","audit_view","oracle_common","oracle_inputs","oracle_dp",
                  "oracle_world","fixed_label","oracle_cohort"}.intersection(sys.modules),
             "no previously imported competing modules")
        sys.path.insert(0,str(HERE))
        from oracle_common import (need,parse,record,encoded,durable_bytes,syncdir,
              fresh_counts,ZERO_CALLS,WORLDS,Output)
        from oracle_inputs import SelectedInputs
        from fixed_label import Program
        from oracle_cohort import run
        c=fresh_counts();c["source_reads"]=source_reads
        controls=protocol["control_identities"]
        must(protocol["world_order"]==list(WORLDS) and
             set(protocol["source_identities"])==PYTHON_FILES,"world/source owners")
        for name in PYTHON_FILES:
            must(record(files[name])==protocol["source_identities"][name],"frozen source crosslink")
        for name in ("ORIGINAL_INPUT_MANIFEST.json","INPUT_SELECTION.json"):
            must(record(files[name])==controls[name],"fixed input metadata")
        manifest=parse(files["ORIGINAL_INPUT_MANIFEST.json"])
        selection=parse(files["INPUT_SELECTION.json"])
        must(selection["original_manifest"]==controls["ORIGINAL_INPUT_MANIFEST.json"]==
             binding["original_manifest"],"original manifest owner")
        for kind in ("witness","plan"):
            must(binding["label_program"][kind]["identity"]==
                 protocol["existing_label_reference"][kind],"existing label identities")
        pp=bound_paths(binding);out=pp["out_dir"]
        must(not inside(args_binding.resolve(),out),"binding external to output")
        for z in binding["label_program"].values():
            p=Path(z["path"])
            must(p.is_absolute() and ".." not in p.parts and not inside(p,out),
                 "original label metadata outside output")
        owner=binding["execution_owner"];rid=owner["runtime_identity"]
        must(owner["provider"] in ("colab","kaggle","rog","local") and
             type(owner["context_label"]) is str and 0<len(owner["context_label"])<=256,
             "actual explicit executor")
        must(rid["kind"] in ("heptacompute_image_digest","root_observed_runtime_manifest") and
             valid_sha(rid["sha256"]),"typed runtime provenance")
        cpu=binding["cpu_id"]
        must(type(cpu) is int and cpu in os.sched_getaffinity(0),"bound CPU available")
        os.sched_setaffinity(0,{cpu});must(os.sched_getaffinity(0)=={cpu},"one CPU")
        profile=protocol["runtime"]["profiles"].get(binding["runtime_profile"])
        must(type(profile) is dict and tuple(profile["python_version"])==sys.version_info[:3]
             and profile["provider"]==owner["provider"],"one frozen actual runtime profile")
        path_rule=profile["executable_path_rule"]
        if path_rule["kind"]=="exact":
            must(str(pp["python_executable"])==path_rule["path"],"frozen executable path")
        else:
            must(path_rule["kind"]=="binding_absolute_path_with_exact_ELF",
                 "explicit path rule")
        exe=hash_executable(pp["python_executable"],binding["python_executable_sha256"])
        must(exe==profile["python_executable_identity"],"selected frozen executable bytes/SHA")
        metadata={"binding":record(binding_raw),"source_seal_sha256":args.source_seal_sha256,
          "protocol":record(protocol_raw),"actual_executable":exe,"execution_owner":owner,
          "runtime_profile":binding["runtime_profile"],"selected_profile_contract":profile,
          "source_control_reads":source_reads,"actual_runtime":{
            "python":list(sys.version_info[:3]),"os_uname":list(os.uname()),
            "cpu_affinity":sorted(os.sched_getaffinity(0)),
            "RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),
            "RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU))},
          "numeric_scope":"new stdlib exact Fraction evaluator; no BLAS/model/H identity claim",
          "planned_original_payload_JSON_parses":134,"separate_control_and_label_JSON_parses_on_success":7,
          "cached_A_authority":"two retained VALUES action vectors match original actual full-forward public hash;"
                               "FORWARD scores and first-tie are not independently replayed"}
        check();phase="exclusive_output_claim"
        out.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(out.parent);syncdir(out)
        attempt_ref=durable_bytes(out/"ATTEMPT.json",encoded({
          "schema":"headfree-oracle64-attempt-v1","intent_id":protocol["intent_id"],
          "binding":metadata["binding"],"protocol":metadata["protocol"],
          "source_seal_sha256":args.source_seal_sha256,"pid":os.getpid(),
          "exclusive_claim":True,"automatic_retry":False,"model_or_weight_effect":False}))
        output=Output(out/"evidence",c)
        output.save("STARTED.json",{"schema":"headfree-oracle64-started-v1","metadata":metadata,
           "limits":LIMITS,"DP_oracle_calls_planned":64,"root_review_does_not_mean_run_completed":True})
        phase="original_metadata_and_archive"
        program=Program(binding,manifest,c)
        reader=SelectedInputs(pp["private_zip"],pp["public_root"],manifest,selection,c,check)
        phase="fixed64_oracle_DPs_and_certificates"
        result_data=run(reader,program,selection,output,c,check)
        phase="complete_input_and_counter_gate"
        input_receipt=reader.finish();reader.close();reader=None
        expected={"worlds_started":32,"worlds_completed":32,"states_loaded":15066,
          "data_file_reads_started":134,"data_file_reads_completed":134,
          "public_data_reads_started":38,"public_data_reads_completed":38,
          "private_member_reads_started":96,"private_member_reads_completed":96,
          "data_payload_bytes_completed":32227834,
          "private_zip_hash_passes_started":1,"private_zip_hash_passes_completed":1,
          "private_zip_bytes_hashed":26181794,"private_central_directory_entries":192,
          "selected_private_CRC_completed":96,"JSON_decodes_started":134,"JSON_decodes_completed":134,
          "legal_mask_rows":15066,"consumed_view_rows":15066,"cached_A_action_rows":30132,
          "law_state_rows_started":30132,"law_state_rows_completed":30132,
          "baseline_value_residual_rows":30132,"baseline_flow_residual_rows":30132,
          "source_edges":32486,"source_legal_actions":113374,"continuation_rows":22978,
          "source_probability_normalizations":32486,"source_fee_products":32486,
          "oracle_DP_call_intents":64,"oracle_DP_calls_returned":64,
          "oracle_DP_state_updates":30132,"oracle_DP_action_evaluations":113374,
          "oracle_DP_edge_products":32486,"oracle_certificate_state_rows":30132,
          "oracle_certificate_action_inequalities":113374,"oracle_certificate_edge_products":32486,
          "oracle_all_state_A_dominance_checks":30132,
          "candidate_label_checks":15066,"fixed_label_advantage_checks":2,"program_metadata_reads":2}
        must(all(c[k]==v for k,v in expected.items()),"full fixed cohort operation counts")
        must(all(c[k]==0 for k in ZERO_CALLS),"no model/native/solver/parameter effects")
        check();accepted_at=elapsed();scientific_counts=dict(c);scientific_cpu=time.process_time()-cpu_started
        phase="finalization"
        result={"schema":"headfree-oracle64-result-v1",
          "status":"COMPLETE_EXACT_RELAXED_UPPER_BOUND_NO_MODEL_CANDIDATE",
          "metadata":metadata,"input_receipt":input_receipt,"result":result_data,
          "counts_at_scientific_acceptance":scientific_counts,
          "science_acceptance_elapsed_seconds":accepted_at,
          "science_acceptance_CPU_seconds":scientific_cpu,
          "bound_scope":"equal64 original roots under each separately fixed normalized law;"
                        "all observation/common-head/parameter/IEEE constraints relaxed",
          "A_lower_assumption":"the common-head edit class contains the original A,"
                               "with its original retained action semantics and weak protection",
          "fixed_label_reference_is_realized_Q147_lower":False,
          "known_law_oracle_actions_allowed_as_deployment_input":False,
          "raw_unrenormalized_law_or_general_NDU_or_future_distribution_bound":False,
          "fresh_holdout_or_new_policy_candidate_claim":False,
          "independent_certificate_check":"nonrecursive substitution of completed oracle vector;"
             "not a second DP, not independent scientific replication",
          "production":False}
        result_ref=output.save("RESULTS.json",result)
        manifest_ref=output.save("MANIFEST.json",{
          "schema":"headfree-oracle64-output-manifest-v1","files":dict(output.files),
          "ATTEMPT":attempt_ref,"private_oracle_values_actions_not_publicly_published":True,
          "scope":"all prior completed payloads; excludes this manifest and COMPLETE"})
        must(elapsed()<=90,"COMPLETE admission before inner90 alarm")
        complete={"schema":"headfree-oracle64-complete-v1","status":result["status"],
          "RESULTS":result_ref,"MANIFEST":manifest_ref,"ATTEMPT":attempt_ref,
          "binding":metadata["binding"],"source_seal_sha256":args.source_seal_sha256,
          "science_acceptance_elapsed_seconds":accepted_at,
          "COMPLETE_write_admission_elapsed_seconds":elapsed(),
          "durable_by_scientific80s_claim":False,"inner90_outer120":True,
          "external_exit_and_deadline_receipt_required":True,
          "counts_before_COMPLETE":dict(c),"production":False}
        complete_ref=output.save("COMPLETE.json",complete);complete_written=True
        signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({"status":result["status"],"COMPLETE":complete_ref,
          "oracle_DP_calls_returned":c["oracle_DP_calls_returned"],
          "elapsed_seconds":elapsed(),"CPU_seconds":time.process_time()-cpu_started}),flush=True)
        return 0
    except BaseException as exc:
        signal.setitimer(signal.ITIMER_REAL,0)
        failure={"schema":"headfree-oracle64-failure-v1","status":"INCOMPLETE",
          "phase":phase,"error_type":type(exc).__name__,"elapsed_seconds":elapsed(),
          "CPU_seconds":time.process_time()-cpu_started,"output_claim_created":claimed,
          "COMPLETE_write_finished":complete_written,"counts":None if c is None else dict(c),
          "automatic_retry":False,"incomplete_is_not_a_full_upper_bound":True,
          "intent_is_possible_work_upper_bound_and_durable_progress_is_only_lower_bound":True,
          "disk_or_early_refusal_may_prevent_FAILURE_file":True}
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
        try:print(json.dumps({"status":"INCOMPLETE","phase":phase,"error_type":type(exc).__name__,
           "claim_created":claimed,"COMPLETE_write_finished":complete_written,
           "oracle_DP_call_intents":0 if c is None else c["oracle_DP_call_intents"],
           "oracle_DP_calls_returned":0 if c is None else c["oracle_DP_calls_returned"],
           "automatic_retry":False}),flush=True)
        except BaseException:pass
        return 1
    finally:
        if reader is not None:
            try:reader.close()
            except BaseException:pass

if __name__=="__main__":
    raise SystemExit(main())

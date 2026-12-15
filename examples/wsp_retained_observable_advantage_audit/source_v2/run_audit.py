"""One fixed retained-observable audit. Source preparation is not execution.

Run once only through the pre-admitted existing bounded local execution owner with an independent
120s kill/reap deadline. This entrypoint creates no subprocess or remote request.
"""
from pathlib import Path
import argparse, hashlib, json, os, resource, signal, stat, struct
import sys, time, traceback

HERE=Path(__file__).resolve().parent
PYTHON_FILES={"audit_common.py","audit_inputs.py","audit_view.py",
              "audit_world.py","audit_registry.py","run_audit.py"}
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
    must(seal["schema"]=="retained-observable-source-seal-v1","source seal schema")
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
    must({n for n in files if n.endswith(".py")}==PYTHON_FILES,"exact six Python modules")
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
    must(out.name=="retained_observable_audit_attempt_v1"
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
    output=None;reader=None;out=None;c=None;metadata={};files={}
    def elapsed():return time.monotonic()-started
    def check():
        if elapsed()>90:raise TimeoutError("scientific acceptance deadline")
    try:
        args=make_parser().parse_args()
        must(sys.platform=="linux" and sys.implementation.name=="cpython"
             and sys.version_info[:2]==(3,12),"existing Linux CPython3.12 required")
        must(sys.float_info.radix==2 and sys.float_info.mant_dig==53
             and sys.float_info.max_exp==1024 and struct.calcsize("d")==8,
             "binary64 scalar decoding")
        os.umask(0o077);sys.dont_write_bytecode=True
        resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
        resource.setrlimit(resource.RLIMIT_CPU,(60,60))
        resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        signal.signal(signal.SIGALRM,alarm_handler)
        signal.setitimer(signal.ITIMER_REAL,max(.001,105-elapsed()))
        binding_raw=read_control(Path(args.binding),args.binding_sha256,65536)
        binding=decode_control(binding_raw)
        must(binding["schema"]=="retained-observable-audit-binding-v1"
             and binding["source_seal_sha256"]==args.source_seal_sha256,
             "external binding schema/source seal")
        seal,files,source_reads=verify_sources(args.source_seal_sha256)
        protocol_raw=files["PROTOCOL_FROZEN.json"]
        must(sha(protocol_raw)==binding["protocol_sha256"],"frozen protocol identity")
        protocol=decode_control(protocol_raw)
        must(protocol["status"]=="FROZEN_SOURCE_NO_EXECUTION"
             and protocol["limits"]==LIMITS,"frozen execution budget")
        sys.path.insert(0,str(HERE))
        from audit_common import (need,parse,record,encoded,durable_bytes,syncdir,
             fresh_counts,bump,ZERO_CALLS,WORLDS,Output,Ledger)
        from audit_inputs import SelectedInputs
        from audit_world import globals_bound,world_audit
        from audit_registry import Registry
        c=fresh_counts();c["source_reads"]=source_reads
        must(protocol["world_order"]==list(WORLDS),"frozen world order")
        controls=protocol["control_identities"]
        must(set(protocol["source_identities"])==PYTHON_FILES,"protocol six-module owner")
        for name in PYTHON_FILES:
            must(record(files[name])==protocol["source_identities"][name],
                 "protocol source identity crosslink")
        for name in ("ORIGINAL_INPUT_MANIFEST.json","INPUT_SELECTION.json",
                     "OBSERVABLE_VIEW_CONTRACT.json"):
            must(record(files[name])==controls[name],"bound control identity")
        manifest=parse(files["ORIGINAL_INPUT_MANIFEST.json"])
        selection=parse(files["INPUT_SELECTION.json"])
        must(selection["original_manifest"]==controls["ORIGINAL_INPUT_MANIFEST.json"],
             "selection original manifest owner")
        pp=bound_paths(binding);out=pp["out_dir"]
        must(not inside(Path(args.binding).resolve(),out),"binding outside output")
        cpu=binding["cpu_id"]
        must(type(cpu) is int and cpu in os.sched_getaffinity(0),"approved available CPU")
        os.sched_setaffinity(0,{cpu})
        must(os.sched_getaffinity(0)=={cpu},"single CPU affinity")
        exe=hash_executable(pp["python_executable"],binding["python_executable_sha256"])
        metadata={"binding":{"bytes":len(binding_raw),"sha256":sha(binding_raw)},
            "source_seal_sha256":args.source_seal_sha256,
            "protocol":{"bytes":len(protocol_raw),"sha256":sha(protocol_raw)},
            "actual_executable":exe,"source_control_reads":source_reads,
            "binding_reads":1,"executable_hash_passes":1,
            "actual_runtime":{"implementation":sys.implementation.name,
                 "python":list(sys.version_info[:3]),"os_uname":list(os.uname()),
                 "cpu_affinity":sorted(os.sched_getaffinity(0)),
                 "RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),
                 "RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU))},
            "runtime_scope":"stdlib retained-word/Fraction arithmetic; no BLAS or historical-H identity",
            "metadata_IO_is_separate_from_166_data_payload_reads":True}
        check();phase="exclusive_output_claim"
        out.mkdir(mode=0o700,exist_ok=False);claimed=True
        syncdir(out.parent);syncdir(out)
        attempt_identity=durable_bytes(out/"ATTEMPT.json",encoded({"schema":"retained-observable-attempt-v1",
            "intent_id":protocol["intent_id"],"binding":metadata["binding"],
            "source_seal_sha256":args.source_seal_sha256,"protocol":metadata["protocol"],
            "pid":os.getpid(),"output_claim_exclusive":True,"automatic_retry":False,
            "production":False,"model_or_weight_operation":False}))
        output=Output(out/"evidence",c)
        output.save("STARTED.json",{"schema":"retained-observable-started-v1",
            "metadata":metadata,"scope":"retained A one-step advantages and single-class label witness",
            "limits":LIMITS,"external_owner_hard120_must_be_verified_separately":True})
        phase="archive_and_global_binding"
        reader=SelectedInputs(pp["private_zip"],pp["public_root"],manifest,selection,c,check)
        globals_data,schedules=globals_bound(reader,selection["pins"])
        # Global payload objects are not needed after exact owner checks.
        del globals_data
        registry=Registry(c);adv_ledger=Ledger("all-world-law-action-advantages-v1")
        for number,(name,schedule) in enumerate(zip(WORLDS,schedules,strict=True)):
            check();phase="world:"+name;bump(c,"worlds_started")
            records,report=world_audit(reader,name,schedule,c,check,adv_ledger)
            registry.add_world(name,records,report,check)
            output.save("worlds/"+name+".json",report)
            bump(c,"worlds_completed")
            output.save("progress/"+f"{number:02d}"+".json",{
                "schema":"retained-observable-progress-v1","completed_worlds":number+1,
                "counts":dict(c),"elapsed_seconds":elapsed(),
                "advantages_ledger":adv_ledger.report(),
                "membership_ledger":registry.membership_ledger.report(),
                "complete_science":False})
            print(json.dumps({"event":"world_completed","world_ordinal":number,
                  "worlds_completed":c["worlds_completed"],"elapsed_seconds":elapsed()}),
                  flush=True)
            del records,report
        phase="input_final_identity"
        input_receipt=reader.finish();reader.close();reader=None
        phase="all_class_action_audit"
        summary=registry.finish(check)
        owner={"source_seal_sha256":args.source_seal_sha256,
            "protocol_sha256":binding["protocol_sha256"],"binding":metadata["binding"],
            "original_result":manifest["files"]["RESULTS.json"],
            "original_manifest":controls["ORIGINAL_INPUT_MANIFEST.json"],
            "selected_input_manifest":controls["INPUT_SELECTION.json"],
            "observable_contract":controls["OBSERVABLE_VIEW_CONTRACT.json"],
            "original_A_canonical_sha256":selection["pins"]["A_canonical_sha256"],
            "goal":"all retained state-law non-drop AND equal-four-group normalized root delta>0",
            "weights":"each of64 world-law roots1/64",
            "policy_class":"one consumed-view class switch; outside class original A",
            "law":"each normalized original point law fixed for whole trajectory"}
        phase="optional_single_private_label_plan"
        witness=registry.selected_artifacts(owner,check);witness_refs=None
        if witness is not None:
            cert,plan=witness
            cr=output.save("private/WITNESS_CERTIFICATE.json",cert)
            pr=output.save("private/SELECTED_LABEL_PLAN.json",plan)
            bump(c,"positive_label_plans_written")
            witness_refs={"private/WITNESS_CERTIFICATE.json":cr,
                          "private/SELECTED_LABEL_PLAN.json":pr}
            del cert,plan,witness
        phase="complete_counter_gate"
        expected={"worlds_started":32,"worlds_completed":32,"states_loaded":15066,
            "data_file_reads_started":166,"data_file_reads_completed":166,
            "public_data_reads_started":38,"public_data_reads_completed":38,
            "private_member_reads_started":128,"private_member_reads_completed":128,
            "data_payload_bytes_completed":41092689,
            "private_zip_hash_passes_started":1,"private_zip_hash_passes_completed":1,
            "private_zip_bytes_hashed":26181794,"private_central_directory_entries":192,
            "selected_private_CRC_completed":128,"JSON_decodes_started":166,
            "JSON_decodes_completed":166,"first_tie_rows":15066,
            "legal_mask_rows":15066,"consumed_view_rows":15066,
            "terminal_actuator_rows":15066,"law_state_rows_started":30132,
            "law_state_rows_completed":30132,"baseline_value_residual_rows":30132,
            "baseline_flow_residual_rows":30132,"action_slots_hashed":180792,
            "class_member_records":15066}
        must(all(c[k]==v for k,v in expected.items()),"complete fixed-cohort counters")
        must(c["class_action_rows"]==6*c["observable_classes"]
             and 0<c["observable_classes"]<=15066,"complete class alternative counters")
        has_witness=summary["deterministic_strict_witness_exists"]
        must(c["positive_label_plans_written"]==int(has_witness)
             and c["label_plan_rows_materialized"]==(15066 if has_witness else 0),
             "single predeclared label materialization")
        must((0<c["witness_member_rows_materialized"]<=15066) if has_witness
             else c["witness_member_rows_materialized"]==0,"selected member materialization")
        must(all(c[k]==0 for k in ZERO_CALLS),"forbidden operation counters")
        check()
        accepted_at=elapsed();scientific_counts=dict(c)
        scientific_cpu=time.process_time()-cpu_started
        phase="finalization"
        result={"schema":"retained-observable-advantage-audit-result-v1",
            "status":"COMPLETE_LABEL_DIAGNOSTIC_NO_WEIGHT_CANDIDATE",
            "owner":owner,"metadata":metadata,"input_receipt":input_receipt,
            "summary":summary,"advantages_ledger":adv_ledger.report(),
            "private_witness_artifacts":witness_refs,
            "science_acceptance_elapsed_seconds":accepted_at,
            "science_acceptance_CPU_seconds":scientific_cpu,
            "counts_at_scientific_acceptance":scientific_counts,
            "all_state_proof_scope":"single antichain of the same consumed key; deterministic action;"
               "both bound point laws; exact normalized stored-word finite graphs",
            "no_witness_scope":"only this predeclared single-class family; not general policy,"
               "randomized policy, state augmentation, Q147 or general NDU infeasibility",
            "witness_is_Q147_or_binary64_realization":False,
            "dedicated_private_RISK_members_read":0,
            "risk_metrics_recomputed_or_risk_safety_proven":False,
            "new_model_or_parameter_candidate_created":False,
            "same_H_or_new_forward_claim":False,"production":False}
        result_id=output.save("RESULTS.json",result)
        manifest_id=output.save("MANIFEST.json",{
            "schema":"retained-observable-output-manifest-v1",
            "files":dict(output.files),"ATTEMPT":attempt_identity,
            "private_payloads_must_not_be_publicly_published":True,
            "scope":"completed prior evidence files; excludes this manifest and COMPLETE"})
        must(elapsed()<=105,"COMPLETE write admission before finalization alarm")
        complete={"schema":"retained-observable-complete-v1",
            "status":result["status"],"RESULTS":result_id,"MANIFEST":manifest_id,
            "ATTEMPT":attempt_identity,"source_seal_sha256":args.source_seal_sha256,
            "binding":metadata["binding"],"science_acceptance_elapsed_seconds":accepted_at,
            "COMPLETE_write_admission_elapsed_seconds":elapsed(),
            "durable_by_scientific90s_claim":False,
            "internal_alarm105s_external_owner_hard120s":True,
            "external_owner_exit_and_deadline_must_be_checked":True,
            "all_required_payload_files_durable_before_COMPLETE":True,
            "counts_before_COMPLETE":dict(c),"production":False}
        complete_id=output.save("COMPLETE.json",complete)
        complete_written=True;signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({"status":result["status"],"COMPLETE":complete_id,
              "elapsed_seconds":elapsed(),"CPU_seconds":time.process_time()-cpu_started,
              "scientific_acceptance_seconds":accepted_at,
              "zero_native_model_solver_DP":True}),flush=True)
        return 0
    except BaseException as exc:
        signal.setitimer(signal.ITIMER_REAL,0)
        # Error text/traceback may contain private state details; never print them.
        failure={"schema":"retained-observable-audit-failure-v1","status":"INCOMPLETE",
            "phase":phase,"error_type":type(exc).__name__,"elapsed_seconds":elapsed(),
            "CPU_seconds":time.process_time()-cpu_started,
            "output_claim_created":claimed,"COMPLETE_write_finished":complete_written,
            "counts":None if c is None else dict(c),"automatic_retry":False,
            "complete_science_or_infeasibility_claim":False,
            "durable_progress_is_only_a_lower_bound_on_interrupted_work":True}
        if not complete_written:
            if output is not None:
                failure["completed_payload_identities"]=dict(output.files)
                try:output.save("FAILURE.json",failure)
                except BaseException:pass
                try:output.save("private/FAILURE_DETAILS.json",{
                    "phase":phase,"error_type":type(exc).__name__,
                    "message":str(exc)[:8192],"traceback":traceback.format_exc()[-32768:]})
                except BaseException:pass
            elif claimed:
                try:durable_bytes(out/"FAILURE_EARLY.json",encoded(failure))
                except BaseException:pass
        try:print(json.dumps({"status":"INCOMPLETE","phase":phase,
            "error_type":type(exc).__name__,"claim_created":claimed,
            "COMPLETE_write_finished":complete_written,"automatic_retry":False}),flush=True)
        except BaseException:pass
        return 1
    finally:
        if reader is not None:
            try:reader.close()
            except BaseException:pass

if __name__=="__main__":
    raise SystemExit(main())

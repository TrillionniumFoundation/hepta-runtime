"""One exact retained-data T5 action-envelope attempt; no model or solver.

A separately approved owner must impose the 60 s kill/reap deadline. This
entrypoint creates no child, allocation, network request, or retry.
"""
from pathlib import Path
from collections import Counter
import argparse,hashlib,json,os,resource,signal,stat,struct,sys,time,traceback

HERE=Path(__file__).resolve().parent
PYTHON_FILES={"audit_common.py","audit_view.py","bound_inputs.py","targetfree_core.py","run_targetfree.py"}
LIMITS={"cpu_cores":1,"memory_bytes":536870912,"CPU_seconds":45,
        "scientific_acceptance_seconds":40,"finalization_alarm_seconds":55,
        "external_hard_wall_seconds":60,"minimum_free_output_bytes":268435456,
        "payload_bytes":15728640,"public_payload_bytes":1572864,
        "per_file_bytes":16777216}
INPUT_ROLES=("original_manifest","private_zip","public_root","producer_results",
 "producer_output_manifest","producer_safety_audit","safe_actions","witness")
REQUEST_ID="wsp-targetfree-T5-safe-action-envelope-20261215-5177-v1"

def must(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def valid_sha(s):
    return type(s) is str and len(s)==64 and set(s)<=set("0123456789abcdef")
def decode(raw):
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
    p=Path(path);must(p.is_absolute() and valid_sha(expected_sha),"absolute pinned control")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        must(stat.S_ISREG(a.st_mode) and 0<a.st_size<=limit,"bounded regular control")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(limit+1)
        must(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),"control unchanged")
        must(len(raw)==a.st_size and sha(raw)==expected_sha,"control complete SHA")
        return raw
    finally:os.close(fd)
def verify_sources(external_sha):
    seal_raw=read_control(HERE/"SOURCE_SEAL.json",external_sha,1048576)
    seal=decode(seal_raw);files=seal["files"]
    must(seal["schema"]=="targetfree-T5-source-seal-v1" and 5<=len(files)<=16,"source seal")
    must({p.name for p in HERE.iterdir()}==set(files)|{"SOURCE_SEAL.json"},
         "source directory exactly sealed flat files")
    raw={}
    for name,rr in files.items():
        must(type(name) is str and Path(name).name==name and name not in (".",".."),
             "flat sealed file")
        must(set(rr)=={"bytes","sha256"} and type(rr["bytes"]) is int
             and 0<rr["bytes"]<=1048576,"source identity schema")
        raw[name]=read_control(HERE/name,rr["sha256"],1048576)
        must(len(raw[name])==rr["bytes"],"source byte count")
    must({x for x in raw if x.endswith(".py")}==PYTHON_FILES,"exact five scientific modules")
    return seal,raw
def executable_identity(binding):
    p=Path(binding["python_executable"])
    must(p.is_absolute() and p.resolve()==Path(sys.executable).resolve(),"actual interpreter path")
    raw=read_control(p,binding["python_executable_sha256"],64*1024*1024)
    return {"bytes":len(raw),"sha256":sha(raw)}
def within(a,b):return a==b or b in a.parents
def bind_paths(binding):
    p={n:Path(binding[n]) for n in (*INPUT_ROLES,"out_dir","python_executable")}
    must(all(v.is_absolute() and ".." not in v.parts for v in p.values()),"absolute paths")
    out=p["out_dir"]
    must(out.name=="targetfree_T5_attempt_v1" and out.parent.resolve()==out.parent
         and stat.S_ISDIR(out.parent.lstat().st_mode),"one existing real output parent")
    for n in INPUT_ROLES:
        v=p[n]
        must(v.resolve()==v and not within(v,out) and not within(out,v),"disjoint real input")
    must(not within(out,HERE) and not within(HERE,out),"source/output disjoint")
    must(not within(p["python_executable"],out),"interpreter outside output")
    sv=os.statvfs(out.parent);free=sv.f_bavail*sv.f_frsize
    must(free>=LIMITS["minimum_free_output_bytes"],"output free-space admission")
    return p,free
def alarm_handler(_s,_f):raise TimeoutError("finalization alarm")
def parser():
    p=argparse.ArgumentParser()
    p.add_argument("--binding",required=True);p.add_argument("--binding-sha256",required=True)
    p.add_argument("--source-seal-sha256",required=True)
    return p

def main():
    started=time.monotonic();cpu_started=time.process_time()
    phase="control_admission";claimed=False;finished=False
    output=None;reader=None;c=Counter();meta={};out=None
    def elapsed():return time.monotonic()-started
    def check():
        if elapsed()>LIMITS["scientific_acceptance_seconds"]:
            raise TimeoutError("scientific acceptance deadline")
    try:
        args=parser().parse_args()
        must(sys.platform=="linux" and sys.implementation.name=="cpython" and
             sys.version_info[:2] in ((3,12),(3,13)),"bound Linux CPython 3.12/3.13")
        must(sys.float_info.radix==2 and sys.float_info.mant_dig==53 and
             sys.float_info.max_exp==1024 and struct.calcsize("d")==8,"binary64 word decoding")
        os.umask(0o077);sys.dont_write_bytecode=True;sys.set_int_max_str_digits(400000)
        resource.setrlimit(resource.RLIMIT_AS,(LIMITS["memory_bytes"],LIMITS["memory_bytes"]))
        resource.setrlimit(resource.RLIMIT_CPU,(LIMITS["CPU_seconds"],LIMITS["CPU_seconds"]))
        resource.setrlimit(resource.RLIMIT_FSIZE,(LIMITS["per_file_bytes"],LIMITS["per_file_bytes"]))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        signal.signal(signal.SIGALRM,alarm_handler)
        signal.setitimer(signal.ITIMER_REAL,max(.001,LIMITS["finalization_alarm_seconds"]-elapsed()))
        br=read_control(Path(args.binding),args.binding_sha256,65536);binding=decode(br)
        must(binding["schema"]=="targetfree-T5-binding-v1" and
             binding["request_id"]==REQUEST_ID and
             binding["source_seal_sha256"]==args.source_seal_sha256,"frozen binding")
        seal,files=verify_sources(args.source_seal_sha256)
        protocol=decode(files["PROTOCOL_FROZEN.json"])
        must(sha(files["PROTOCOL_FROZEN.json"])==binding["protocol_sha256"] and
             protocol["request_id"]==REQUEST_ID and protocol["limits"]==LIMITS and
             protocol["status"]=="FROZEN_SOURCE_NO_EXECUTION","original bounded protocol")
        must({k:{"bytes":len(files[k]),"sha256":sha(files[k])} for k in PYTHON_FILES}
             ==protocol["scientific_sources"],"protocol five-source identity")
        sys.path.insert(0,str(HERE))
        from audit_common import (WORLDS,ZERO_CALLS,parse,record,encoded,regular_bytes,
          durable_bytes,syncdir,relative,Output)
        from bound_inputs import SelectedInputs
        from targetfree_core import load_producer,Registry,audit_world,finish,qualification
        must(protocol["world_order"]==list(WORLDS),"complete fixed world order")
        pins=parse(files["INPUT_PINS.json"])
        must(record(files["INPUT_PINS.json"])==protocol["controls"]["INPUT_PINS.json"] and
             record(files["OBSERVABLE_VIEW_CONTRACT.json"])==
             protocol["controls"]["OBSERVABLE_VIEW_CONTRACT.json"],"control-source binding")
        c.update({k:0 for k in ZERO_CALLS})
        c["source_file_reads"]=len(files)+1;c["binding_reads"]=1
        paths,free=bind_paths(binding);out=paths["out_dir"]
        must(not within(Path(args.binding).resolve(),out),"binding outside output")
        cpu=binding["cpu_id"]
        must(type(cpu) is int and cpu in os.sched_getaffinity(0),"approved available CPU")
        os.sched_setaffinity(0,{cpu});must(os.sched_getaffinity(0)=={cpu},"one CPU")
        exe=executable_identity(binding)
        meta={"binding":record(br),"source_seal_sha256":args.source_seal_sha256,
              "protocol":record(files["PROTOCOL_FROZEN.json"]),"actual_executable":exe,
              "runtime":{"python":list(sys.version_info[:3]),"uname":list(os.uname()),
                "CPU_affinity":sorted(os.sched_getaffinity(0)),
                "RLIMIT_AS":list(resource.getrlimit(resource.RLIMIT_AS)),
                "RLIMIT_CPU":list(resource.getrlimit(resource.RLIMIT_CPU))},
              "minimum_free_output_observed_bytes":free,
              "stdlib_only_no_original_model_profile_claim":True}
        check();phase="exclusive_attempt_claim"
        out.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(out.parent);syncdir(out)
        durable_bytes(out/"ATTEMPT.json",encoded({"schema":"targetfree-T5-attempt-v1",
             "request_id":REQUEST_ID,"metadata":meta,"pid":os.getpid(),
             "exclusive_output_claim":True,"retry":False,"new_model_or_solver":False}))
        class Evidence(Output):
            def save_raw(self,name,raw):
                p=relative(name);private=p.parts[0]=="private"
                must(private and len(p.parts)==2 and name not in self.files,"private flat create-only")
                must(self.bytes+len(raw)<=LIMITS["payload_bytes"] and
                     len(raw)<=LIMITS["per_file_bytes"],"raw output limits")
                self.c["private_writes_started"]+=1
                rr=durable_bytes(self.root/name,raw)
                self.files[name]=rr;self.bytes+=len(raw)
                self.c["private_writes_completed"]+=1;self.c["evidence_bytes_completed"]+=len(raw)
                return rr
        output=Evidence(out/"evidence",c)
        output.save("STARTED.json",{"request_id":REQUEST_ID,"metadata":meta,
              "limits":LIMITS,"scientific_counters":dict(c),
              "separate_external_hard60_owner_required":True})
        phase="original_archive_binding"
        manifest=parse(regular_bytes(paths["original_manifest"],pins["original_manifest"]))
        c["original_manifest_reads"]=1
        reader=SelectedInputs(paths["private_zip"],paths["public_root"],manifest,pins,c,check)
        phase="retained_safe_table_binding"
        tables,witness,safety=load_producer(binding,pins,c,check)
        check();phase="four_tiny_edge_qualifications"
        c["tiny_qualifications_started"]=1
        c["tiny_cases_passed"]=qualification()
        c["tiny_qualifications_completed"]=1
        output.save("QUALIFICATION.json",{"cases":4,"all_passed":True,
             "real_cohort_advantage_products_before_toy":0,
             "original_SAFE_ACTIONS_JSON_loaded_and_owner_checked_before_toy":True,
             "new_model_solver_DP":False})
        registry=Registry(c);baseline={};coverage=[]
        for wi,name in enumerate(WORLDS):
            check();phase="world:"+name;c["worlds_started"]+=1
            summary=reader.read("worlds/"+name+".json")
            inp=reader.read("private/"+name+"/INPUTS.json")
            old=reader.read("private/"+name+"/FORWARD.json")
            roots,world=audit_world(name,inp,old,summary,tables[name],safety[name],registry,c,check)
            must(not set(roots)&set(baseline),"unique world-law roots");baseline.update(roots)
            coverage.append(world)
            output.save("progress/"+f"{wi:02d}"+".json",{"world":name,"completed":wi+1,
                "elapsed_seconds":elapsed(),"counts":dict(c),"complete_science":False})
            del inp,old,summary,roots,world
        phase="input_final_identity";input_receipt=reader.finish();reader.close();reader=None
        phase="exact_class_maxima"
        packed,certificate,summary=finish(registry,baseline,witness,c,check)
        check();scientific_elapsed=elapsed();scientific_cpu=time.process_time()-cpu_started
        phase="complete_count_gate"
        required={"worlds_started":32,"worlds_completed":32,"states_loaded":15066,
          "data_file_reads_started":96,"data_file_reads_completed":96,
          "private_member_reads_started":64,"private_member_reads_completed":64,
          "public_data_reads_started":32,"public_data_reads_completed":32,
          "data_payload_bytes_completed":27262213,"private_zip_hash_passes_started":1,
          "private_zip_hash_passes_completed":1,"private_zip_bytes_hashed":26181794,
          "private_central_directory_entries":192,"selected_private_CRC_completed":64,
          "JSON_decodes_started":96,"JSON_decodes_completed":96,"registered_T_rows":4529,
          "saved_A_zero_advantages_checked":9058,"retained_occupancy_advantage_products":39906,
          "topology_edge_checks":32486,"retained_raw_graph_JSON_objects":64,
          "tiny_qualifications_started":1,"tiny_qualifications_completed":1,"tiny_cases_passed":4,
          "existing_witness_product_checks":2,"first_tie_rows":15066,
          "legal_mask_rows":15066,"consumed_view_rows":15066,"terminal_actuator_rows":4529}
        for k,v in required.items():must(c[k]==v,"complete count "+k)
        must(all(c[k]==0 for k in ZERO_CALLS),"zero model/DP/solver/candidate operations")
        phase="evidence_finalization"
        cr=output.save_raw("private/CLASS_MAXIMA.jsonl.gz",packed)
        rr=output.save("private/ROOT_DECOMPOSITION.json",certificate)
        output.save("INPUT_AUDIT.json",{"original_manifest":pins["original_manifest"],
             "private_zip":pins["private_zip"],"producer":pins["producer"],
             "input_receipt":input_receipt,"world_coverage":coverage,
             "retained_safety_Bellman_flow_provenance_verified":True,
             "full_Bellman_or_occupancy_residuals_recomputed_here":False,
             "C_full_source_projection_recomputed_here":True,
             "new_value_DP_or_graph_construction":False})
        result={"schema":"targetfree-T5-action-envelope-v1",
          "status":"COMPLETE_EXACT_ABSTRACT_ACTION_ENVELOPES","request_id":REQUEST_ID,
          "metadata":meta,"scientific_acceptance_elapsed_seconds":scientific_elapsed,
          "scientific_CPU_seconds":scientific_cpu,"counts":dict(c),"summary":summary,
          "private_certificate_refs":{"CLASS_MAXIMA.jsonl.gz":cr,"ROOT_DECOMPOSITION.json":rr},
          "original_negative_experiments_preserved":True,"weight_candidate_created":False,
          "mean_action_envelope_not_risk_or_weight_acceptance":True,
          "separate_owner_exit_deadline_and_reap_must_also_pass":True}
        result_ref=output.save("RESULTS.json",result)
        output.save("OUTPUT_MANIFEST.json",{"schema":"targetfree-T5-output-manifest-v1",
           "files":dict(output.files),"manifest_does_not_hash_itself":True,
           "preserve_failure_outputs":True})
        durable_bytes(out/"COMPLETE.json",encoded({"request_id":REQUEST_ID,"status":result["status"],
             "RESULTS":result_ref,"final_elapsed_seconds":elapsed(),
             "self_report_does_not_override_bad_owner_exit_or_deadline":True}))
        finished=True
        print(json.dumps({"status":result["status"],"request_id":REQUEST_ID,
                          "scientific_elapsed_seconds":scientific_elapsed}),flush=True)
        return 0
    except BaseException as exc:
        err={"schema":"targetfree-T5-failure-v1","request_id":REQUEST_ID,
             "status":"FAILED_NO_ACTION_ENVELOPE_ACCEPTED","phase":phase,
             "claimed":claimed,"elapsed_seconds":elapsed(),"CPU_seconds":time.process_time()-cpu_started,
             "counts":dict(c),"error_type":type(exc).__name__,"error":str(exc)[:2048],
             "traceback":traceback.format_exc(limit=6)[-12000:],
             "no_automatic_retry":True,"partial_evidence_retained":True,
             "result_presence_does_not_override_this_failure":True}
        # The unique attempt directory is never deleted. Even if payload caps
        # fail, retain a separate small failure receipt outside its payload.
        if claimed and out is not None:
            try:
                from audit_common import durable_bytes,encoded
                durable_bytes(out/"FAILURE.json",encoded(err))
            except BaseException as save_exc:
                print(json.dumps({"event":"failure_receipt_error","type":type(save_exc).__name__}),
                      file=sys.stderr,flush=True)
        print(json.dumps(err,sort_keys=True),file=sys.stderr,flush=True)
        return 2
    finally:
        if reader is not None:
            try:reader.close()
            except BaseException as exc:
                print(json.dumps({"event":"reader_close_error","type":type(exc).__name__}),
                      file=sys.stderr,flush=True)
        if finished:signal.setitimer(signal.ITIMER_REAL,0)

if __name__=="__main__":
    raise SystemExit(main())

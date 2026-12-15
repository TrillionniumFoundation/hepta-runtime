"""Unique bank7 ALL/T6 development experiment; one original A capture only."""
from pathlib import Path
import argparse, gzip, hashlib, io, json, os, platform, resource, shutil, signal, stat, sys, time
HERE=Path(__file__).resolve().parent
REQUEST="wsp-bank7-two-arm-routing-20261215-5177-v1"

def must(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def load_control(path,expected,cap=1048576):
    p=Path(path);must(p.is_absolute(),"absolute control")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);must(stat.S_ISREG(a.st_mode) and 0<a.st_size<=cap,"regular bounded control")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        b=os.fstat(fd)
        must((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
             (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns),"stable control")
        must(len(raw)==a.st_size and sha(raw)==expected,"control SHA")
        return raw
    finally:os.close(fd)


def numerical_library_profile(np):
    with open("/proc/self/maps","rb") as f:raw=f.read(1048577)
    must(len(raw)<=1048576,"bounded own-process library map")
    paths=set()
    for line in raw.decode().splitlines():
        parts=line.split(None,5)
        if len(parts)!=6:continue
        path=parts[5]
        if path.startswith("/") and ".so" in path and (
            "/numpy/" in path or "/numpy.libs/" in path or
            Path(path).name.startswith(("libopenblas","libblas","libm.so","libc.so"))):
            paths.add(path)
    must(len(paths)<=32 and str(Path(np._core._multiarray_umath.__file__).resolve()) in paths,
         "actual loaded NumPy extension")
    records=[];total=0
    for path in sorted(paths):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            st=os.fstat(fd);must(stat.S_ISREG(st.st_mode) and st.st_size<=134217728,
                                "bounded numerical library")
            total+=st.st_size;must(total<=268435456,"total runtime metadata byte cap")
            hh=hashlib.sha256()
            with os.fdopen(os.dup(fd),"rb") as f:
                while True:
                    b=f.read(1048576)
                    if not b:break
                    hh.update(b)
            end=os.fstat(fd)
            must((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
                 (end.st_dev,end.st_ino,end.st_size,end.st_mtime_ns,end.st_ctime_ns),
                 "stable loaded-library identity")
            records.append({"path":path,"bytes":st.st_size,"sha256":hh.hexdigest()})
        finally:os.close(fd)
    return {"observed_before_first_forward":True,"selected_loaded_libraries":records,
            "bytes_hashed":total,"scope":"loaded NumPy/BLAS/libm/libc identities; no old ROG profile equality claim"}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--binding",required=True)
    ap.add_argument("--binding-sha256",required=True)
    ap.add_argument("--source-seal-sha256",required=True)
    args=ap.parse_args()
    started,cpu0=time.monotonic(),time.process_time()
    binding_raw=load_control(args.binding,args.binding_sha256)
    binding=json.loads(binding_raw)
    must(binding["request_id"]==REQUEST,"unique request")
    must(sys.version_info[:2] in ((3,12),(3,13)) and sys.implementation.name=="cpython",
         "admitted CPython")
    must(binding["cpu"] in os.sched_getaffinity(0),"one available bound CPU")
    os.sched_setaffinity(0,{binding["cpu"]})
    resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    for key in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS"):
        os.environ[key]="1"
    def alarm(*_):raise TimeoutError("bank80s alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(80)
    def check():
        if time.monotonic()-started>70:raise TimeoutError("bank70s scientific acceptance")
    seal_raw=load_control(HERE/"SOURCE_SEAL.json",args.source_seal_sha256)
    seal=json.loads(seal_raw)
    for name,rec in seal["files"].items():
        must("/" not in name and name not in (".",".."),"flat frozen source")
        raw=load_control(HERE/name,rec["sha256"],1048576)
        must(len(raw)==rec["bytes"],"source byte count")
    sys.path.insert(0,str(HERE))
    import bank_common as common
    import actor_capture
    import bank_evaluate as evaluate
    from retained_inputs import SelectedInputs
    common.regular_bytes(sys.executable,binding["python_elf"],64*1024*1024)
    must(shutil.disk_usage(Path(binding["out"]).parent).free>=268435456,"256MiB output admission")
    c=common.fresh_counts();out=common.Output(binding["out"],c)
    reader=None;phase="METADATA";status="FAILED_OR_INCOMPLETE"
    result={"schema":"bank7-two-arm-result-v1","request_id":REQUEST,"counts":c,
            "new_holdout":False,"automatic_adoption":False,"parameter_edits":0}
    out.save("STARTED.json",{"request_id":REQUEST,"binding":common.record(binding_raw),
        "source_seal_sha256":args.source_seal_sha256,"budget":{"CPU":60,"science":70,"alarm":80,"outer":90},
        "typed_route_not_B49_parameter_realization":True})
    try:
        pins=common.parse((HERE/"INPUT_PINS.json").read_bytes())
        protocol=common.parse((HERE/"PROTOCOL.json").read_bytes())
        must(protocol["request_id"]==REQUEST,"fixed protocol")
        qpin=binding["qualification_receipt"]
        qualification=common.parse(common.regular_bytes(qpin["path"],qpin["identity"]))
        must(qualification["status"]=="PASS" and
             qualification["source_seal_sha256"]==args.source_seal_sha256 and
             qualification["real_model_calls"]==qualification["real_graph_calls"]==0,
             "same frozen source qualified once, no runtime qualification replay")
        mraw=common.regular_bytes(binding["original_manifest"],pins["original_manifest"])
        manifest=common.parse(mraw)
        reader=SelectedInputs(binding["private_zip"],binding["public_root"],manifest,pins,c,check)
        schedules=actor_capture.globals_bound(reader,pins,c)
        araw=common.regular_bytes(binding["parent_gzip"],pins["parent_gzip"])
        with gzip.GzipFile(fileobj=io.BytesIO(araw)) as f:payload=f.read(2097153)
        must(len(payload)<=2097152,"bounded original checkpoint JSON")
        parent=common.parse(payload);c["parent_checkpoint_decodes"]=1
        must(common.record(common.canonical(parent).encode())==pins["parent_canonical"]
             and parent["family"]!="gru","fixed non-GRU parent canonical identity")
        Actor,legal,np=actor_capture.load_actor(binding["vendor_root"],pins)
        for role,path in (("numpy_module",np.__file__),
                          ("numpy_extension",np._core._multiarray_umath.__file__)):
            rec=binding[role]
            must(str(Path(path).resolve())==rec["path"],"bound imported NumPy location")
            common.regular_bytes(rec["path"],rec["identity"],64*1024*1024)
        result["actual_profile"]={"python":sys.version,"machine":platform.machine(),
            "libc":platform.libc_ver(),"numpy":np.__version__,"python_elf":binding["python_elf"],
            "numpy_module":binding["numpy_module"],"numpy_extension":binding["numpy_extension"],
            "affinity":sorted(os.sched_getaffinity(0)),
            "original_ROG_full_profile_identity_claim":False}

        result["actual_profile"]["numerical_libraries"]=numerical_library_profile(np)
        phase="BASELINE_CAPTURE";captures={};reports={}
        for name,schedule in zip(common.WORLDS,schedules,strict=True):
            check()
            actor=Actor(parent);c["Actor_instances_created"]=c.get("Actor_instances_created",0)+1
            data,report=actor_capture.capture_world(actor,legal,parent,reader,name,schedule,c,out,check)
            captures[name]=data;reports[name]=report
            out.save("progress/CAPTURE_"+name+".json",{"phase":phase,"world":name,"counts":dict(c),
                "elapsed_seconds":time.monotonic()-started})
        must(c["capture_worlds_completed"]==32 and c["actual_predict_completed"]==
             c["actual_predict_started"]==c["captured_state_rows"]==15066,
             "complete unique A forward and original word gate")
        out.save("BASELINE_ADMISSION.json",{"status":"PASS","states":15066,
            "scores_belief_logit_mask_actions_gate":"all original rows word/index exact",
            "mass_bank_gate":"original combined digest, state order; mass words then bank words each row",
            "historical_per_row_bank_values_available":False,"new_H_calls":0,"candidate_calls_so_far":0})
        must(common.record(common.canonical(parent).encode())==pins["parent_canonical"],
             "parent JSON unchanged after complete baseline capture")
        phase="FIXED_ROUTE_ADMISSION"
        valid,domain_report=evaluate.admit_routes(captures,out)
        result["route_domain"]=domain_report
        result["A_original_word_gate_passed"]=True
        records=[];classes=evaluate.BankClasses(pins["parent_canonical"]["sha256"])
        if any(valid.values()):
            phase="TWO_FIXED_CANDIDATE_EVALUATION"
            for name in common.WORLDS:
                check()
                x=reader.cached_inputs(name)
                world=evaluate.prepare_world(x)
                classes.add_world(name,world,captures[name])
                routes=evaluate.routed_world(world,captures[name],valid,c)
                out.save("private/ROUTES_"+name+".json.gz",{"schema":"two-fixed-bank7-routes-v1",
                    "world":name,"typed_network_edits":0,"routes":routes})
                law_reports,roots=evaluate.evaluate_world(name,world,captures[name],routes,
                    reports[name],reader,c,out,check)
                records.extend(roots)
                out.save("worlds/"+name+".json",{"world":name,"states":len(world["states"]),
                    "laws":law_reports,"root_records":roots,
                    "baseline_gate_passed":True,"counter_snapshot":dict(c)})
                check()
            result["bank_class_diagnostic"]=classes.finish(out)
            result["input_audit"]=reader.finish()
            active=sum(valid.values())
            must(c["candidate_value_passes_completed"]==c["candidate_occupancy_passes_completed"]==
                 c["candidate_risk_passes_completed"]==c["risk_distribution_passes"]==64*active,
                 "exact fixed candidate evaluation counts")
            must(c["JSON_decodes_completed"]==262 and
                 c["data_file_reads_completed"]==230 and c["selected_private_CRC_completed"]==192,
                 "complete original selected-role accounting")
            result["comparison"]=evaluate.summarize_roots(records,valid)
            result["root_records"]=records
            status="COMPLETE_TWO_FIXED_ROUTING_MEASUREMENT"
        else:
            reader._stable_archive()
            result["comparison"]={a:{"admitted":False,"development_gate":False} for a in common.ARMS}
            result["bank_class_diagnostic"]=None
            result["root_records"]=[]
            result["input_audit"]={"selected_roles_read":len(reader.seen),
                "all_role_reads_not_needed_after_both_domain_rejections":True}
            status="COMPLETE_BOTH_ROUTES_DOMAIN_REJECTED"
        must(common.record(common.canonical(parent).encode())==pins["parent_canonical"],
             "parent JSON unchanged after typed routing and evaluation")
        check()
        result["status"]=status
        result["primary_contract"]="New development four-group mean improvement with all64 root fixed-law CVaR/negative-probability protection; all-state changes reported separately."
        result["risk_scope"]="Original normalized DAG; stored-posterior terminal Bernoulli and stored terminal charge; fee_eta/reward_roundoff preserved."
        result["same_editable_mask_training_comparison_claim"]=False
    except BaseException as exc:
        result.update(status="FAILED_OR_INCOMPLETE",phase=phase,
                      error_type=type(exc).__name__,error=str(exc))
        if isinstance(exc,actor_capture.BaselineMismatch):
            out.save("private/BASELINE_MISMATCH.json.gz",exc.record)
        result["old_results_and_checkpoints_unchanged"]=True
    finally:
        if reader is not None:
            reader.close()
        result["scientific_elapsed_before_final_evidence_seconds"]=time.monotonic()-started
        result["scientific_CPU_before_final_evidence_seconds"]=time.process_time()-cpu0
        result["separate_owner_exit_deadline_and_reap_required"]=True
        out.save("RESULTS.json",result)
        out.save("OUTPUT_MANIFEST.json",{"schema":"bank7-output-manifest-v1","files":dict(out.files),
            "stored_bytes_before_manifest":out.stored,"logical_bytes_before_manifest":out.logical})
        signal.alarm(0)
    return 0 if result["status"].startswith("COMPLETE_") else 1

if __name__=="__main__":
    raise SystemExit(main())

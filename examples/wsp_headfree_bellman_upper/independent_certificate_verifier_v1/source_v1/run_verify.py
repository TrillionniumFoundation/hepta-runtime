"""One independent nonrecursive Bellman certificate audit. No producer imports or DP."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,stat,sys,time
ROOT=Path(__file__).resolve().parent
PY={"verify_io.py","verify_math.py","run_verify.py"}
LIMIT={"CPU_seconds":60,"memory_bytes":1073741824,"science_seconds":80,
       "inner_seconds":90,"outer_seconds":120}
def ensure(v,tag):
    if not v:raise ValueError(tag)
def hashraw(b):return hashlib.sha256(b).hexdigest()
def initial_read(path,expected,cap):
    p=Path(path);ensure(p.is_absolute(),"ABSOLUTE_CONTROL")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);ensure(stat.S_ISREG(s.st_mode) and 0<s.st_size<=cap,"CONTROL_EXTENT")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        z=os.fstat(fd)
        ensure((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==
               (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"CONTROL_CHANGED")
        ensure(hashraw(b)==expected and len(b)==s.st_size,"CONTROL_HASH");return b
    finally:os.close(fd)
def bootstrap(seal_sha):
    raw=initial_read(ROOT/"SOURCE_SEAL.json",seal_sha,1048576);s=json.loads(raw)
    ensure(s["schema"]=="independent-headfree64-source-seal-v1","SOURCE_SEAL_SCHEMA")
    ensure({p.name for p in ROOT.iterdir()}==set(s["files"])|{"SOURCE_SEAL.json"},
           "EXACT_FLAT_SOURCE")
    contents={}
    for n,pin in s["files"].items():
        ensure(Path(n).name==n and n not in (".",".."),"SOURCE_NAME")
        b=initial_read(ROOT/n,pin["sha256"],1048576)
        ensure(len(b)==pin["bytes"],"SOURCE_BYTES");contents[n]=b
    ensure({n for n in contents if n.endswith(".py")}==PY,"EXACT_THREE_PYTHON_MODULES")
    ensure(not {"oracle_dp","oracle_world","oracle_cohort","oracle_common","audit_common",
      "audit_view","verify_io","verify_math"}.intersection(sys.modules),"CLEAN_IMPORT_SET")
    sys.path.insert(0,str(ROOT));return contents
def main():
    start=time.monotonic();cpu_start=time.process_time();phase="bootstrap"
    c={};out=None;reader=None;files={};accepted=None;claimed=False
    a=argparse.ArgumentParser()
    a.add_argument("--source-seal-sha256",required=True);a.add_argument("--binding",required=True)
    a.add_argument("--binding-sha256",required=True);args=a.parse_args()
    def check():
        if time.monotonic()-start>80:raise TimeoutError("CERTIFICATE_AUDIT_ACCEPTANCE_80S")
    def stop(_s,_f):raise TimeoutError("CERTIFICATE_AUDIT_FINALIZATION_90S")
    try:
        ensure(sys.platform=="linux" and sys.implementation.name=="cpython" and
               sys.version_info[:3]==(3,12,16),"FIXED_LOCAL_STDLIB_PROFILE")
        ensure(sys.float_info.radix==2 and sys.float_info.mant_dig==53 and
               sys.float_info.max_exp==1024,"BINARY64_SOURCE_WORD_DECODING")
        os.umask(0o077);sys.dont_write_bytecode=True
        resource.setrlimit(resource.RLIMIT_AS,(1073741824,)*2)
        resource.setrlimit(resource.RLIMIT_CPU,(60,)*2)
        resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,)*2)
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        signal.signal(signal.SIGALRM,stop)
        signal.setitimer(signal.ITIMER_REAL,max(.001,90-(time.monotonic()-start)))
        source=bootstrap(args.source_seal_sha256)
        from verify_io import (require,parse,canonical,identity,regular,digest,structured_digest,exact_string,
           write_new,syncdir,Inputs,read_certificate,add,WORLDS,LAWS)
        from verify_math import world_structure,verify_law
        bind_raw=initial_read(Path(args.binding),args.binding_sha256,65536);bind=parse(bind_raw)
        protocol=parse(source["PROTOCOL_FROZEN.json"]);pins=parse(source["PRODUCER_OUTPUT_PINS.json"])
        require(bind["schema"]=="independent-headfree64-binding-v1" and
          bind["source_seal_sha256"]==args.source_seal_sha256 and
          bind["protocol_sha256"]==digest(source["PROTOCOL_FROZEN.json"]),"BIND_SOURCE_PROTOCOL")
        require(protocol["limits"]==LIMIT,"FIXED_AUDIT_LIMITS")
        cpu=bind["cpu_id"];require(type(cpu) is int and cpu in os.sched_getaffinity(0),"CPU_AVAILABLE")
        os.sched_setaffinity(0,{cpu});require(os.sched_getaffinity(0)=={cpu},"ONE_CPU")
        exe=Path(bind["python_executable"])
        require(exe.resolve()==Path(sys.executable).resolve(),"ACTUAL_EXECUTABLE_PATH")
        regular(exe,protocol["python_elf"],64*1024*1024)
        c["metadata_executable_bytes_hashed"]=protocol["python_elf"]["bytes"]
        manifest=parse(source["ORIGINAL_INPUT_MANIFEST.json"]);selection=parse(source["INPUT_SELECTION.json"])
        for name in ("ORIGINAL_INPUT_MANIFEST.json","INPUT_SELECTION.json","PRODUCER_OUTPUT_PINS.json"):
            require(identity(source[name])==protocol["fixed_metadata"][name],"PINNED_INPUT_METADATA")
        out=Path(bind["output"])
        require(out.is_absolute() and out.name=="verify_attempt_v1" and
          out.parent.resolve()==out.parent and out.parent.is_dir() and not out.exists(),
          "FRESH_FIXED_OUTPUT")
        original_public=Path(bind["original_public_root"]);producer=Path(bind["producer_evidence_root"])
        for path in (original_public,producer):
            require(path.is_absolute() and path.resolve()==path and path.is_dir()
              and path!=out and path not in out.parents and out not in path.parents,
              "DISJOINT_INPUT_OUTPUT")
        require(not (out==ROOT or ROOT in out.parents or out in ROOT.parents),"DISJOINT_SOURCE")
        check();out.mkdir(mode=0o700,exist_ok=False);claimed=True;syncdir(out.parent);syncdir(out)
        (out/"worlds").mkdir();(out/"private").mkdir();syncdir(out)
        def save(name,obj):
            ensure(name not in files,"CREATE_ONLY_EVIDENCE_ROLE")
            planned_bytes=len((canonical(obj)+"\n").encode("utf-8"))
            ensure(sum(x["bytes"] for x in files.values())+planned_bytes<=2*1024*1024-8192,
                   "AUDIT_PAYLOAD_WITH_FAILURE_RESERVE")
            rr=write_new(out/name,obj);files[name]=rr
            return rr
        save("STARTED.json",{"schema":"independent-headfree64-started-v1",
          "binding":identity(bind_raw),"source_seal_sha256":args.source_seal_sha256,
          "producer_commit":pins["producer_runtime_commit"],"no_second_DP":True,
          "unique_readonly_math_audit":True,"actual_CPU_affinity":[cpu]})
        phase="producer_ownership"
        actual={}
        for name in ("RESULTS.json","COMPLETE.json","MANIFEST.json","OWNER_RESULT.json"):
            path=Path(bind["producer_owner_result"]) if name=="OWNER_RESULT.json" else producer/name
            add(c,"producer_control_reads_started")
            raw=regular(path,pins["producer_controls"][name]);actual[name]=parse(raw)
            add(c,"producer_control_reads_completed")
        result=actual["RESULTS.json"];complete=actual["COMPLETE.json"]
        owner=actual["OWNER_RESULT.json"];pm=actual["MANIFEST.json"]
        require(owner["request_id"]==pins["producer_request_id"] and owner["returncode"]==0
          and owner["child_reaped"] is True and owner["completed_within_outer_deadline"] is True
          and owner["unique_attempt"] is True,"ACTUAL_PRODUCER_EXIT")
        expected_status="COMPLETE_EXACT_RELAXED_UPPER_BOUND_NO_MODEL_CANDIDATE"
        require(result["status"]==complete["status"]==expected_status and
          complete["RESULTS"]==pins["producer_controls"]["RESULTS.json"] and
          complete["MANIFEST"]==pins["producer_controls"]["MANIFEST.json"] and
          result["metadata"]["source_seal_sha256"]==complete["source_seal_sha256"]==
            pins["producer_source_seal_sha256"] and
          result["metadata"]["protocol"]["sha256"]==pins["producer_protocol_sha256"],
          "PRODUCER_COMPLETE_SOURCE_LINKS")
        require(pm["files"]["RESULTS.json"]==pins["producer_controls"]["RESULTS.json"]
          and all(pm["files"].get(n)==p for n,p in pins["proof_files"].items()),
          "ALL_64_PRIVATE_PROOF_OWNERS")
        require(set(pins["proof_files"])=={"private/%02d_ORACLE.json.gz"%i for i in range(64)},
          "EXACT_PROOF_SET")
        original_counts=result["counts_at_scientific_acceptance"]
        require(original_counts["oracle_DP_calls_returned"]==64 and
          original_counts["oracle_certificate_action_inequalities"]==113374,
          "PRODUCER_ORIGINAL_COMPLETE_COUNTERS")
        claims=result["result"];roots=claims["roots"]
        pairs=[(w,l) for w in WORLDS for l in LAWS]
        require(type(roots) is list and [(z["world"],z["law"]) for z in roots]==pairs,
          "EXACT_64_ROOT_ORDER")
        phase="original_inputs"
        reader=Inputs(bind["original_private_zip"],original_public,manifest,selection,c,check)
        globals_={n:reader.read(n) for n in selection["pins"]["selected_globals"]}
        old=globals_["RESULTS.json"];oldcomplete=globals_["COMPLETE.json"]
        oldstart=globals_["RUN_STARTED.json"];op=selection["pins"]
        require(old["status"]==oldcomplete["status"]=="COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION"
          and oldcomplete["results"]==manifest["files"]["RESULTS.json"] and
          old["protocol_sha256"]==oldstart["protocol_sha256"]==op["original_protocol_sha256"]
          and oldstart["source_binding"]["seal_sha256"]==op["original_source_seal_sha256"],
          "ORIGINAL_A_EXECUTION_SOURCE")
        require(globals_["CANDIDATES_FROZEN.json"]["identities"]["identities"]["A"]
          ["canonical_sha256"]==op["A_canonical_sha256"] and
          manifest["files"]["NUMERIC_PROFILE.json"]["sha256"]==op["original_numeric_profile_sha256"],
          "ORIGINAL_A_PARENT_PROFILE")
        require(oldcomplete["actual_counts"]==old["actual_counts"]
          and old["actual_counts"]["worlds_completed"]==32
          and old["actual_counts"]["states_enumerated"]==15066
          and old["actual_counts"]["actual_predict_calls"]==60264
          and old["frozen_schedules"]==manifest["files"]["FRESH_SCHEDULES.json"],
          "ORIGINAL_A_COMPLETE_COHORT")
        schedules=globals_["FRESH_SCHEDULES.json"]
        require(type(schedules) is list and len(schedules)==32 and
          [s["split"] for s in schedules]==["iid"]*16+["ood"]*16,"ORIGINAL_SCHEDULE_ORDER")
        phase="nonrecursive_certificate_substitution";verified=[]
        for wi,world in enumerate(WORLDS):
            check()
            public=reader.read("worlds/"+world+".json")
            inp=reader.read("private/"+world+"/INPUTS.json")
            values={l:reader.read("private/"+world+"/"+l+"_VALUES.json") for l in LAWS}
            require(public["split"]==world.split("_")[0],"WORLD_SPLIT")
            structure=world_structure(inp,public,schedules[wi],c);reports=[]
            for li,law in enumerate(LAWS):
                ordinal=2*wi+li;proof=read_certificate(producer,ordinal,pins["proof_files"],c,check)
                report=verify_law(world,law,inp,public,structure,values[law],
                    values[LAWS[1-li]]["actions"]["A"],proof,roots[ordinal],
                    pins["proof_files"]["private/%02d_ORACLE.json.gz"%ordinal],c,check)
                verified.append(report);reports.append(report)
                del proof
            save("worlds/"+world+".json",{"world":world,"certificates":reports})
            add(c,"worlds_completed");del inp,public,values,structure
        reader.finish();reader.close();reader=None
        phase="exact_root_aggregation"
        from fractions import Fraction as Q
        fields=("A_root_exact","head_free_oracle_upper_root_exact","oracle_minus_A_exact")
        aggregate={key:str(sum((exact_string(z[key]) for z in verified),Q(0))/64) for key in fields}
        groups={}
        for split in ("iid","ood"):
            for law in LAWS:
                chosen=[z for z in verified if z["world"].startswith(split+"_") and z["law"]==law]
                require(len(chosen)==16,"GROUP_SIZE16")
                groups[split+"/"+law]={key:str(sum((exact_string(z[key]) for z in chosen),Q(0))/16)
                                       for key in fields}
        require(all(claims["equal64_root_average"][k]==v for k,v in aggregate.items()) and
          all(claims["group_means"][g][k]==v for g,row in groups.items() for k,v in row.items()),
          "FULL_PUBLIC_ROOT_AGGREGATION")
        require(claims["certified_Q_objective_interval_if_A_admissible"]==
          [aggregate["A_root_exact"],aggregate["head_free_oracle_upper_root_exact"]] and
          claims["interval_width_for_actual_weight_optimum"]==aggregate["oracle_minus_A_exact"],
          "PUBLIC_A_TO_ORACLE_INTERVAL")
        expected={"original_zip_hash_started":1,"original_zip_hash_completed":1,
          "original_zip_bytes_hashed":26181794,"original_zip_central_entries":192,
          "original_payload_reads_started":134,"original_payload_reads_completed":134,
          "original_private_reads_started":96,"original_private_CRC_and_hash_completed":96,
          "original_public_reads_completed":38,"original_payload_bytes":32227834,
          "original_JSON_decodes_started":134,"original_JSON_decodes_completed":134,
          "certificate_reads_started":64,"certificate_reads_completed":64,
          "certificate_gzip_decodes_completed":64,
          "certificate_compressed_bytes":pins["proof_gzip_bytes_total"],
          "source_legality_state_rows":15066,"law_states_started":30132,"law_states_completed":30132,
          "source_edges_checked":32486,"source_continuation_rows":22978,
          "normalized_probability_terms":32486,"oracle_substitution_edge_terms":32486,
          "A_substitution_edge_terms":9710,"A_flow_edge_terms":9710,
          "Bellman_inequalities_checked":113374,"selected_equalities_checked":30132,
          "all_state_A_dominance_checks":30132,"A_Bellman_equalities_checked":30132,
          "A_flow_equalities_checked":30132,"world_law_certificates_completed":64,"worlds_completed":32,
          "producer_control_reads_started":4,"producer_control_reads_completed":4}
        require(all(c.get(k,0)==v for k,v in expected.items()),"FIXED_COMPLETE_AUDIT_COUNTS")
        check();accepted=time.monotonic()-start;phase="finalization"
        answer={"schema":"independent-headfree64-verification-result-v1","status":"PASS_FULL_NONRECURSIVE_CERTIFICATES",
          "producer_result_identity":pins["producer_controls"]["RESULTS.json"],
          "source_seal_sha256":args.source_seal_sha256,"binding":identity(bind_raw),
          "counts":dict(c),"equal64_roots":aggregate,"four_groups":groups,
          "actual_inequalities":113374,"actual_selected_equalities":30132,
          "original_A_Bellman_flow_and_all_state_dominance":True,
          "computed_new_value_DP":0,"model_calls":0,"solver_calls":0,"native_calls":0,
          "new_graph_calls":0,"new_policy_candidate":0,"production":False,
          "independence":"Separate source and forward substitution of immutable full vectors; same trusted stdlib Fraction arithmetic. No producer Python imports.",
          "scope":"Exact normalized retained graph Bellman upper and cached actual-A objective, not a second scientific experiment.",
          "not_revalidated":["original Actor/H/score first-tie execution","fixed single-C label-to-oracle reference fields","CVaR/generalization/general NDU","all230 original output file bodies","private proof ZIP whole archive"],
          "known_law_policy_not_deployable":True,"A_admissibility_remains_a_condition":True,
          "science_acceptance_elapsed_seconds":accepted,"CPU_seconds":time.process_time()-cpu_start,
          "external_exit_and_deadline_required":True}
        res=save("RESULTS.json",answer)
        man=save("MANIFEST.json",{"files":dict(files),"producer_artifacts_unmodified":True})
        complete_new=save("COMPLETE.json",{"status":answer["status"],"RESULTS":res,"MANIFEST":man,
          "source_seal_sha256":args.source_seal_sha256,"binding":identity(bind_raw),
          "acceptance_elapsed_seconds":accepted,"external_exit_and_deadline_required":True})
        signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({"status":answer["status"],"COMPLETE":complete_new,
                         "elapsed_seconds":time.monotonic()-start}),flush=True);return 0
    except BaseException as e:
        signal.setitimer(signal.ITIMER_REAL,0)
        failure={"status":"INCOMPLETE_NO_RETRY","phase":phase,"error_type":type(e).__name__,
                 "counts":c,"accepted_scientific_elapsed":accepted,
                 "no_second_DP":True,"original_inputs_unmodified":True}
        if claimed and out is not None:
            try:
                from verify_io import write_new
                write_new(out/"FAILURE.json",failure)
                write_new(out/"private"/"FAILURE_DETAIL.json",{"tag":str(e)[:2048]})
            except BaseException:pass
        print(json.dumps({"status":"INCOMPLETE_NO_RETRY","phase":phase,
             "error_type":type(e).__name__,"counts":c}),flush=True);return 1
    finally:
        if reader is not None:
            try:reader.close()
            except BaseException:pass
if __name__=="__main__":raise SystemExit(main())

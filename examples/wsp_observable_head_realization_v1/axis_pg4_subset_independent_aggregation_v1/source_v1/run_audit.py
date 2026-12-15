"""One bounded substitution/aggregation audit; no scientific producer imports."""
from pathlib import Path
import argparse,os,resource,signal,time,traceback
from audit_io import need,equal,read,parse,decompress,identity,canonical,save,syncdir,COUNTS
import authority,axis,subsets
def source_verify(here,pin):
    raw=read(str(here/"SOURCE_SEAL.json"),pin,1024**2);seal=parse(raw)
    equal(set(p.name for p in here.iterdir()),set(seal["files"])|{"SOURCE_SEAL.json"},"complete immutable audit source")
    for name,p in seal["files"].items():read(str(here/name),p,2*1024**2)
def main():
    p=argparse.ArgumentParser();p.add_argument("--request",required=True);p.add_argument("--bytes",type=int,required=True);p.add_argument("--sha256",required=True)
    a=p.parse_args();start=time.monotonic();cpu=time.process_time()
    request_raw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},1024**2);r=parse(request_raw)
    need(r["schema"]=="axis-subsets-independent-audit-request-v1","fixed audit request")
    need(type(r["CPU"]) is int and r["CPU"] in os.sched_getaffinity(0),"bound available CPU")
    os.sched_setaffinity(0,{r["CPU"]});resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(15,16));os.umask(0o077)
    def deadline(*_):raise TimeoutError("audit30s wall alarm")
    signal.signal(signal.SIGALRM,deadline);signal.alarm(30)
    here=Path(__file__).resolve().parent
    equal(str(here),r["source_directory"],"bound source directory");source_verify(here,r["source_seal"])
    protocol=read(str(here/"PROTOCOL_FROZEN.json"),r["protocol"],1024**2)
    pinsraw=read(str(here/"INPUT_PINS.json"),r["input_pins"],1024**2);pins=parse(pinsraw)
    out=Path(r["evidence_directory"]);out.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(out.parent)
    save(out,"STARTED.json",{"request":identity(request_raw),"source_seal":r["source_seal"],"protocol":identity(protocol),
      "input_pins":identity(pinsraw),"pid":os.getpid(),"affinity":sorted(os.sched_getaffinity(0)),
      "new_model_DP_solver_native":0,"counts":dict(COUNTS),"execution_context":r["execution_context"]})
    try:
        raw={};data={};gz_identity={}
        for role,pin in pins["files"].items():
            COUNTS["original_role_reads_started"]=COUNTS.get("original_role_reads_started",0)+1
            COUNTS["last_original_role"]=role
            b=read(pin["path"],{"bytes":pin["bytes"],"sha256":pin["sha256"]})
            raw[role]=b
            COUNTS["original_role_reads_completed"]=len(raw)
            COUNTS["original_role_bytes"]=COUNTS.get("original_role_bytes",0)+len(b)
            if pin["kind"]=="json":data[role]=parse(b)
            elif pin["kind"]=="gzip-json":
                decoded=decompress(b);data[role]=parse(decoded);gz_identity[role]={"compressed":identity(b),"logical":identity(decoded)}
            else:equal(pin["kind"],"text","source-text-only input")
        equal(len(raw),pins["summary"]["roles"],"all original output roles")
        equal(COUNTS["original_role_bytes"],pins["summary"]["bytes"],"all retained output bytes")
        trusted=authority.check(data,raw)
        save(out,"AUTHORITY_AUDIT.json",trusted)
        ar,av,ap,ai,al=axis.run(data,data["AXIS_RISK.json.gz"])
        save(out,"AXIS_AUDIT.json",ar)
        sr,full=subsets.run(data,data["SUBSETS_RISK.json.gz"],data["PG3_RISK.json.gz"],av,al)
        fullpin=save(out,"private/FACTORIAL_RECOMPUTED.json",full)
        equal(COUNTS["primary_root_inputs"],832,"all declared root inputs")
        equal(COUNTS["risk_root_distributions"],768,"all declared retained root laws")
        equal(COUNTS["risk_group_mixtures"],48,"all declared mixed laws")
        need(time.monotonic()-start<=20,"arithmetic acceptance deadline")
        accepted=time.monotonic()-start
        result={"status":"PASS_INDEPENDENT_AXIS_AND_ALL_EIGHT_PG4_CORNERS","axis":ar,"subsets":sr,
           "counts":dict(COUNTS),"source_seal":r["source_seal"],"protocol":identity(protocol),"input_pins":identity(pinsraw),
           "input_identities":{k:identity(v) for k,v in raw.items()},"gzip_identities":gz_identity,"full_private_factorial":fullpin,
           "authority":trusted,"science_wall_seconds":accepted,"CPU_seconds":time.process_time()-cpu,
           "maxrss_KiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
           "scope":"Same exposed32 development worlds; exact retained-output aggregation, not model/DP replication",
           "actual_candidate_edits_or_rollback":False,"full_NumPy_axis_optimality":False,"new_policy_selection":False,"production_adoption":False}
        rp=save(out,"RESULTS.json",result)
        summary={"status":result["status"],"results":rp,"axis_selected_original":ar["accepted_reference_proposal_index"],
          "axis":{k:{"status":v["status"],"delta":v["primary"]["delta"],"negative_roots":v["individual_root_negative_count"]} for k,v in ar["candidate_audits"].items()},
          "subsets":{k:{"status":v["status"],"delta":v["primary"]["delta"]} for k,v in sr["six_candidate_audits"].items()},
          "counts":result["counts"],"science_wall_seconds":accepted,"CPU_seconds":result["CPU_seconds"]}
        sp=save(out,"SUMMARY.json",summary)
        save(out,"COMPLETE.json",{"status":result["status"],"results":rp,"summary":sp,"source_seal":r["source_seal"],
             "counts":result["counts"],"scientific_acceptance_elapsed_seconds":accepted,"finalization_deadline_seconds":30})
        print(canonical({"status":result["status"],"results":rp,"summary":sp,"counts":result["counts"]}).decode(),flush=True)
    except BaseException as exc:
        try:save(out,"FAILURE.json",{"error":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc(),
              "counts":dict(COUNTS),"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()

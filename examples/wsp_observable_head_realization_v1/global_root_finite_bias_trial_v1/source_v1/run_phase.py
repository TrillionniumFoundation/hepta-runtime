"""One isolated bounded phase. No provider, package install, training or production writes."""
from pathlib import Path
import argparse,datetime,json,os,resource,signal,sys,time,traceback
from common import need,read,parse,identity,canonical,Roles,Evidence,source_verify
HERE=Path(__file__).resolve().parent
LIMITS={"A":(1024**3,180,210,225),"B":(2*1024**3,300,330,345),"QUALIFY":(256*1024**2,10,12,15)}

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True,type=Path)
    ap.add_argument("--request-sha256",required=True);ap.add_argument("--request-bytes",required=True,type=int)
    args=ap.parse_args()
    request_raw=read(str(args.request),{"bytes":args.request_bytes,"sha256":args.request_sha256},2*1024*1024)
    request=parse(request_raw);stage=request["stage"]
    need(stage in LIMITS and request["schema"]=="fixed-global-root-phase-request-v1","frozen phase schema")
    need(request["execution_context"]["kind"] in ("local","heptacompute","H-managed-host"),"explicit actual executor scope")
    os.umask(0o077)
    affinity=request["cpu_affinity"];need(type(affinity) is list and len(affinity)==1
         and set(affinity)<=os.sched_getaffinity(0),"one actual available CPU")
    os.sched_setaffinity(0,set(affinity))
    mem,cpu,science,alarm=LIMITS[stage]
    resource.setrlimit(resource.RLIMIT_AS,(mem,mem));resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu))
    def expired(*_):raise TimeoutError("phase process alarm")
    signal.signal(signal.SIGALRM,expired);signal.alarm(alarm)
    started=time.monotonic();cpu_started=time.process_time()
    cost={"candidate_value_passes":0,"candidate_value_updates":0,"risk_distribution_passes":0,
          "risk_mixture_terms":0,"model_training_steps":0,"solver_calls":0,"native_calls":0,
          "new_H_capture":0,"new_baseline_value_DP":0,"new_baseline_risk_DP":0}
    def check():need(time.monotonic()-started<=science,"scientific acceptance deadline")
    evidence=Evidence(request["evidence_directory"])
    try:
        source_seal=source_verify(HERE,request["source_seal"])
        if stage!="QUALIFY":
            from common import qualification_link
            evidence.save("QUALIFICATION_BINDING.json",qualification_link(request["qualification"],source_seal))
        cfg=parse((HERE/"PROTOCOL_FROZEN.json").read_bytes())
        need(cfg["status"]=="SOURCE_FROZEN_NO_REAL_EXECUTION" and request["protocol"]==
             identity((HERE/"PROTOCOL_FROZEN.json").read_bytes()),"frozen scientific protocol")
        if stage=="B":
            owner=parse(read(request["stage_a"]["owner_result_path"],request["stage_a"]["owner_result"],1024*1024))
            need(owner["status"]=="CHILD_SUCCEEDED" and owner["exit_code"]==0 and owner["reaped"] is True
                 and owner["stage"]=="A" and owner["child_evidence_directory"]==request["stage_a"]["directory"],
                 "authoritative observed Stage A owner before B")
        evidence.save("STARTED.json",{"stage":stage,"source_seal":source_seal,
             "request":identity(request_raw),"execution_context":request["execution_context"],"pid":os.getpid(),"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "resources":{"memory":mem,"CPU":cpu,"science":science,"alarm":alarm},"counts":dict(cost)})
        if stage=="QUALIFY":
            from qualify_pure import run
            result=run(evidence)
        else:
            pins=parse((HERE/("STAGE_"+stage+"_ROLE_PINS.json")).read_bytes())
            reader=Roles(request["original_paths"],pins["roles"],cost,check)
            if stage=="A":
                from stage_a import run
                result=run(reader,pins,cfg,evidence,cost,check)
            else:
                from stage_b import run
                result=run(reader,pins,cfg,request,HERE,evidence,cost,check,source_seal)
        check();accept_at=time.monotonic()-started
        result.update(source_seal=source_seal,execution_context=request["execution_context"],protocol=identity((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
            scientific_wall_seconds=accept_at,scientific_CPU_seconds=time.process_time()-cpu_started,
            counts=cost if stage!="QUALIFY" else result["counts"])
        evidence.complete(result,result["status"],accept_at,result["counts"])
        print(json.dumps({"stage":stage,"status":result["status"],"RESULTS":evidence.files["RESULTS.json"],
                          "COMPLETE":evidence.files["COMPLETE.json"]}),flush=True)
    except BaseException as err:
        try:evidence.save("FAILURE.json",{"stage":stage,"error":type(err).__name__,"message":str(err),
             "traceback":traceback.format_exc(),"last_in_process_counts":cost,
             "elapsed":time.monotonic()-started,"partial_files":evidence.files,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()

"""One new finite candidate validation; old experiments and fresh worlds remain untouched."""
from pathlib import Path
import argparse,datetime,json,os,resource,signal,sys,time,traceback
from common import need,read,parse,identity,Roles,Evidence,source_verify,qualification_link,readiness_link,set_child_limits
from limits import PHASE_LIMITS
HERE=Path(__file__).resolve().parent

def main():
    sys.set_int_max_str_digits(65536)
    p=argparse.ArgumentParser();p.add_argument("--request",required=True,type=Path)
    p.add_argument("--request-sha256",required=True);p.add_argument("--request-bytes",required=True,type=int)
    a=p.parse_args();rb=read(str(a.request),{"bytes":a.request_bytes,"sha256":a.request_sha256},2*1024*1024)
    r=parse(rb);stage=r["stage"]
    need(r["schema"]=="joint-three-bias-finite12-phase-request-v1" and stage in PHASE_LIMITS,
         "independent fixed12 proposal validation schema")
    need(r["execution_context"]["kind"]=="H-managed-host" and r["cpu_affinity"]==[0],
         "explicit existing ROG execution, not an invented cloud profile")
    os.umask(0o077);need({0}<=os.sched_getaffinity(0),"bound available CPU0")
    os.sched_setaffinity(0,{0});limit=PHASE_LIMITS[stage]
    inherited=set_child_limits(limit)
    def expired(*_):raise TimeoutError("bounded process finalization alarm")
    signal.signal(signal.SIGALRM,expired);signal.alarm(limit["alarm_seconds"])
    started=time.monotonic();cpu_started=time.process_time()
    cost={"candidate_value_passes":0,"candidate_value_updates":0,"risk_distribution_passes":0,
          "risk_mixture_terms":0,"model_training_steps":0,"solver_calls":0,"native_calls":0,
          "new_H_capture":0,"new_baseline_value_DP":0,"new_baseline_risk_DP":0}
    def check():need(time.monotonic()-started<=limit["science_seconds"],"scientific acceptance deadline")
    evidence=Evidence(r["evidence_directory"])
    try:
        seal=source_verify(HERE,r["source_seal"])
        cfg=parse((HERE/"PROTOCOL_FROZEN.json").read_bytes())
        need(cfg["status"]=="SOURCE_FROZEN_NO_EXECUTION" and
             identity((HERE/"PROTOCOL_FROZEN.json").read_bytes())==r["protocol"],"frozen protocol")
        evidence.save("STARTED.json",{"stage":stage,"source_seal":seal,"request":identity(rb),
            "execution_context":r["execution_context"],"pid":os.getpid(),
            "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"limits":limit,
            "counts":dict(cost),"inherited_limits":inherited})
        if stage=="QUALIFY":
            from qualify_joint import run
            result=run(evidence)
        else:
            evidence.save("QUALIFICATION_BINDING.json",qualification_link(r["qualification"],seal))
            from runtime_binding import verify
            evidence.save("RUNTIME_BINDING.json",verify(HERE,r,cost))
            pins=parse((HERE/"INPUT_PINS.json").read_bytes())
            paths=parse((HERE/"ORIGINAL_ROLE_PATHS.json").read_bytes())
            need(r["original_paths"]==paths,"exact existing original role paths")
            evidence.save("INPUT_READINESS_LINK.json",readiness_link(r["input_readiness"],pins,paths,seal))
            reader=Roles(r["original_paths"],pins["roles"],cost,check)
            from validate_joint import run
            result=run(reader,pins,cfg,r,HERE,evidence,cost,check,seal)
        accept_at=time.monotonic()-started
        need(accept_at<=limit["science_seconds"],"actual acceptance instant before science deadline")
        result.update(source_seal=seal,protocol=r["protocol"],execution_context=r["execution_context"],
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

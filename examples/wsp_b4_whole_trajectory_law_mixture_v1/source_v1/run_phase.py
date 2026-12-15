"""Bounded exact retained law-mixture arithmetic; no new policy, graph or DP."""
from pathlib import Path
import argparse,datetime,json,os,platform,resource,signal,sys,time,traceback
from common import need,read,parse,identity,canonical,Roles,Evidence,source_verify
HERE=Path(__file__).resolve().parent
LIMITS={"ANALYZE":(512*1024**2,60,90,105),"QUALIFY":(256*1024**2,10,12,15)}

def qualification(binding,seal):
    root=Path(binding["directory"])
    complete=parse(read(str(root/"COMPLETE.json"),binding["complete"],1024*1024))
    result=parse(read(str(root/"RESULTS.json"),complete["results"],1024*1024))
    need(complete["status"]==result["status"]=="PASS_FIXED_MIXTURE_MATRIX"
        and result["source_seal"]==seal and result["counts"]["checks"]==8
        and result["counts"]["original_Hepta_inputs"]==0
        and result["counts"]["new_DP"]==0,"same-source completed8 new pure checks")
    return {"COMPLETE":binding["complete"],"RESULTS":complete["results"]}

def main():
    p=argparse.ArgumentParser();p.add_argument("--request",type=Path,required=True)
    p.add_argument("--request-sha256",required=True);p.add_argument("--request-bytes",type=int,required=True)
    a=p.parse_args()
    rb=read(str(a.request),{"bytes":a.request_bytes,"sha256":a.request_sha256},2*1024*1024)
    r=parse(rb);stage=r["stage"]
    need(r["schema"]=="b4-latent-law-mixture-request-v1" and stage in LIMITS,"frozen retained-mixture request")
    need(r["execution_context"]["kind"] in ("local","H-managed-host","heptacompute"),
         "explicit actual execution owner, not inferred provider")
    affinity=r["cpu_affinity"];need(type(affinity) is list and len(affinity)==1
        and type(affinity[0]) is int and set(affinity)<=os.sched_getaffinity(0),"one available CPU")
    os.sched_setaffinity(0,set(affinity));os.umask(0o077)
    mem,cpu,science,alarm=LIMITS[stage]
    resource.setrlimit(resource.RLIMIT_AS,(mem,mem));resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu))
    def expired(*_):raise TimeoutError("retained-mixture/qualification alarm")
    signal.signal(signal.SIGALRM,expired);signal.alarm(alarm)
    start=time.monotonic();cs=time.process_time()
    def check():need(time.monotonic()-start<=science,"scientific acceptance deadline")
    names=("primary_root_values_decoded","root_distribution_logical_bytes","JSON_container_root_records","JSON_container_atom_records","root_atoms_decoded","root_distributions_checked","endpoint_metric_atoms","endpoint_tail_atoms","original_endpoint_metric_equalities","prefix_atoms","CDF_rows_checked","CVaR_queries","CDF_binary_search_comparisons","lambda_breakpoints_evaluated","affine_interval_certificates","CDF_endpoint_value_equalities","new_DP","model_forward","solver_calls","native_calls","new_weight_changes","new_worlds","training_steps",)
    cost={k:0 for k in names};evidence=Evidence(r["evidence_directory"])
    try:
        seal=source_verify(HERE,r["source_seal"])
        protocol=parse((HERE/"PROTOCOL_FROZEN.json").read_bytes())
        need(protocol["status"]=="SOURCE_FROZEN_NO_EXECUTION" and
            identity((HERE/"PROTOCOL_FROZEN.json").read_bytes())==r["protocol"],"frozen retained-mixture protocol")
        evidence.save("STARTED.json",{"request":identity(rb),"source_seal":seal,"stage":stage,
            "execution_context":r["execution_context"],"pid":os.getpid(),
            "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "runtime":{"implementation":platform.python_implementation(),"python":sys.version,
                "executable":str(Path(sys.executable).resolve()),"affinity":sorted(os.sched_getaffinity(0))},
            "limits":{"memory":mem,"CPU":cpu,"science":science,"alarm":alarm},
            "counts":dict(cost)})
        if stage=="QUALIFY":
            from qualify_mixture import run
            result=run(evidence);cost=result["counts"]
        else:
            evidence.save("QUALIFICATION_BINDING.json",qualification(r["qualification"],seal))
            pins=parse((HERE/"INPUT_PINS.json").read_bytes())
            reader=Roles(r["original_paths"],pins["roles"],cost,check)
            from audit_mixture import run
            result=run(reader,pins,evidence,cost,check)
        check();accepted=time.monotonic()-start
        result.update(source_seal=seal,protocol=r["protocol"],execution_context=r["execution_context"],
            scientific_wall_seconds=accepted,scientific_CPU_seconds=time.process_time()-cs,counts=cost)
        evidence.complete(result,result["status"],accepted,cost)
        print(json.dumps({"status":result["status"],"RESULTS":evidence.files["RESULTS.json"],
            "COMPLETE":evidence.files["COMPLETE.json"]}),flush=True)
    except BaseException as exc:
        try:evidence.save("FAILURE.json",{"stage":stage,"error":type(exc).__name__,"message":str(exc),
            "traceback":traceback.format_exc(),"last_in_process_counts":cost,"elapsed":time.monotonic()-start,
            "partial_files":evidence.files,"no_retry":True,"no_complete_family_claim_on_failure":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()

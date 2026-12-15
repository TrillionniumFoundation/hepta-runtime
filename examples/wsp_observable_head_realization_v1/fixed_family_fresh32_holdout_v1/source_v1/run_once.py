"""Phase-controlled worker. Each explicit phase is one owned non-retried attempt."""
from pathlib import Path
import argparse,os,resource,signal,sys,time,traceback
from common import need,read,parse,identity,source_verify,Evidence
from limits import RESOURCES
from phase_links import qualification

def main():
    p=argparse.ArgumentParser();p.add_argument("--request",required=True)
    p.add_argument("--bytes",type=int,required=True);p.add_argument("--sha256",required=True)
    a=p.parse_args();start=time.monotonic();cpu=time.process_time()
    raw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},2*1024*1024);r=parse(raw)
    need(r["schema"]=="fresh-holdout-single-phase-request-v1" and r["phase"] in RESOURCES,"fixed phase")
    phase=r["phase"];limits=RESOURCES[phase];here=Path(__file__).resolve().parent
    need(r["source_directory"]==str(here) and r["limits"]==limits,"exact source and resource policy")
    need(type(r["CPU"]) is int and r["CPU"] in os.sched_getaffinity(0),"available bound single CPU")
    os.sched_setaffinity(0,{r["CPU"]});resource.setrlimit(resource.RLIMIT_AS,(limits["AS"],limits["AS"]))
    resource.setrlimit(resource.RLIMIT_CPU,(limits["CPU"],limits["CPU"]+1))
    def alarm(*_):raise TimeoutError("phase alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(limits["alarm"])
    def check():
        need(time.monotonic()-start<=limits["science"],"science acceptance deadline")
    evidence=Evidence(r["evidence_directory"]);cost={"risk_distribution_passes":0,"risk_mixture_terms":0}
    evidence.save("STARTED.json",{"request":identity(raw),"phase":phase,"source_seal":r["source_seal"],
       "pid":os.getpid(),"python":sys.version,"affinity":sorted(os.sched_getaffinity(0)),
       "source":str(here),"execution_context":r["execution_context"],"limits":limits})
    try:
        source_verify(here,r["source_seal"])
        need(identity((here/"PROTOCOL_FROZEN.json").read_bytes())==r["protocol"],"frozen protocol")
        if phase!="QUALIFY":qualification(r["qualification_binding"],r["source_seal"])
        check()
        if phase=="QUALIFY":from qualify import run
        elif phase=="FREEZE":from freeze_phase import run
        elif phase=="ENTROPY":from entropy_phase import run
        else:from evaluate_phase import run
        result=run(r,here,evidence,cost,check);check()
        at=time.monotonic()-start;result["science_wall_seconds"]=at;result["science_CPU_seconds"]=time.process_time()-cpu
        result["execution_context"]=r["execution_context"]
        evidence.complete(result,result["status"],at,cost)
        print(result["status"],flush=True)
    except BaseException as exc:
        try:evidence.save("FAILURE.json",{"phase":phase,"error_type":type(exc).__name__,"message":str(exc),
             "traceback":traceback.format_exc(),"counts":cost,"wall_seconds":time.monotonic()-start,
             "CPU_seconds":time.process_time()-cpu,"all_partial_originals_retained":True,
             "new_seed_or_attempt_retry_allowed":False,"request":identity(raw)})
        finally:raise
    finally:signal.alarm(0)
if __name__=="__main__":main()

"""One fixed owner; preserve supervisor/worker parent guards and full outer cost."""
import time
BOOT_WALL=time.monotonic()
from pathlib import Path
import argparse,json,os,resource,subprocess,sys
from fresh16_support import ROOT,THREAD_KEYS,need,canonical,exclusive,sha,parse,read_pin
from evaluate_fresh16 import preflight,verify_manifests
MARKERS=("OUTER_LAUNCH_INTENT.private.json","OUTER_RESULT.json","LAUNCH_INTENT.private.json",
         "LAUNCH_STARTED.private.json","SUPERVISOR_RESULT.json","run")

def save(name,x):
    exclusive(ROOT/name,canonical(x)+b"\n")

def main(a):
    need(Path(a.protocol).resolve()==ROOT/"preparation/PROTOCOL_FROZEN.json","one fixed final protocol path")
    for name in MARKERS:need(not (ROOT/name).exists(),"single invocation marker "+name)
    p,arms,_models,_known,profile,checks=preflight(a.protocol,a.expected_protocol_sha256)
    checkpoint_raw=(ROOT/"preparation/PRELAUNCH_SAVED.json").read_bytes()
    need(len(checkpoint_raw)<=1048576,"bounded prelaunch receipt")
    checkpoint=parse(checkpoint_raw)
    need(checkpoint["status"]=="SAVED_BEFORE_ONE_OWNER_INVOCATION" and
         checkpoint["protocol_sha256"]==a.expected_protocol_sha256,"exact final prelaunch Library checkpoint")
    need(checkpoint["scientific_entropy_calls"]==0 and checkpoint["request_id"]==p["request_id"],"saved no-science event identity")
    read_pin(checkpoint["archive_pin"],cap=67108864)
    need(os.getxattr(checkpoint["archive_pin"]["path"],"user.library-file-id").decode()==checkpoint["library_file_id"] and
         os.getxattr(checkpoint["archive_pin"]["path"],"user.library-file-version").decode()==str(checkpoint["library_version"]),
         "actual saved Library identity on complete archive")
    need(os.getpid()>1,"real non-init owner")
    argv=[p["python_executable"],str(ROOT/"source/supervise_fresh16.py"),"--protocol",str(Path(a.protocol).resolve()),
          "--expected-protocol-sha256",a.expected_protocol_sha256,"--owner-pid",str(os.getpid())]
    save("OUTER_LAUNCH_INTENT.private.json",{"request_id":p["request_id"],"owner_pid":os.getpid(),"owner_parent_pid":os.getppid(),
         "protocol_sha256":a.expected_protocol_sha256,"checkpoint_sha256":sha(checkpoint_raw),
         "argv":argv,"one_owner_only":True,"no_replay_after_any_intent":True,"outer_timeout_seconds":930,
         "before_science_counts":{"entropy":0,"Actor":0,"DP":0},"preflight":checks})
    before=resource.getrusage(resource.RUSAGE_CHILDREN);code=None;failure=None;timeout=False
    with (ROOT/"OUTER.stdout").open("xb") as out,(ROOT/"OUTER.stderr").open("xb") as err:
        try:
            result=subprocess.run(argv,cwd=ROOT,stdout=out,stderr=err,timeout=930,check=False,
                env={**os.environ,**{k:"1" for k in THREAD_KEYS},"PYTHONDONTWRITEBYTECODE":"1"})
            code=result.returncode
        except subprocess.TimeoutExpired:
            timeout=True;failure="OUTER_TIMEOUT_SUPERVISOR_KILLED_AND_WAITED"
        except BaseException as error:
            failure=type(error).__name__+": "+str(error)
        out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    inner_path=ROOT/"SUPERVISOR_RESULT.json"
    inner=parse(inner_path.read_bytes()) if inner_path.is_file() else None
    identity_error=None
    try:
        verify_manifests(p);read_pin(p["numeric_profile_pin"]);read_pin(p["root_review_pin"])
        need(sha(Path(a.protocol).read_bytes())==a.expected_protocol_sha256,"unchanged final protocol")
    except BaseException as error:identity_error=type(error).__name__+": "+str(error)
    output_files=[x for x in (ROOT/"run").rglob("*") if x.is_file()] if (ROOT/"run").exists() else []
    output_files += [ROOT/n for n in ("OUTER_LAUNCH_INTENT.private.json","OUTER.stdout","OUTER.stderr",
         "LAUNCH_INTENT.private.json","LAUNCH_STARTED.private.json","SUPERVISOR_RESULT.json","WORKER.stdout","WORKER.stderr") if (ROOT/n).is_file()]
    output_bytes=sum(x.stat().st_size for x in output_files)
    own_cpu=time.process_time();wall=time.monotonic()-BOOT_WALL
    passed=(code==0 and failure is None and not timeout and identity_error is None and inner is not None and
            inner["status"]=="COMPLETE" and wall<=930 and own_cpu+child_cpu<=600 and output_bytes<=536870912-65536)
    receipt={"status":"COMPLETE" if passed else "INCOMPLETE","request_id":p["request_id"],"exit_code":code,"timeout":timeout,
        "failure":failure,"identity_error":identity_error,"protocol_sha256":a.expected_protocol_sha256,
        "full_owner_until_pre_receipt_wall_seconds":wall,"full_reaped_child_CPU_seconds":child_cpu,
        "owner_CPU_until_pre_receipt_seconds":own_cpu,"combined_CPU_at_sample":own_cpu+child_cpu,
        "output_bytes_before_owner_receipt":output_bytes,"nested_CPU_do_not_add_to_supervisor":True,
        "owner_calls":1,"no_retry":True,"quality_admission":False,
        "scope":"New128-world five-arm finite simulation only; cached prior results are not used as performance values."}
    save("OUTER_RESULT.json",receipt);print(json.dumps(receipt,sort_keys=True))
    return 0 if passed else 1

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--expected-protocol-sha256",required=True)
    raise SystemExit(main(ap.parse_args()))


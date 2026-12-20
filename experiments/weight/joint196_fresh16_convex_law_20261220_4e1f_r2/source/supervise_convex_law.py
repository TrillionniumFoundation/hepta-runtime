#!/usr/bin/env python3
"""Single-launch accounting and resource boundary for the posthoc polynomial event."""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,sys,time
from saved_input_support import need,pinned,sha,canonical,verify_profile
from evaluate_convex_law import check_release
from pinned_parent_death_guard import install
ROOT=Path(__file__).resolve().parents[1]

def save_once(name,data):
    with (ROOT/name).open("xb") as f:
        f.write(canonical(data));f.flush();os.fsync(f.fileno())

def process_cpu(pid):
    try:
        text=Path("/proc/"+str(pid)+"/stat").read_text()
        fields=text[text.rfind(")")+2:].split()
        return (int(fields[11])+int(fields[12]))/os.sysconf("SC_CLK_TCK")
    except FileNotFoundError:return 0.0

def main(args):
    entry_wall=time.monotonic();entry_cpu=time.process_time()
    initial_parent=os.getppid();parent_guard=install(initial_parent)
    b=Path(args.protocol).read_bytes();need(sha(b)==args.expected_protocol_sha256,"protocol digest")
    p=json.loads(b);check_release(p)
    need(p["status"]=="FROZEN_POSTHOC_CONVEX_LAW" and p["event_root"]==str(ROOT),"frozen event path")
    need(p["output_root"]==str(ROOT/"run"),"fixed output path")
    for name in ("LAUNCH_INTENT.private.json","LAUNCH_STARTED.private.json","SUPERVISOR_RESULT.json","run"):
        need(not (ROOT/name).exists(),"one launch marker "+name)
    for pin in json.loads(pinned(p["source_manifest_pin"]))["files"]:pinned(pin)
    profile_before=verify_profile(p["python_profile_pin"])
    sm=os.statvfs(ROOT);free=sm.f_bavail*sm.f_frsize
    need(free>=2147483648,"two GiB free disk start gate")
    argv=[sys.executable,str(ROOT/"source/evaluate_convex_law.py"),"--protocol",args.protocol,
          "--expected-protocol-sha256",args.expected_protocol_sha256,"--supervisor-pid",str(os.getpid())]
    save_once("LAUNCH_INTENT.private.json",{"event_key":p["event_key"],"argv":argv,"posthoc":True,
        "protocol_sha256":args.expected_protocol_sha256,"free_bytes_before_launch":free,"parent_guard":parent_guard,"profile_before":profile_before,
        "no_retry_or_depth_extension":True})
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    start=time.monotonic();cpu0=entry_cpu;termination=None;proc=None;returncode=None
    try:
        with (ROOT/"WORKER.stdout").open("xb") as stdout,(ROOT/"WORKER.stderr").open("xb") as stderr:
            proc=subprocess.Popen(argv,stdout=stdout,stderr=stderr,start_new_session=True,
                env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
            save_once("LAUNCH_STARTED.private.json",{"event_key":p["event_key"],"worker_pid":proc.pid})
            while proc.poll() is None:
                wall=time.monotonic()-entry_wall;total=process_cpu(proc.pid)+time.process_time()-cpu0
                if wall>240 or total>180:
                    termination="WALL_CAP" if wall>240 else "TOTAL_CPU_CAP";proc.kill();break
                time.sleep(.05)
            returncode=proc.wait()
    except BaseException:
        if proc is not None and proc.poll() is None:proc.kill();proc.wait()
        raise
    wall=time.monotonic()-start;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    profile_after=None;identity_error=None
    try:
        profile_after=verify_profile(p["python_profile_pin"])
        for key in ("source_manifest_pin","input_manifest_pin"):
            for pin in json.loads(pinned(p[key]))["files"]:pinned(pin)
        pinned(p["completed_private_packet_pin"])
        need(sha(Path(args.protocol).read_bytes())==args.expected_protocol_sha256,"protocol unchanged after child")
    except BaseException as error:identity_error=type(error).__name__+": "+str(error)
    result=None
    if (ROOT/"run/RESULT.json").is_file():result=json.loads((ROOT/"run/RESULT.json").read_bytes())
    output_bytes=sum(f.stat().st_size for f in (ROOT/"run").rglob("*") if f.is_file()) if (ROOT/"run").exists() else 0
    parent_cpu=time.process_time()-cpu0;total_cpu=child_cpu+parent_cpu
    full_wall=time.monotonic()-entry_wall
    passed=(returncode==0 and termination is None and identity_error is None and full_wall<=240 and wall<=240 and total_cpu<=180 and output_bytes<=134217728
            and result is not None and result["status"]=="COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING")
    receipt={"status":"COMPLETE" if passed else "INCOMPLETE","posthoc":True,"event_key":p["event_key"],
        "protocol_sha256":args.expected_protocol_sha256,"exit_code":returncode,"termination":termination,
        "full_launch_to_exit_wall_seconds":wall,"full_child_cpu_seconds":child_cpu,
        "supervisor_entry_to_final_checks_wall_seconds":full_wall,
        "supervisor_cpu_sample_before_receipt_write":parent_cpu,"combined_cpu_at_sample":total_cpu,
        "profile_before":profile_before,"profile_after":profile_after,"identity_recheck_error":identity_error,
        "worker_peak_rss_bytes":after.ru_maxrss*1024,"output_bytes":output_bytes,"quality_admission":False,
        "no_retry_or_depth_extension":True}
    save_once("SUPERVISOR_RESULT.json",receipt);print(json.dumps(receipt,sort_keys=True))
    return 0 if passed else 1

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True)
    ap.add_argument("--expected-protocol-sha256",required=True)
    raise SystemExit(main(ap.parse_args()))


"""One bounded owned worker; source/input restoration is separate from science."""
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import subprocess
import sys
import time
import traceback

EVENT = "wsp4e1f-cb-dual-semantic-columns-20261221-r1"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    h=hashlib.sha256(); size=0
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):
            h.update(block); size+=len(block)
    return {"bytes":size,"sha256":h.hexdigest()}


def save(path, value):
    with path.open("x") as f:
        json.dump(value,f,sort_keys=True,indent=2,allow_nan=False)
        f.write("\n");f.flush();os.fsync(f.fileno())


def limit(kind, soft, hard):
    old=resource.getrlimit(kind)
    need(all(x==resource.RLIM_INFINITY or x>=y for x,y in zip(old,(soft,hard))),
         "never raise inherited resource limit")
    resource.setrlimit(kind,(soft,hard))


def main():
    start=time.monotonic(); cpu=time.process_time()
    initial=resource.getrusage(resource.RUSAGE_CHILDREN)
    need(len(sys.argv)==3,"frozen protocol path and SHA")
    ppath=Path(sys.argv[1]);raw=ppath.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==sys.argv[2],"exact protocol")
    p=json.loads(raw);root=Path(p["event_root"]);r=p["resources"]
    need(p["event_key"]==EVENT,"fixed event")
    release=json.loads((root/"preparation/ROOT_RELEASE.json").read_bytes())
    need(release.get("authorized") is True and release.get("event_key")==EVENT
         and release.get("protocol_sha256")==sys.argv[2],"independent exact release")
    out=root/"owner";out.mkdir(mode=0o700)
    receipt={"event_key":EVENT,"protocol_sha256":sys.argv[2],"passed":False,
             "attempted_children":0,"started_children":0,"automatic_retry":False}
    child=None;stdout=None;stderr=None;failure=None;child_start=None
    try:
        for row in p["source_pins"]+p["runtime_pins"]:
            need(digest(row["path"])=={k:row[k] for k in ("bytes","sha256")},"frozen source/runtime")
        need(Path(sys.executable).resolve()==Path(p["python"]).resolve(),"frozen interpreter")
        need(set(p["affinity"]).issubset(os.sched_getaffinity(0)),"available frozen CPU")
        os.sched_setaffinity(0,p["affinity"])
        for kind,soft,hard in (
            (resource.RLIMIT_CPU,r["worker_CPU_soft_seconds"],r["worker_CPU_hard_seconds"]),
            (resource.RLIMIT_AS,r["worker_AS_bytes"],r["worker_AS_bytes"]),
            (resource.RLIMIT_FSIZE,r["single_output_bytes"],r["single_output_bytes"])):
            old=resource.getrlimit(kind)
            need(all(x==resource.RLIM_INFINITY or x>=y for x,y in zip(old,(soft,hard))),
                 "child inherited hard ceiling sufficient before Popen")
        need(os.statvfs(root).f_bavail*os.statvfs(root).f_frsize>=r["minimum_free_bytes"],
             "prelaunch free reserve")
        argv=[p["python"],"-I","-B",str(root/"source/worker_once.py"),str(ppath),sys.argv[2],str(os.getpid())]
        receipt["argv"]=argv;receipt["attempted_children"]=1
        save(out/"RUN_STARTED.json",receipt)
        stdout=(out/"stdout").open("xb");stderr=(out/"stderr").open("xb")
        child_start=time.monotonic()
        child=subprocess.Popen(argv,cwd=str(root),stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
            start_new_session=True,close_fds=True,
            env={"PATH":str(Path(p["python"]).parent)+":/usr/bin:/bin","LANG":"C.UTF-8",
                 "LC_ALL":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"})
        receipt.update(started_children=1,child_pid=child.pid,child_pgid=child.pid)
        save(out/"CHILD_STARTED.json",receipt)
        # Lower owner limits only after Popen. Child must retain its higher ceilings.
        limit(resource.RLIMIT_CPU,r["owner_CPU_soft_seconds"],r["owner_CPU_hard_seconds"])
        limit(resource.RLIMIT_AS,r["owner_AS_bytes"],r["owner_AS_bytes"])
        limit(resource.RLIMIT_FSIZE,r["single_output_bytes"],r["single_output_bytes"])
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        while child.poll() is None:
            need(time.monotonic()-child_start<=r["owner_child_wait_seconds"],"owned child wait deadline")
            need(time.monotonic()-start<=r["owner_wall_seconds"],"owner total deadline")
            need(all((out/name).stat().st_size<=r["log_bytes_per_stream"] for name in ("stdout","stderr")),
                 "owned log limit")
            time.sleep(0.05)
        child.wait()
        receipt["child_elapsed_wall_seconds"]=time.monotonic()-child_start
        need(receipt["child_elapsed_wall_seconds"]<=r["owner_child_wait_seconds"],"reaped child wall gate")
        stdout.flush();stderr.flush();stdout.close();stderr.close();stdout=stderr=None
        need(all((out/name).stat().st_size<=r["log_bytes_per_stream"] for name in ("stdout","stderr")),
             "final complete log size")
        receipt["return_code"]=child.returncode;receipt["child_reaped"]=True
        need(child.returncode==0,"worker exit")
        result_path=root/"run/RESULT.json";result=json.loads(result_path.read_bytes())
        receipt["worker_result"]=digest(result_path)
        receipt["decision"]=result.get("decision")
        need(result["status"]=="COMPLETE" and result["event_key"]==EVENT
             and result["protocol_sha256"]==sys.argv[2]
             and all(result["final_resource_acceptance"].values())
             and result["counts"]["retained_support_rows_bound"]==149
             and result["counts"]["fixed_channel_feature_products"]==2682
             and result["counts"]["new_optimizer"]==0
             and result["counts"]["new_H49_or_head_or_Actor"]==0
             and result["counts"]["new_DP_or_Bellman_advantage"]==0
             and result["quality_admission"] is False,"complete unchanged-scope diagnostic")
        receipt["worker_counts"]=result["counts"]
        receipt["passed"]=True
    except BaseException as error:
        failure=repr(error);receipt.update(passed=False,error=failure,traceback=traceback.format_exc())
    finally:
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:receipt["unreaped_child"]=True
        for f in (stdout,stderr):
            if f is not None:f.flush();os.fsync(f.fileno());f.close()
        if child is not None:
            receipt["return_code"]=child.returncode;receipt["child_reaped"]=child.poll() is not None
            if "child_elapsed_wall_seconds" not in receipt:
                receipt["child_elapsed_wall_seconds"]=time.monotonic()-child_start
        checks=[]
        for row in p["source_pins"]+p["runtime_pins"]:
            check={"path":row["path"],"passed":False}
            try:check["actual"]=digest(row["path"]);check["passed"]=check["actual"]=={k:row[k] for k in ("bytes","sha256")}
            except BaseException as error:check["error"]=repr(error)
            checks.append(check)
        receipt["source_and_runtime_after"]=checks
        for name in ("stdout","stderr"):
            path=out/name
            if path.exists():receipt[name]=digest(path)
        if (root/"run/RESULT.json").exists():receipt["worker_result_on_exit"]=digest(root/"run/RESULT.json")
        usage=resource.getrusage(resource.RUSAGE_CHILDREN)
        receipt.update(owner_CPU_seconds=time.process_time()-cpu,
            reaped_child_CPU_seconds=usage.ru_utime+usage.ru_stime-initial.ru_utime-initial.ru_stime,
            wall_seconds=time.monotonic()-start,
            owner_peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024)
        receipt["additive_CPU_seconds"]=receipt["owner_CPU_seconds"]+receipt["reaped_child_CPU_seconds"]
        receipt["final_resource_acceptance"]={
            "owner_wall":receipt["wall_seconds"]<=r["owner_wall_seconds"],
            "owner_RSS":receipt["owner_peak_RSS_bytes"]<=r["owner_RSS_bytes"],
            "owner_CPU":receipt["owner_CPU_seconds"]<=r["owner_CPU_soft_seconds"],
            "additive_CPU":receipt["additive_CPU_seconds"]<=r["additive_CPU_acceptance_seconds"],
            "child_wait":child is None or (receipt.get("child_reaped") is True and
                receipt["child_elapsed_wall_seconds"]<=r["owner_child_wait_seconds"]),
            "complete_log_sizes":all(receipt.get(name,{"bytes":0})["bytes"]<=r["log_bytes_per_stream"]
                for name in ("stdout","stderr")),
            "source_runtime_pins":all(x["passed"] for x in checks)}
        receipt["passed"] &= all(receipt["final_resource_acceptance"].values())
        receipt["cost_scope"]="owner entry through final log, source/runtime and worker RESULT hashes; excludes final owner serialization"
        receipt["supervision"]="owned process group plus worker parent-death signal; per-process RLIMIT_CPU is not a cgroup total"
        receipt["worker_counts_unknown_if_RESULT_missing"]=not (root/"run/RESULT.json").exists()
        save(out/"OWNER_RESULT.json",receipt)
        print(json.dumps({"event":EVENT,"passed":receipt["passed"],
              "CPU":receipt["additive_CPU_seconds"],"wall":receipt["wall_seconds"]},allow_nan=False))
    return 0 if receipt["passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())


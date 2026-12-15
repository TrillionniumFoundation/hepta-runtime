"""Single owned child per phase; finite deadlines, process-group kill/reap, create-only evidence."""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,sys,time
from common import need,read,parse,identity,canonical,source_verify,syncdir
from limits import PHASES,FREE_OUTPUT_BYTES,THREAD_KEYS
from qualification_gate import observe

def put(root,name,obj):
    b=canonical(obj)+b"\n"
    with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(root);return identity(b)
def process_identity(pid):
    try:
        tail=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
        return {"pid":pid,"start_ticks":int(tail[19]),
                "pid_namespace":os.readlink(f"/proc/{pid}/ns/pid"),"observed":True}
    except OSError as e:return {"pid":pid,"observed":False,"error_type":type(e).__name__}
def main():
    begin=time.monotonic();os.umask(0o077)
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True)
    ap.add_argument("--sha256",required=True);ap.add_argument("--bytes",type=int,required=True)
    a=ap.parse_args();raw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},1024*1024)
    r=parse(raw);phase=r["phase"]
    need(r["schema"]=="CB85-Belief-projection-one-phase-request-v1" and phase in PHASES,
         "fixed one-phase request")
    lim=PHASES[phase];need(r["limits"]==lim,"frozen finite operational budget")
    root=Path(r["run_root"]);source=Path(r["source_directory"]);base=source.parent
    suffix="qualification_attempt_v1" if phase=="QUALIFY" else "actual_attempt_v1"
    need(source==Path(__file__).resolve().parent and root==base/suffix
         and r["evidence_directory"]==str(root/"evidence")
         and Path(a.request)==base/"control"/(phase+"_REQUEST.json"),
         "create-only phase-owned absolute paths")
    source_verify(source,r["source_seal"])
    py=Path(r["python"]["path"])
    read(str(py),{k:r["python"][k] for k in ("bytes","sha256")},64*1024*1024)
    need(Path(sys.executable).resolve()==py.resolve() and list(sys.version_info[:3])==[3,12,16],
         "bound original CPython owner image/version")
    need(r["cpu_affinity"]==[0] and 0 in os.sched_getaffinity(0),"fixed original CPU0")
    os.sched_setaffinity(0,{0})
    if phase=="QUALIFY":need(r["dependency_paths"]==[],"pure qualification dependency closure")
    else:
        binding=parse((source/"RUNTIME_BINDING.json").read_bytes())
        need(r["dependency_paths"]==binding["dependency_paths"],"same original numerical dependencies")
    need(all(Path(x).is_absolute() and Path(x).is_dir() for x in r["dependency_paths"]),
         "existing explicit dependency directories")
    resource.setrlimit(resource.RLIMIT_AS,(lim["memory_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(lim["cpu_hard_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    statv=os.statvfs(root.parent)
    need(statv.f_bavail*statv.f_frsize>=FREE_OUTPUT_BYTES,"bounded evidence disk admission")
    root.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(root.parent);syncdir(root)
    put(root,"OWNER_INTENT.json",{"request":identity(raw),"phase":phase,
      "owner":process_identity(os.getpid()),"limits":lim,"launch_attempted_upper_bound":1,
      "no_retry":True,"child_evidence_directory":r["evidence_directory"]})
    env=dict(os.environ)
    for k in THREAD_KEYS:env[k]="1"
    env["PYTHONDONTWRITEBYTECODE"]="1"
    boot="import sys,json;sys.path[:0]=json.loads(sys.argv[1]);sys.argv=['run_phase','--request',sys.argv[2],'--request-sha256',sys.argv[3],'--request-bytes',sys.argv[4]];from run_phase import main;main()"
    cmd=[str(py),"-I","-B","-c",boot,json.dumps([str(source),*r["dependency_paths"]]),
         a.request,a.sha256,str(a.bytes)]
    child=None;rc=None;error=None;kill_attempted=False;reap_error=None
    def alarm(*_):raise TimeoutError("owned phase finalization deadline")
    signal.signal(signal.SIGALRM,alarm)
    signal.alarm(max(1,int(begin+lim["outer_seconds"]-lim["owner_reap_seconds"]-1-time.monotonic())))
    try:
        with (root/"science.stdout").open("xb") as stdout,(root/"science.stderr").open("xb") as stderr:
            child=subprocess.Popen(cmd,cwd=root,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            put(root,"CHILD_STARTED.json",{"identity":process_identity(child.pid),
              "elapsed_seconds":time.monotonic()-begin,"argv":cmd})
            try:rc=child.wait(timeout=max(0.,begin+lim["owner_wait_seconds"]-time.monotonic()))
            except subprocess.TimeoutExpired:
                error="OWNED_CHILD_DEADLINE";kill_attempted=True
                os.killpg(child.pid,signal.SIGKILL)
                rc=child.wait(timeout=lim["owner_reap_seconds"])
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        if rc==0 and error is None:
            complete=Path(r["evidence_directory"])/"COMPLETE.json"
            complete_raw=observe(complete)
            cc=parse(complete_raw)
            rr=read(str(complete.parent/"RESULTS.json"),cc["results"],16*1024*1024)
            mm=read(str(complete.parent/"MANIFEST.json"),cc["manifest"],1024*1024)
            result=parse(rr);manifest=parse(mm)
            wanted=("PASS_15_DETERMINISTIC_COMPONENT_QUALIFICATIONS" if phase=="QUALIFY"
                    else "COMPLETE_FIXED_CB85_BELIEF_T6_FOUR_MODE_EVALUATION")
            need(cc["status"]==result["status"]==wanted and result["phase"]==phase
                 and result["request"]==identity(raw) and result["source_seal"]==r["source_seal"]
                 and manifest["files"]["RESULTS.json"]==cc["results"],
                 "complete bounded owned phase evidence")
            need(result["scientific_seconds"]<=lim["science_seconds"],
                 "scientific results accepted before fixed deadline")
        if time.monotonic()>begin+lim["outer_seconds"]-1:error="OWNER_COMPLETION_LATE"
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
    finally:
        signal.alarm(0)
        if child is not None and child.poll() is None:
            kill_attempted=True
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:rc=child.wait(timeout=lim["owner_reap_seconds"])
            except BaseException as exc:reap_error=type(exc).__name__+": "+str(exc)
        if child is not None and child.poll() is not None:rc=child.returncode
    reaped=bool(child is not None and child.poll() is not None)
    if not reaped:error=error or "CHILD_NOT_REAPED"
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={"status":"CHILD_SUCCEEDED" if rc==0 and error is None and reaped else "CHILD_FAILED_OR_INDETERMINATE",
      "phase":phase,"request":identity(raw),"exit_code":rc,"child_started":child is not None,
      "child_pid":None if child is None else child.pid,"kill_attempted":kill_attempted,
      "reaped":reaped,"reap_error":reap_error,"owner_wall_seconds":time.monotonic()-begin,
      "error":error,"child_evidence_directory":r["evidence_directory"],
      "partial_files_retained":True,"new_key_retry":False,
      "child_maxrss_KiB":usage.ru_maxrss,"child_user_CPU_seconds":usage.ru_utime,
      "child_system_CPU_seconds":usage.ru_stime}
    put(root,"OWNER_RESULT.json",result);print(json.dumps(result),flush=True)
    if result["status"]!="CHILD_SUCCEEDED":raise SystemExit(1)
if __name__=="__main__":main()

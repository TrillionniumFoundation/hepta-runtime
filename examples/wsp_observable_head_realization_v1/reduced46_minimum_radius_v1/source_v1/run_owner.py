"""One local owner, one waiting child, no retry; retain unknown signal cause."""
import argparse,os,resource,shutil,signal,subprocess,sys,time
from pathlib import Path
from capture_io import need,parse,canonical,record,file_pin
from reduced_common import process_identity,cgroup_observation,save_new,syncdir,load_request
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True);ap.add_argument("--request-sha256",required=True)
    args=ap.parse_args();here=Path(__file__).resolve().parent
    request,rpin,sealed=load_request(args.request,args.request_sha256,here)
    plan=parse((here/"PLAN.json").read_bytes());limits=plan["limits"]
    profile=parse((here/"EXECUTION_PROFILE.json").read_bytes())
    need(file_pin(Path(sys.executable).resolve())==profile["python_elf"],"fixed owner/child Python")
    available=sorted(os.sched_getaffinity(0));need(available,"one available CPU")
    os.sched_setaffinity(0,{available[0]})
    # Soft limits constrain the owner; inheritable hard ceilings permit the child.
    signal.signal(signal.SIGXCPU,signal.SIG_DFL)
    resource.setrlimit(resource.RLIMIT_AS,(limits["owner_address_space_bytes"],limits["address_space_bytes"]))
    resource.setrlimit(resource.RLIMIT_CPU,(limits["owner_CPU_seconds"],limits["CPU_seconds"]))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,)*2)
    def child_limits():
        resource.setrlimit(resource.RLIMIT_AS,(limits["address_space_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU,(limits["CPU_seconds"],)*2)
    output=Path(request["paths"]["output"])
    need(output.parent.is_dir() and not output.parent.is_symlink()
         and shutil.disk_usage(output.parent).free>=limits["minimum_free_disk_bytes"],"output parent/admission")
    output.mkdir(mode=0o700,exist_ok=False);syncdir(output.parent)
    started=time.monotonic();cpu=time.process_time();owner=process_identity()
    save_new(output/"OWNER_START.json",{"request":rpin,"source_seal":sealed,"owner":owner,
        "limits":limits,"affinity":[available[0]],"cgroup_before":cgroup_observation(),
        "maximum_new_children":1,"original_SIGKILL_cause_inferred":False})
    save_new(output/"ACTUAL_REQUEST.json",request)
    argv=[str(Path(sys.executable).resolve()),"-B",str(here/"run_reduced.py"),
          "--request",str(Path(args.request).resolve()),"--request-sha256",args.request_sha256]
    save_new(output/"SPAWN_INTENT.json",{"argv":argv,"request":rpin,"maximum_children":1,
        "possible_scientific_h_run_before_owner_GO":[0,0]})
    proc=None;exit_code=None;timeout=False;cleanup_kill=False;reaped=False;error=None;go_possible=False;timely=False
    stdout=stderr=None
    try:
        stdout=open(output/"child.stdout","xb");stderr=open(output/"child.stderr","xb")
        env=dict(os.environ);env["PYTHONDONTWRITEBYTECODE"]="1"
        for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS",
                  "VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS"):env[k]="1"
        proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=stdout,stderr=stderr,cwd=here,
                              env=env,start_new_session=True,preexec_fn=child_limits)
        resource.setrlimit(resource.RLIMIT_AS,(limits["owner_address_space_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU,(limits["owner_CPU_seconds"],)*2)
        child=process_identity(proc.pid)
        binding={"schema":"reduced46-owner-child-start-binding-v1","owner":owner,"child":child,
                 "request":rpin,"source_seal":sealed,"argv":argv}
        pin=save_new(output/"CHILD_BINDING.json",binding)
        # Persist uncertainty upper bound before the child can enter its scientific path.
        save_new(output/"GO_INTENT.json",{"binding":pin,"possible_h_run_if_interrupted":[0,1],
                 "owner_and_child_live_identity_checked":True})
        go_possible=True
        message=canonical({"binding_path":str(output/"CHILD_BINDING.json"),"binding_pin":pin})+"\n"
        proc.stdin.write(message.encode());proc.stdin.flush();proc.stdin.close()
        remaining=limits["owner_acceptance_seconds"]-(time.monotonic()-started)
        need(remaining>0,"positive owner acceptance reserve")
        try:
            exit_code=proc.wait(timeout=remaining);reaped=True
            timely=time.monotonic()-started<=limits["owner_acceptance_seconds"]
        except subprocess.TimeoutExpired:
            timeout=True
            os.killpg(proc.pid,signal.SIGKILL)
            try:exit_code=proc.wait(timeout=limits["reap_seconds"]);reaped=True
            except subprocess.TimeoutExpired:pass
    except BaseException as exc:
        error={"type":type(exc).__name__}
    finally:
        if proc is not None and not reaped:
            try:
                if proc.poll() is None:
                    cleanup_kill=True;os.killpg(proc.pid,signal.SIGKILL)
                exit_code=proc.wait(timeout=limits["reap_seconds"]);reaped=True
            except (ProcessLookupError,subprocess.TimeoutExpired):pass
        for f in (stdout,stderr):
            if f is not None:
                try:f.flush();os.fsync(f.fileno());f.close()
                except OSError:pass
        observed={}
        for name in ("science/RESULTS.json","science/OUTPUT_MANIFEST.json","science/COMPLETE.json",
                     "child.stdout","child.stderr"):
            path=output/name
            try:observed[name]=file_pin(path)
            except (OSError,ValueError):observed[name]=None
        completed=(exit_code==0 and timely and reaped and error is None
                   and observed["science/COMPLETE.json"] is not None)
        result={"schema":"reduced46-owner-result-v1",
            "status":"CHILD_COMPLETED_REQUIRES_CERTIFICATE_REVIEW" if completed else "FAILED_OR_UNKNOWN_NO_RETRY",
            "request":rpin,"source_seal":sealed,"owner":owner,"child_pid":None if proc is None else proc.pid,
            "returncode":exit_code,"reaped":reaped,"watchdog_kill_requested":timeout,
            "cleanup_kill_requested":cleanup_kill,
            "timely_observed_exit":timely,"error":error,"GO_may_have_reached_child":go_possible,
            "scientific_h_run_uncertainty_upper":1 if go_possible else 0,"files":observed,
            "wall_seconds":time.monotonic()-started,"owner_CPU_seconds":time.process_time()-cpu,
            "owner_ru_maxrss_KiB":int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
            "own_waited_children_ru_maxrss_KiB":int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss),
            "owner_started_only_one_child":True,
            "cgroup_after":cgroup_observation(),"SIGKILL_cause":"UNATTRIBUTED" if exit_code==-9 else None,
            "original_full_minradius_attempt_unchanged":True,"automatic_retry":False,
            "HIA_native_model_DP_candidate_calls":0}
        save_new(output/"OWNER_RESULT.json",result)
    return 0 if completed else 1
if __name__=="__main__":raise SystemExit(main())

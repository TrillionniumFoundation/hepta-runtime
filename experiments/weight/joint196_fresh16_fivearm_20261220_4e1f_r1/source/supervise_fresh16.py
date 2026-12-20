"""One owned worker, no retry. Guards total CPU/wall/output and observed RSS."""
from pathlib import Path
import argparse,json,math,os,resource,signal,subprocess,sys,time
from fresh16_support import ROOT,THREAD_KEYS,need,canonical,exclusive,sha
from evaluate_fresh16 import preflight,verify_manifests
def save(p,x):exclusive(p,canonical(x)+b"\n")
def main(a):
    started=time.monotonic()
    from pinned_parent_death_guard import install
    parent_guard=install(a.owner_pid)
    p,arms,_models,_known,profile,checks=preflight(a.protocol,a.expected_protocol_sha256)
    need(not (ROOT/"LAUNCH_INTENT.private.json").exists(),"single original invocation, including failed intent")
    need(p["execution_environment"]=="isolated_local_executor","actual execution environment")
    os.sched_setaffinity(0,profile["affinity"])
    cpu_limit=math.floor(600-time.process_time()-2);need(cpu_limit>0,"remaining total CPU allowance")
    python=p["python_executable"];need(str(Path(python).resolve())==profile["python_executable"]["path"],"actual interpreter identity")
    argv=[python,str(ROOT/"source/evaluate_fresh16.py"),"--protocol",str(Path(a.protocol).resolve()),
      "--expected-protocol-sha256",a.expected_protocol_sha256,"--supervisor-pid",str(os.getpid())]
    save(ROOT/"LAUNCH_INTENT.private.json",{"supervisor_pid":os.getpid(),"protocol_sha256":a.expected_protocol_sha256,
      "worker_argv":argv,"worker_CPU_rlimit_seconds":cpu_limit,"supervisor_CPU_reserve_seconds":2,"preflight":checks,
      "request_id":p["request_id"],"arms":arms,"new_entropy_before_child":0,"no_retry":True,"parent_guard":parent_guard})
    env=dict(os.environ);env.update({k:"1" for k in THREAD_KEYS});env["PYTHONDONTWRITEBYTECODE"]="1"
    def caps():
        resource.setrlimit(resource.RLIMIT_CPU,(cpu_limit,cpu_limit))
        resource.setrlimit(resource.RLIMIT_AS,(4294967296,4294967296))
        resource.setrlimit(resource.RLIMIT_FSIZE,(268435456,268435456))
    before=resource.getrusage(resource.RUSAGE_CHILDREN);termination=None
    with (ROOT/"WORKER.stdout").open("xb") as out,(ROOT/"WORKER.stderr").open("xb") as err:
        child=subprocess.Popen(argv,cwd=ROOT,env=env,stdout=out,stderr=err,start_new_session=True,preexec_fn=caps)
        save(ROOT/"LAUNCH_STARTED.private.json",{"pid":child.pid,"supervisor_pid":os.getpid(),"protocol_sha256":a.expected_protocol_sha256})
        while child.poll()is None:
            elapsed=time.monotonic()-started;rss=0
            try:
                for line in (Path('/proc')/str(child.pid)/'status').read_text().splitlines():
                    if line.startswith('VmRSS:'):rss=int(line.split()[1])*1024
            except FileNotFoundError:pass
            if elapsed>=900 or time.process_time()>600-cpu_limit or rss>2147483648:
                termination="total_wall_CPU_or_observed_RSS_cap";os.killpg(child.pid,signal.SIGTERM)
                try:child.wait(timeout=30)
                except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait()
                break
            try:child.wait(timeout=min(1,900-elapsed))
            except subprocess.TimeoutExpired:pass
        out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
    after=resource.getrusage(resource.RUSAGE_CHILDREN);child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    files=[x for x in (ROOT/'run').rglob('*') if x.is_file()] if (ROOT/'run').exists() else []
    files += [ROOT/n for n in ['WORKER.stdout','WORKER.stderr','LAUNCH_INTENT.private.json','LAUNCH_STARTED.private.json']]
    output_bytes=sum(x.stat().st_size for x in files);result_path=ROOT/'run/RESULT.json'
    worker=json.loads(result_path.read_bytes()) if result_path.exists() else None
    identity_error=None
    try:verify_manifests(p)
    except BaseException as err:identity_error=type(err).__name__+": "+str(err)
    total_cpu=time.process_time()+child_cpu
    final_wall=time.monotonic()-started
    passed=(child.returncode==0 and termination is None and identity_error is None and final_wall<=900 and total_cpu<=600 and output_bytes<=268435456-65536
      and after.ru_maxrss*1024<=2147483648 and worker is not None and worker.get('status')=='COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING')
    result={"status":"COMPLETE" if passed else "INCOMPLETE","exit_code":child.returncode,"termination":termination,
      "identity_recheck_error":identity_error,"protocol_sha256":a.expected_protocol_sha256,"worker_result_sha256":sha(result_path.read_bytes()) if result_path.exists() else None,
      "wall_seconds":final_wall,"worker_CPU_seconds":child_cpu,"supervisor_CPU_seconds":time.process_time(),
      "total_CPU_seconds":total_cpu,"science_stdio_and_launch_bytes_before_final_receipt":output_bytes,
      "worker_maxrss_bytes":after.ru_maxrss*1024,"one_worker_launch":True,"no_retry":True,"quality_admission":False,
      "incomplete_counts":"Use durable worker counters; killed in-flight operations are not assumed completed."}
    save(ROOT/'SUPERVISOR_RESULT.json',result);print(json.dumps(result,sort_keys=True));return 0 if passed else 1
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--protocol',required=True);ap.add_argument('--expected-protocol-sha256',required=True)
    ap.add_argument('--owner-pid',required=True,type=int)
    raise SystemExit(main(ap.parse_args()))

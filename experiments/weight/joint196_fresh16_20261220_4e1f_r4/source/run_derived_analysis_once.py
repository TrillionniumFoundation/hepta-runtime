"""One derived-analysis child; account through its real exit, no retry."""
import argparse,json,os,resource,signal,subprocess,sys,time
from pathlib import Path
from fresh16_support import ROOT,need,canonical,parse,sha,exclusive,read_pin,release_gate

def save(p,v):exclusive(p,canonical(v)+b"\n")
def main(a):
    started=time.monotonic();raw=Path(a.protocol).read_bytes()
    need(sha(raw)==a.expected_protocol_sha256,"approved final protocol");p=parse(raw);release_gate(p,ROOT)
    need(sha(Path(__file__).read_bytes())==p["analysis_launcher_pin"]["sha256"],"frozen outer accounting source")
    plan=parse(read_pin(p["analysis_lp_minus_r3_plan_pin"]))
    need(plan["external_accounting_launcher_pin"]["sha256"]==p["analysis_launcher_pin"]["sha256"],"plan binds actual launcher")
    need(not(ROOT/"analysis_lp_minus_r3").exists(),"one fresh derived analysis output")
    need(not(ROOT/"ANALYSIS_LAUNCH_INTENT.private.json").exists(),"one original attempt including failed intent")
    argv=[p["python_executable"],str(ROOT/"source/analyze_lp_minus_r3.py"),"--protocol",str(Path(a.protocol).resolve()),
      "--expected-protocol-sha256",a.expected_protocol_sha256]
    save(ROOT/"ANALYSIS_LAUNCH_INTENT.private.json",{"protocol_sha256":a.expected_protocol_sha256,"argv":argv,
      "one_child":True,"no_retry":True,"new_Actor_DP_RNG_calls":0})
    before=resource.getrusage(resource.RUSAGE_CHILDREN);termination=None
    env=dict(os.environ);env["PYTHONDONTWRITEBYTECODE"]="1"
    with(ROOT/"ANALYSIS_WORKER.stdout").open("xb")as out,(ROOT/"ANALYSIS_WORKER.stderr").open("xb")as err:
        child=subprocess.Popen(argv,cwd=ROOT,env=env,stdout=out,stderr=err,start_new_session=True)
        try:child.wait(timeout=max(0,90-(time.monotonic()-started)))
        except subprocess.TimeoutExpired:
            termination="derived_analysis_outer_wall_limit"
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            child.wait()
        out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    total_cpu=time.process_time()+child_cpu
    result_path=ROOT/"analysis_lp_minus_r3/RESULT.json"
    worker=parse(result_path.read_bytes())if result_path.exists()else None
    files=[x for x in (ROOT/"analysis_lp_minus_r3").rglob("*")if x.is_file()]if(ROOT/"analysis_lp_minus_r3").exists()else[]
    files += [ROOT/x for x in ("ANALYSIS_LAUNCH_INTENT.private.json","ANALYSIS_WORKER.stdout","ANALYSIS_WORKER.stderr")]
    size=sum(x.stat().st_size for x in files);wall=time.monotonic()-started
    passed=(child.returncode==0 and termination is None and wall<=90 and total_cpu<=60 and after.ru_maxrss*1024<=536870912
      and size<=67108864-65536 and worker is not None and worker.get("status")in("COMPLETE","NOT_APPLICABLE_THREE_ARMS"))
    receipt={"status":"COMPLETE"if passed else"INCOMPLETE","exit_code":child.returncode,"termination":termination,
      "protocol_sha256":a.expected_protocol_sha256,"child_RESULT_sha256":sha(result_path.read_bytes())if result_path.exists()else None,
      "child_status":worker.get("status")if worker else None,"child_CPU_seconds_through_exit":child_cpu,
      "supervisor_CPU_seconds_through_receipt_preparation":time.process_time(),"combined_CPU_seconds":total_cpu,
      "wall_seconds_through_exit_and_accounting":wall,"child_maxRSS_bytes":after.ru_maxrss*1024,
      "all_output_bytes_before_this_receipt":size,"cost_scope":"Entire analysis child including final Evidence writes; supervisor through receipt preparation",
      "quality_admission":False,"one_child_launch":True,"new_Actor_DP_RNG_calls":0,"no_retry":True}
    save(ROOT/"ANALYSIS_SUPERVISOR_RESULT.json",receipt);print(json.dumps(receipt,sort_keys=True));return 0 if passed else 1
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--expected-protocol-sha256",required=True)
    raise SystemExit(main(ap.parse_args()))

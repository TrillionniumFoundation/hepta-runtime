"""One bounded retained-reference execution; no provider dispatch."""
import argparse,hashlib,json,os,platform,resource,signal,stat,sys,time,traceback
from pathlib import Path
def encode(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def ident(x):return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest()}
def read(p,limit):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_size>limit:raise ValueError("bounded regular file")
        with os.fdopen(os.dup(fd),"rb") as h:x=h.read(limit+1)
        b=os.fstat(fd)
        if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns):
            raise ValueError("changed file")
        return x
    finally:os.close(fd)
def syncdir(p):
    d=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
def write(p,raw):
    with open(p,"xb") as h:h.write(raw);h.flush();os.fsync(h.fileno())
    syncdir(p.parent)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--binding",required=True)
    ap.add_argument("--output",required=True);args=ap.parse_args()
    here=Path(__file__).resolve().parent
    sr=read(here/"SOURCE_SEAL.json",131072);seal=json.loads(sr)
    for name,pin in seal["files"].items():
        if "/" in name or name in (".","..") or ident(read(here/name,131072))!=pin:
            raise ValueError("source seal mismatch")
    from prepare_reference import prepare,parse
    from axis_sweep import sweep_three
    pr=read(here/"PROTOCOL_FROZEN.json",131072);protocol=parse(pr)
    pins=parse(read(here/"INPUT_IDENTITIES.json",131072))
    br=read(Path(args.binding),131072);b=parse(br)
    if b["source_seal"]!=ident(sr) or b["protocol"]!=ident(pr):
        raise ValueError("binding source/protocol")
    if b["execute_reference_sweep_once"] is not True or b["production_effects"] is not False:
        raise ValueError("reference-only effect authority")
    exe=read(Path("/proc/self/exe").resolve(),32*1024*1024)
    if ident(exe)!=b["execution_context"]["python_executable"]:
        raise ValueError("executable identity")
    if sys.implementation.name!="cpython" or sys.version_info[:2] not in ((3,12),(3,13)):
        raise ValueError("supported exact-arithmetic Python")
    cpu=b["execution_context"]["cpu"]
    if type(cpu) is not int or cpu not in os.sched_getaffinity(0):raise ValueError("owned CPU")
    os.sched_setaffinity(0,{cpu})
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(180,180))
    out=Path(args.output)
    if not out.is_absolute():raise ValueError("absolute exclusive output")
    out.mkdir(mode=0o700);syncdir(out.parent);(out/"private").mkdir(mode=0o700);syncdir(out)
    t0=time.monotonic();c0=time.process_time()
    progress={"input_reads_started":0,"input_reads_completed":0,"axes_started":0,"axes_completed":0,
              "event_records":0,"event_bytes":0,"model_calls":0,"solver_calls":0,"DP_calls":0,
              "native_calls":0,"candidate_checkpoint_writes":0,"gradient_updates":0}
    def timeout(s,f):raise TimeoutError("225s final process alarm")
    signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,225)
    def check():
        if time.monotonic()-t0>210:raise TimeoutError("210s scientific acceptance deadline")
    def save(n,x):write(out/n,encode(x))
    streams={};axis_ids={};code=1
    def emit_factory(a):
        h=open(out/"private"/f"AXIS_{a}_REGIONS.jsonl","xb");streams[a]=h
        def emit(r):
            raw=(json.dumps(r,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
            progress["event_records"]+=1;progress["event_bytes"]+=len(raw)
            if progress["event_bytes"]>64*1024*1024:raise ValueError("private region evidence cap")
            h.write(raw)
        return emit
    def done(r):
        a=r["axis_action"];h=streams.pop(a);h.flush();os.fsync(h.fileno());h.close()
        raw=encode(r);write(out/"private"/f"AXIS_{a}.json",raw);axis_ids[str(a)]=ident(raw)
        save(f"AXIS_{a}_COMPLETED.json",{"axis":a,"private_result":ident(raw),
            "reference_gain_exact":r["stored_binary64_reference_axis_max_gain_exact"],
            "counts":r["counts"],"actual_model_called":False})
    try:
        save("STARTED.json",{"binding":ident(br),"protocol":ident(pr),"source_seal":ident(sr),
            "python":{"version":list(sys.version_info[:3]),"executable":ident(exe)},
            "platform":platform.uname()._asdict(),"cpu_affinity":sorted(os.sched_getaffinity(0)),
            "production_effects":False})
        problem,audit,status=prepare(b,pins,check,progress);save("INPUT_AUDIT.json",audit)
        if problem is None:
            check();accepted=time.monotonic()-t0
            result={"status":status,"no_reference_optimum_claim":True,
                    "actual_A_no_change_still_feasible":True,"anchored_substitution_performed":False}
        else:
            r=sweep_three(problem,check,emit_factory,done,progress)
            check();accepted=time.monotonic()-t0
            result={"status":r["status"],"maximum_reference_gain_exact":r["maximum_reference_gain_exact"],
                "selected_axis_action":r["selected_axis_action"],
                "axes":[{"axis_action":a["axis_action"],"counts":a["counts"],
                    "continuous_gain_exact":a["continuous_reference_axis_max_gain_exact"],
                    "stored_word_gain_exact":a["stored_binary64_reference_axis_max_gain_exact"],
                    "strict_positive":a["strict_positive"],"private_result":axis_ids[str(a["axis_action"])]}
                    for a in r["axes"]]}
        result.update(schema="fixed-H-three-bias-reference-result-v1",
            scientific_acceptance_elapsed_seconds=accepted,CPU_seconds=time.process_time()-c0,
            counts=progress,candidate_encoded=False,actual_F64_axis_optimum_proven=False,
            global_Q147_NDU_optimality=False,risk_acceptance=False,
            all_data_development_exposed=True,production_effects=False)
        save("RESULTS.json",result)
        save("COMPLETE.json",{"RESULTS":ident(encode(result)),"status":result["status"],
            "scientific_acceptance_elapsed_seconds":accepted,
            "COMPLETE_finalization_may_follow_210s":True,"process_alarm_seconds":225,
            "external_owner_must_require_exit0_by_seconds":240,"production_adoption":False})
        code=0
    except BaseException as e:
        try:save("FAILURE.json",{"exception_type":type(e).__name__,"message":str(e),
            "elapsed_seconds":time.monotonic()-t0,"counts":progress,"retry_permitted":False})
        except BaseException:pass
        traceback.print_exc()
    finally:
        for h in streams.values():
            try:h.flush();os.fsync(h.fileno());h.close()
            except BaseException:pass
        signal.setitimer(signal.ITIMER_REAL,0)
    return code
if __name__=="__main__":sys.exit(main())

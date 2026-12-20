"""Bounded source preparation only: exact constants once and HIA text once."""
from pathlib import Path
import ast, contextlib, hashlib, json, os, resource, runpy, signal, sys, time

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/"source"
RUN=ROOT/"source_preparation_run_v1"

def pin(path):
    s=path.lstat()
    if not path.is_file() or path.is_symlink() or s.st_nlink!=1:
        raise ValueError("regular single-link source required: "+str(path))
    b=path.read_bytes()
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}

def new_json(path,value):
    with path.open("x",encoding="utf-8") as f:
        json.dump(value,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n");f.flush();os.fsync(f.fileno())

def verify(p):
    expected=p["source_pins"]
    actual={x.name:pin(x) for x in sorted(SOURCE.glob("*.py"))}
    if actual!=expected:
        raise ValueError("entire frozen Python source set differs")
    if pin(Path(__file__))!=p["driver"]:
        raise ValueError("source preparation driver differs")
    if pin(Path(p["python"]["path"]))!=p["python"]["pin"]:
        raise ValueError("Python executable differs")
    for x in sorted(SOURCE.glob("*.py")):
        ast.parse(x.read_bytes(),filename=str(x))
    return actual

def main():
    wall=time.monotonic();cpu=time.process_time()
    raw=(ROOT/"SOURCE_PREPARATION_PROTOCOL.json").read_bytes()
    p=json.loads(raw)
    if p["scientific_key"]!="wsp601614-b49-chain-source-preparation-20261220-v1":
        raise ValueError("fixed source-preparation key")
    before=verify(p)
    generated=p["new_output_files"]
    if any((SOURCE/n).exists() for n in generated):
        raise ValueError("prior preparation output exists; reconcile only")
    RUN.mkdir(mode=0o700)
    new_json(RUN/"CLAIM.json",{"scientific_key":p["scientific_key"],"protocol_sha256":hashlib.sha256(raw).hexdigest(),
        "automatic_retry":False,"pid":os.getpid(),"new_kernel_native_model_or_solver_calls":0})
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_CPU,(5,6))
    resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(4*1024*1024,4*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    os.sched_setaffinity(0,{8})
    signal.alarm(15)
    counts={"constant_derivations_started":0,"constant_derivations_completed":0,
            "HIA_text_emissions_started":0,"HIA_text_emissions_completed":0,
            "compiler_native_model_DP_solver_calls":0}
    failure=None
    try:
        for stem,field in (("emit_constants_once","constant_derivations"),("emit_source_once","HIA_text_emissions")):
            new_json(RUN/(stem+".intent.json"),{"module":stem,"frozen_source":p["source_pins"][stem+".py"],"ordinal":1})
            counts[field+"_started"]+=1
            with (RUN/(stem+".stdout")).open("x") as stdout,(RUN/(stem+".stderr")).open("x") as stderr:
                with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                    runpy.run_path(str(SOURCE/(stem+".py")),run_name="__main__")
                stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
            counts[field+"_completed"]+=1
        after=verify(p)
        if before!=after:
            raise ValueError("source mutation during preparation")
        outputs={n:pin(SOURCE/n) for n in generated}
    except BaseException as e:
        failure={"type":type(e).__name__,"message":str(e)}
        outputs={n:pin(SOURCE/n) for n in generated if (SOURCE/n).exists()}
    finally:
        signal.alarm(0)
    result={"schema":"hepta.b49-chain.source-preparation-result.v1",
        "passed":failure is None,"source_only":True,"counts":counts,"error":failure,
        "CPU_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-wall,
        "maxrss_KiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "actual_affinity":sorted(os.sched_getaffinity(0)),"generated":outputs,
        "all_frozen_input_pins_unchanged":verify(p)==before,
        "native_or_model_qualification":False,"candidate_quality_passed":False,"production_eligible":False}
    new_json(RUN/"RESULT.json",result)
    print(json.dumps(result,sort_keys=True))
    if failure:
        raise SystemExit(1)

if __name__=="__main__":
    main()


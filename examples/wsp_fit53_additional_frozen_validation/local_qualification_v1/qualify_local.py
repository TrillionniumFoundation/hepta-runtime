"""Once-only local qualification of frozen public sources; no retained model input."""
from pathlib import Path
import ast,hashlib,json,os,platform,resource,runpy,signal,sys,time
START=time.monotonic()
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"source_v1"
OUT=ROOT/"local_qualification_v1/evidence"
def need(x,m):
    if not x:raise ValueError(m)
def sha(x):return hashlib.sha256(x).hexdigest()
def save(p,x):
    raw=(json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return {"bytes":len(raw),"sha256":sha(raw)}
def timeout(sig,frame):raise TimeoutError("20-second public source qualification deadline")
resource.setrlimit(resource.RLIMIT_CPU,(10,12))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
if hasattr(os,"sched_getaffinity"):os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,20)
os.umask(0o077)
OUT.mkdir(parents=True,exist_ok=False)
try:
    binding_raw=(SOURCE/"LOCAL_SOURCE_BINDING.json").read_bytes()
    binding=json.loads(binding_raw)
    need(binding["source_commit"]=="d44203fde01204bad3f7db15653630e21a967f1a" and len(binding["files"])==22,"original frozen sources")
    for f in binding["files"]:
        raw=(SOURCE/f["path"]).read_bytes()
        need(len(raw)==f["bytes"] and sha(raw)==f["sha256"],"source identity "+f["path"])
    py=[f for f in binding["files"] if f["path"].endswith(".py")]
    need(len(py)==13,"source Python count")
    for f in py:ast.parse((SOURCE/f["path"]).read_text(),filename=f["path"])
    sys.path.insert(0,str(SOURCE))
    sys.argv=[str(SOURCE/"QUALIFY_RISK_TOY.py"),"--output",str(OUT/"risk_toy")]
    runpy.run_path(sys.argv[0],run_name="__main__")
    actual=(OUT/"risk_toy/RESULT.json").read_bytes();result=json.loads(actual)
    need(result["status"]=="PASS_EIGHT_TINY_ARITHMETIC_CHECKS" and len(result["checks"])==8 and all(c["passed"] for c in result["checks"]),"eight actual arithmetic checks")
    need(not any(n in sys.modules for n in ("numpy","scipy","torch")),"no numerical package imports")
    report={"schema":"wsp-additional32-local-source-qualification-v1","status":"PASS_EXACT_SOURCES_AST_AND_EIGHT_RISK_CHECKS",
        "original_source_commit":binding["source_commit"],"source_files":22,"source_bytes":sum(f["bytes"] for f in binding["files"]),
        "AST_files":13,"toy_checks":8,"toy_value_passes":1,"toy_distribution_passes":1,"new_schedules":0,
        "retained_model_or_graph_inputs":0,"model_calls":0,"solver_calls":0,"native_calls":0,"cloud_dispatch":0,
        "ROG_preparation_completed":False,"original_failed_transport_job":"1a2778a6bab-10ced-1c28b",
        "reason_for_local_only_scope":"Original SSH proxy failed before connection/authentication; no remote source ran. Private candidate preparation remains pending.",
        "source_binding":{"bytes":len(binding_raw),"sha256":sha(binding_raw)},"toy_result":{"bytes":len(actual),"sha256":sha(actual)},
        "numeric_environment":{"python":sys.version,"platform":platform.platform(),"affinity":sorted(os.sched_getaffinity(0)) if hasattr(os,"sched_getaffinity") else None},
        "elapsed_seconds":time.monotonic()-START,"retry":False,"science_quality_or_generalization_claim":False}
    need(report["elapsed_seconds"]<20,"bounded qualification completion")
    identity=save(OUT/"ROOT_RESULT.json",report)
    print(json.dumps({"status":report["status"],"result":identity,"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
except BaseException as e:
    try:save(OUT/"FAILURE.json",{"status":"FAILED_SOURCE_QUALIFICATION","type":type(e).__name__,"message":str(e),"retry":False})
    except BaseException:pass
    raise
finally:signal.setitimer(signal.ITIMER_REAL,0)

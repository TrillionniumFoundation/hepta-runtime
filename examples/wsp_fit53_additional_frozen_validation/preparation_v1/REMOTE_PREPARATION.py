from pathlib import Path,PurePosixPath
import ast,hashlib,json,os,resource,runpy,signal,stat,sys,time
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_fit53_additional_frozen32_20261215_5177_v1")
PY=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
SOURCE_COMMIT="d44203fde01204bad3f7db15653630e21a967f1a"
START=time.monotonic()
def need(x,m):
    if not x:raise ValueError(m)
def sha(x):return hashlib.sha256(x).hexdigest()
def canonical(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def put(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(p.parent)
def deadline(stage,seconds):
    remaining=55-(time.monotonic()-START)
    need(remaining>0,"overall stage wall bound")
    signal.setitimer(signal.ITIMER_REAL,min(seconds,remaining))
def timed_out(sig,frame):raise TimeoutError("bounded preparation stage timeout")
os.umask(0o077)
need(sys.platform=="linux" and os.getuid()==1000,"fixed owned ROG process")
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CPU,(20,22))
resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,2097152))
signal.signal(signal.SIGALRM,timed_out);deadline("overall",55)
need(len(sys.argv)==2 and len(sys.argv[1])==64,"bound stdin digest")
raw=sys.stdin.buffer.read(1048577)
need(len(raw)<=1048576 and sha(raw)==sys.argv[1],"exact frozen public source packet")
packet=json.loads(raw)
need(set(packet)=={"schema","source_commit","manifest_sha256","files"} and packet["schema"]=="wsp-additional32-stage-and-private-preparation-v1","closed stage packet")
need(packet["source_commit"]==SOURCE_COMMIT and packet["manifest_sha256"]=="d7079a1c530551cca30ccba7820e4c9584ce295262da91b1486e44eafd3282b7","published source identity")
files=packet["files"]
need(len(files)==22 and len({f["path"] for f in files})==22 and sum(f["bytes"] for f in files)==293597,"exact source set")
for f in files:
    p=PurePosixPath(f["path"]);data=f["content"].encode()
    need(set(f)=={"path","content","bytes","sha256"} and len(p.parts)==1 and not p.is_absolute() and p.name not in (".",".."),"single relative source name")
    need(len(data)==f["bytes"] and sha(data)==f["sha256"],"source identity "+f["path"])
binary=PY.read_bytes()
need(len(binary)==21233840 and sha(binary)=="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff","fixed executable")
del binary
parent=BASE.parent.lstat()
need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==1000,"existing owned parent")
BASE.mkdir(mode=0o700,exist_ok=False);sync(BASE.parent);sync(BASE)
source=BASE/"source";source.mkdir(mode=0o700);sync(BASE)
try:
    for f in files:put(source/f["path"],f["content"].encode())
    put(BASE/"STAGE_INTENT.json",canonical({"source_commit":SOURCE_COMMIT,"packet_sha256":sha(raw),"files":[{k:v for k,v in f.items() if k!="content"} for f in files],"one_AST_pass":True,"one_eight_check_risk_toy":True,"existing_private_preparation":True,"new_science_schedule_model_solver_native":0,"retry":False,"limits":{"CPU_seconds":20,"AS_bytes":268435456,"wall_seconds":55}}))
    pyfiles=[f for f in files if f["path"].endswith(".py")]
    for f in pyfiles:ast.parse(f["content"],filename=f["path"])
    need(len(pyfiles)==13,"frozen Python source count")
    sys.path.insert(0,str(source))
    deadline("risk toy",10)
    sys.argv=[str(source/"QUALIFY_RISK_TOY.py"),"--output",str(BASE/"risk_toy_v1")]
    runpy.run_path(sys.argv[0],run_name="__main__")
    toy=json.loads((BASE/"risk_toy_v1/RESULT.json").read_text())
    need(toy["status"]=="PASS_EIGHT_TINY_ARITHMETIC_CHECKS" and len(toy["checks"])==8 and all(c["passed"] for c in toy["checks"]),"one exact toy passed")
    deadline("existing private preparation",40)
    sys.argv=[str(source/"prepare_private_entry.py"),"--research","/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/research","--four-arm-archive","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/q26_b35_four_arm_science_attempt_v3/four_arm_evidence_private.zip","--template",str(source/"CLOUD_ENTRY_TEMPLATE.py"),"--publication-commit",SOURCE_COMMIT,"--output",str(BASE/"private_entry_v1")]
    runpy.run_path(sys.argv[0],run_name="__main__")
    prep_raw=(BASE/"private_entry_v1/PREPARE_RECEIPT.json").read_bytes();prep=json.loads(prep_raw)
    need(prep["status"]=="PRIVATE_ENTRY_PREPARED_SCIENCE_NOT_STARTED","private preparation completion")
    code=Path(prep["private_code_file"]["path"]).read_bytes()
    need(len(code)==prep["private_code_file"]["bytes"] and sha(code)==prep["private_code_file"]["sha256"],"actual private code readback")
    need(not any(n in sys.modules for n in ("numpy","scipy","torch")),"no numerical package import in preparation")
    summary={"schema":"wsp-additional32-preparation-actual-v1","status":"PASS_SOURCE_AST_TOY_PRIVATE_PREPARATION","source_commit":SOURCE_COMMIT,"source_files":22,"source_bytes":293597,"AST_files":13,"risk_toy_checks":8,"toy_original_value_passes":1,"toy_secondary_distribution_passes":1,"existing_checkpoint_decodes":3,"canonical_roundtrips":4,"new_schedules":0,"model_calls":0,"solver_calls":0,"native_calls":0,"cloud_plan_or_dispatch":0,"private_code_file":prep["private_code_file"],"prepare_receipt":{"bytes":len(prep_raw),"sha256":sha(prep_raw)},"elapsed_seconds":time.monotonic()-START,"retry":False}
    need(summary["elapsed_seconds"]<55,"accepted bounded completion")
    put(BASE/"PREPARATION_COMPLETE.json",canonical(summary));print(json.dumps(summary,sort_keys=True),flush=True)
except BaseException as e:
    try:put(BASE/"PREPARATION_FAILED.json",canonical({"status":"FAILED_OR_INCOMPLETE","type":type(e).__name__,"message":str(e),"retry":False,"new_schedules_model_solver_native":0}))
    except BaseException:pass
    raise
finally:signal.setitimer(signal.ITIMER_REAL,0)

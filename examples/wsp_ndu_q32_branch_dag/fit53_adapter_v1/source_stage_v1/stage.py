"""Create only the frozen adapter source; no source imports or scientific reads."""
import hashlib,json,os,resource,signal,sys,time
from pathlib import Path
START=time.monotonic()
signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,20)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(268435456,)*2);resource.setrlimit(resource.RLIMIT_CPU,(5,)*2)
resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,)*2);os.umask(0o077)
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_fit53_q32_retained_adapter_20261215_5177_v1")
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def sync(p):
    fd=os.open(p,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
raw=sys.stdin.buffer.read(262145)
need(len(raw)<=262144 and sha(raw)==sys.argv[1],"frozen source packet")
p=json.loads(raw)
need(set(p)=={"schema","publication_commit","files"} and p["schema"]=="wsp-fit53-adapter-source-stage-v1","closed stage packet")
need(p["publication_commit"]=="653dad0f2b42af8df638fa8c5256e49389ab5b00","immutable source publication")
need(set(p["files"])==set(["common.py","retained.py","encode.py","authority.py","measure.py","run_adapter.py","RETAINED_PINS.json","PROTOCOL_FROZEN.json"]),"exact eight source files")
for name,spec in p["files"].items():
    b=spec["content"].encode()
    need(Path(name).name==name and len(b)==spec["bytes"] and sha(b)==spec["sha256"],"source identity")
need(BASE.parent.resolve(strict=True)==BASE.parent,"existing canonical parent")
v=os.statvfs(BASE.parent);need(v.f_bavail*v.f_frsize>=268435456,"256MiB source admission")
BASE.mkdir(mode=0o700,exist_ok=False);sync(BASE.parent)
source=BASE/"source";source.mkdir(mode=0o700);sync(BASE)
records={}
for name,spec in p["files"].items():
    b=spec["content"].encode()
    with (source/name).open("xb") as f:
        need(f.write(b)==len(b),"source full write");f.flush();os.fsync(f.fileno())
    sync(source);again=(source/name).read_bytes()
    need(again==b,"complete source readback")
    records[name]={"bytes":len(b),"sha256":sha(b)}
r={"schema":"wsp-fit53-adapter-source-stage-result-v1","status":"SOURCE_STAGED_NO_SCIENCE","publication_commit":p["publication_commit"],"packet_sha256":sys.argv[1],"files":records,"file_count":len(records),"imports_AST_model_native_DP_checkpoint_solver":0,"wall_seconds":time.monotonic()-START,"no_retry":True}
b=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode()
with (BASE/"STAGING_RESULT.json").open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
sync(BASE);need((BASE/"STAGING_RESULT.json").read_bytes()==b,"stage receipt readback")
print(json.dumps(r,sort_keys=True),flush=True)

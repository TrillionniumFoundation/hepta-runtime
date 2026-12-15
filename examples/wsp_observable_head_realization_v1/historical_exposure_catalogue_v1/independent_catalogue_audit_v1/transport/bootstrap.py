"""Existing H binary-write carrier, create-only source stage and one retained catalogue internal audit."""
from pathlib import Path
import ast,hashlib,json,os,resource,signal,stat,sys,time,runpy
ROOT=Path("/home/qian-qi/wsp_history_catalogue_independent_20261215_5177_v1")
CARRIER=Path("/home/qian-qi/wsp_history_catalogue_independent_20261215_5177_v1.carrier.json")
PIN={"bytes":30806,"sha256":"232da6022c2ef3fb3b18eebd1e5250d52af12359faffc21881a6979b903c2784"}
def need(x,m):
    if not x:raise ValueError(m)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def save(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    need(p.read_bytes()==b,"new source readback")
def alarm(*_):raise TimeoutError("whole stage/catalogue-audit alarm")
os.umask(0o077)
need(0 in os.sched_getaffinity(0),"one existing CPU")
os.sched_setaffinity(0,{0})
resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,128*1024**2))
resource.setrlimit(resource.RLIMIT_CPU,(10,10))
signal.signal(signal.SIGALRM,alarm);signal.alarm(25)
need(CARRIER.is_absolute() and not CARRIER.is_symlink() and CARRIER.stat().st_size==PIN["bytes"]<=1024**2,"small exact carrier")
before=CARRIER.stat();raw=CARRIER.read_bytes();after=CARRIER.stat()
need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
     (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and identity(raw)==PIN,"stable whole carrier")
c=json.loads(raw)
need(c["schema"]=="independent-history-catalogue-audit-carrier-v1" and c["root"]==str(ROOT),"fixed namespace")
allowed={"source_v1/audit_catalogue.py","source_v1/INPUT_PINS.json","source_v1/PROTOCOL_FROZEN.json","control/REQUEST.json"}
need(len(c["files"])==4 and {f["path"] for f in c["files"]}==allowed,"four exact source/control files")
v=os.statvfs(ROOT.parent);need(v.f_bavail*v.f_frsize >=16*1024**2,"16MiB reserve")
ROOT.mkdir(mode=0o700,parents=False,exist_ok=False);(ROOT/"source_v1").mkdir(mode=0o700);(ROOT/"control").mkdir(mode=0o700)
written={}
for f in c["files"]:
    b=f["content"].encode();need(identity(b)=={"bytes":f["bytes"],"sha256":f["sha256"]},"source/control carrier pin")
    if f["path"].endswith(".py"):ast.parse(b,filename=f["path"])
    save(ROOT/f["path"],b);written[f["path"]]=identity(b)
save(ROOT/"STAGING_RECEIPT.json",(json.dumps({"status":"SOURCE_BYTES_STAGED","files":written,"carrier":PIN,
    "scientific_calls":0,"old_attempt_touched":False},sort_keys=True,separators=(",",":"))+"\n").encode())
r=written["control/REQUEST.json"]
sys.argv=["audit_catalogue","--request",str(ROOT/"control/REQUEST.json"),"--bytes",str(r["bytes"]),"--sha256",r["sha256"]]
runpy.run_path(str(ROOT/"source_v1/audit_catalogue.py"),run_name="__main__")

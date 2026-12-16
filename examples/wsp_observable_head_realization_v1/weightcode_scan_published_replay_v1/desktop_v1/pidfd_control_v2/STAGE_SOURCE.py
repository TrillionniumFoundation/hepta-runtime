"""Create-only source metadata stage; no target-module import or process launch."""
import ast,hashlib,json,os,resource,signal,stat,sys,time
from pathlib import Path

DEST=Path("/home/qian-qi/wsp_weightcode_scan_replay_desktop_source_20261215_5177_pidfd_v2")
EXPECTED_BYTES=174111
EXPECTED_SHA="e6387bf0380addae06ef5bcd5aa52b8e290955d7085685305d0bf30b88145d33"
def need(ok,message):
    if not ok: raise RuntimeError(message)
def unique(pairs):
    obj={}
    for key,value in pairs:
        need(key not in obj,"duplicate JSON key")
        obj[key]=value
    return obj
def digest(raw): return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def lower(which,soft,hard):
    a,b=resource.getrlimit(which)
    nh=hard if b==resource.RLIM_INFINITY else min(hard,b)
    ns=min(soft,nh) if a==resource.RLIM_INFINITY else min(soft,nh,a)
    need(ns>0,"inherited stage resource unavailable")
    resource.setrlimit(which,(ns,nh))
def put(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:
        out.write(raw);out.flush();os.fsync(out.fileno())
    need(path.read_bytes()==raw,"source byte readback")
start=time.monotonic()
need(sys.platform=="linux" and 0 in os.sched_getaffinity(0),"boundLinuxCPU0")
os.sched_setaffinity(0,{0})
lower(resource.RLIMIT_AS,128<<20,128<<20)
lower(resource.RLIMIT_CPU,10,11)
lower(resource.RLIMIT_FSIZE,1<<20,1<<20)
signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError("source stage15s")))
signal.alarm(15)
raw=sys.stdin.buffer.read((1<<20)+1)
need(len(raw)==EXPECTED_BYTES and hashlib.sha256(raw).hexdigest()==EXPECTED_SHA,"exact source packet")
packet=json.loads(raw,object_pairs_hook=unique)
need(packet["schema"]=="hepta.weightcode_scan.desktop_control_source_packet_v2"
     and packet["source_directory"]==str(DEST) and len(packet["files"])==12,"fixed source packet")
files={}
for item in packet["files"]:
    name=item["path"]
    need(type(name) is str and name and name not in (".","..") and "/" not in name
         and "\\" not in name and "\0" not in name and name not in files,"flat regular source name")
    data=item["content"].encode("utf-8")
    need(len(data)<=256<<10 and digest(data)=={k:item[k] for k in ("bytes","sha256")},"source member pin")
    files[name]=data
need(sum(map(len,files.values()))<=512<<10,"bounded source total")
seal=json.loads(files["SOURCE_SEAL.json"],object_pairs_hook=unique)
need({x["path"] for x in seal["files"]}==set(files)-{"SOURCE_SEAL.json"},"complete sealed source members")
for item in seal["files"]:
    need(digest(files[item["path"]])=={k:item[k] for k in ("bytes","sha256")},"sealed source identity")
python_files=sorted(name for name in files if name.endswith(".py"))
for name in python_files: ast.parse(files[name],filename=name)
need(not DEST.exists() and not DEST.is_symlink(),"create-only new source")
DEST.mkdir(mode=0o700);sync(DEST.parent)
for name,data in sorted(files.items()): put(DEST/name,data)
sync(DEST)
need({p.name for p in DEST.iterdir()}==set(files),"exact staged source set")
receipt={"schema":"hepta.weightcode_scan.pidfd_control_source_stage_v2","status":"SOURCE_STAGED_NO_SCIENCE",
 "source_directory":str(DEST),"source_packet":digest(raw),"source_seal":digest(files["SOURCE_SEAL.json"]),
 "source_files":{n:digest(v) for n,v in sorted(files.items())},"AST_only_files":python_files,
 "AST_count":len(python_files),"scientific_module_imports":0,"child_launches":0,"model_calls":0,
 "source_retries_allowed":False,"wall_seconds":time.monotonic()-start}
rp=DEST.parent/(DEST.name+".STAGED.json")
out=(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
put(rp,out);sync(rp.parent)
signal.alarm(0)
print(json.dumps({"status":receipt["status"],"receipt_path":str(rp),"receipt":digest(out)},sort_keys=True))

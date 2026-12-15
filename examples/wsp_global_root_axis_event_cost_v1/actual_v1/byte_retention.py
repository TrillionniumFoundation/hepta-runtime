from pathlib import Path
import sys,json,hashlib,os,stat,zipfile,time,resource
ROOT=Path("/home/qian-qi/wsp_global_axis_event_cost_20261215_5177_v1")
OUT=ROOT/"retention_v1"
def need(x,s):
    if not x:raise ValueError(s)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def enc(o):return (json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\n").encode()
def read(p,expected=None):
    need(p.is_absolute() and p.resolve(strict=True)==p,"real absolute original")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size<=2<<20,"bounded regular original")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read((2<<20)+1)
        z=os.fstat(fd);key=lambda q:(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
        need(key(a)==key(z)==key(p.lstat()),"original stable")
        if expected is not None:need(pin(b)==expected,"original identity")
        return b
    finally:os.close(fd)
def put(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    return pin(b)
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
start=time.monotonic();cpu=time.process_time()
resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
resource.setrlimit(resource.RLIMIT_CPU,(15,15))
config=json.loads(sys.stdin.buffer.read(65536))
need(config["schema"]=="axis-original-byte-retention-v1","config")
need(not OUT.exists(),"create-only retention")
public={};private={};ledger=[]
for phase,cpin in config["phases"].items():
    run=ROOT/phase;e=run/"evidence"
    cb=read(e/"COMPLETE.json",cpin);complete=json.loads(cb)
    mb=read(e/"MANIFEST.json",complete["manifest"]);manifest=json.loads(mb)
    need(complete["results"]==manifest["files"]["RESULTS.json"],"complete result manifest")
    originals={name:read(e/name,rec) for name,rec in manifest["files"].items()}
    originals["MANIFEST.json"]=mb;originals["COMPLETE.json"]=cb
    names={"evidence/"+name for name in originals}
    for name,b in originals.items():
        rel=phase+"/evidence/"+name
        (private if name.startswith("private/") else public)[rel]=b
    for name in ("OWNER_INTENT.json","CHILD_STARTED.json","OWNER_RESULT.json","science.stdout","science.stderr"):
        b=read(run/name);public[phase+"/"+name]=b;names.add(name)
    found={str(p.relative_to(run)) for p in run.rglob("*") if p.is_file()}
    need(found==names,"all original run files covered")
    owner=json.loads(public[phase+"/OWNER_RESULT.json"])
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"] and owner["exit_code"]==0,"closed original owner")
for name,rec in config["root_files"].items():
    public["workflow/"+name]=read(ROOT/name,rec)
OUT.mkdir(mode=0o700);sync(ROOT)
for visibility,data in (("public",public),("private",private)):
    path=OUT/(visibility.upper()+"_ORIGINALS.zip")
    with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,b in sorted(data.items()):
            item=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));item.compress_type=zipfile.ZIP_DEFLATED;item.external_attr=0o100600<<16
            z.writestr(item,b)
    with path.open("rb") as f:os.fsync(f.fileno())
    raw=path.read_bytes();rec=pin(raw)
    with zipfile.ZipFile(path,"r") as z:
        need(set(z.namelist())==set(data),"full archive members")
        for name,b in data.items():need(z.read(name)==b,"archive readback original")
    ledger.append({"visibility":visibility,"archive":str(path),"identity":rec,"files":{n:pin(b) for n,b in sorted(data.items())},"original_files":len(data),"original_bytes":sum(map(len,data.values()))})
carrier={"schema":"axis-public-original-byte-carrier-v1","files":[{"path":n,"content":b.decode("utf-8"),**pin(b)} for n,b in sorted(public.items())]}
carrier_pin=put(OUT/"PUBLIC_ORIGINAL_TEXT.json",enc(carrier))
result={"schema":"axis-original-retention-ledger-v1","status":"COMPLETE_BYTE_ONLY_RETENTION","archives":ledger,"public_carrier":carrier_pin,"new_model":0,"new_value_DP":0,"native":0,"new_event_or_cost_arithmetic":0,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu}
put(OUT/"RETENTION.json",enc(result));sync(OUT)
print(json.dumps({"status":result["status"],"ledger":pin(enc(result)),"public_carrier":carrier_pin,"archives":[{k:v for k,v in q.items() if k!="files"} for q in ledger],"wall_seconds":result["wall_seconds"]}),flush=True)

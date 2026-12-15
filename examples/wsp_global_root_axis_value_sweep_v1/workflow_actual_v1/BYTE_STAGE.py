from pathlib import Path
import contextlib,hashlib,io,json,os,resource,signal,sys,time
ROOT=Path("/home/qian-qi/wsp_global_axis_root_value_20261215_5177_v1")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(x,s):
 if not x:raise ValueError(s)
def sync(p):
 d=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)
def put(p,b):
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 sync(p.parent)
start=time.monotonic();os.umask(0o077)
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(20)
raw=sys.stdin.buffer.read(1048577);need(len(raw)<=1048576,"bounded stdin")
need(ident(raw)=={"bytes":int(sys.argv[1]),"sha256":sys.argv[2]},"exact source carrier")
x=json.loads(raw);c=x["context"]
need(Path(sys.executable).resolve()==Path(c["python"]["path"]) and list(sys.version_info[:3])==[3,12,16],"actual Python path/version")
need(ident(Path(sys.executable).read_bytes())=={k:c["python"][k] for k in ("bytes","sha256")},"Python bytes")
need(c["cpu_affinity"]==[0] and 0 in os.sched_getaffinity(0),"CPU0 available");os.sched_setaffinity(0,{0})
v=os.statvfs(ROOT.parent);need(v.f_bavail*v.f_frsize>=384*1024**2,"observed output reserve")
files=x["files"];need(len(files)==22,"fixed source22")
for f in files:
 need(f["path"]=="source_v1/"+Path(f["path"]).name and ident(f["content"].encode())=={k:f[k] for k in ("bytes","sha256")},"every original source")
ROOT.mkdir(mode=0o700);sync(ROOT.parent);source=ROOT/"source_v1";source.mkdir(mode=0o700);sync(ROOT)
for f in files:put(ROOT/f["path"],f["content"].encode())
cb=(json.dumps(c,sort_keys=True,separators=(",",":"))+"\n").encode();cp=ROOT/"CONTEXT_ACTUAL.json";put(cp,cb)
sys.path.insert(0,str(source));sys.argv=["materialize","--stage","QUALIFY","--context",str(cp),"--output",str(ROOT/"QUALIFY_REQUEST.json")]
from materialize_request import main
capture=io.StringIO()
with contextlib.redirect_stdout(capture):main()
rows=[{"path":f["path"],**ident((ROOT/f["path"]).read_bytes())} for f in files]
need(all({k:r[k] for k in ("bytes","sha256")}=={k:f[k] for k in ("bytes","sha256")} for r,f in zip(rows,files,strict=True)),"all written source readback")
result={"status":"STAGED_SOURCE_AND_QUALIFY_REQUEST_ONLY","source":rows,"materialization":json.loads(capture.getvalue()),"context":ident(cb),"CPU":0,"AST_repeated":0,"real_input_decodes":0,"new_qualification":0,"new_model_DP_native":0,"elapsed_seconds":time.monotonic()-start}
put(ROOT/"STAGE_RESULT.json",(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n").encode());print(json.dumps(result),flush=True)

import ast,base64,hashlib,io,json,resource,signal,sys,time,zipfile
from pathlib import Path
t=time.monotonic();resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(20)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(v,m):
 if not v:raise ValueError(m)
x=json.loads(sys.stdin.buffer.read(262144));c=json.loads(x["config"])
need(ident(Path(sys.executable).read_bytes())=={k:c["python"][k] for k in ("bytes","sha256")},"Python pin")
root=Path(c["root"]);need(root.is_absolute(),"absolute task root");root.mkdir(mode=448,parents=False,exist_ok=False)
(root/"source").mkdir(mode=448);(root/"target").mkdir(mode=448);rows=[]
def put(p,b):
 with p.open("xb") as f:f.write(b);f.flush();__import__("os").fsync(f.fileno())
 need(p.read_bytes()==b,"readback");rows.append({"path":str(p),**ident(b)})
for f in x["files"]:
 need(f["path"] in c["sources"] and "/" not in f["path"],"source name")
 b=f["content"].encode();need(ident(b)==c["sources"][f["path"]],"source pin");ast.parse(f["content"]);put(root/"source"/f["path"],b)
z=base64.b64decode(x["zip_b64"],validate=True);need(ident(z)==x["zip_identity"],"ZIP")
with zipfile.ZipFile(io.BytesIO(z)) as a:
 for pin in c["native"].values():
  name="target/"+Path(pin["path"]).name
  members=[v for v in a.infolist() if v.filename==name or v.filename.endswith("/"+name)]
  need(len(members)==1 and members[0].file_size==pin["bytes"],"asset member")
  b=a.read(members[0]);need(ident(b)=={k:pin[k] for k in ("bytes","sha256")},"asset SHA");put(Path(pin["path"]),b)
for role in ("parent","candidate","accepted_result","accepted_complete"):
 pin=c[role];p=Path(pin["path"]);need(not p.is_symlink() and p.is_file(),"original")
 b=p.read_bytes();need(ident(b)=={k:pin[k] for k in ("bytes","sha256")},"original "+role);rows.append({"role":role,"path":str(p),**ident(b),"read_only":True})
put(root/"CONFIG.json",x["config"].encode())
r={"schema":"b4-native-byte-stage-v1","status":"SOURCE_AST_AND_ORIGINAL_BYTE_BINDINGS_PASS","files":rows,"native_calls":0,"model_array_decode":0,"wall_seconds":time.monotonic()-t}
put(root/"STAGE_RESULT.json",(json.dumps(r,sort_keys=True,separators=(",",":"))+"\n").encode());print(json.dumps(r),flush=True)

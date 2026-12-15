import base64,hashlib,json,os,resource,signal,sys,time
from pathlib import Path
t=time.monotonic();resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(15)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(v,m):
 if not v:raise ValueError(m)
x=json.loads(sys.stdin.read());root=Path(x["root"]);ev=root/"run_v1/evidence"
raw=(ev/"MANIFEST.json").read_bytes();need(ident(raw)==x["manifest"],"manifest")
manifest=json.loads(raw);pub=[];priv=[];ledger=[]
def keep(relative,p,pin=None):
 b=p.read_bytes();v=ident(b)
 if pin:need(v=={k:pin[k] for k in ("bytes","sha256")},"original "+relative)
 ledger.append({"path":relative,**v})
 if relative.endswith(".json.gz"):
  need(v==x["aliases"][p.name],"exact archive alias");priv.append({"path":relative,"retained_archive":x["archive"],"retained_member":x["alias_members"][p.name],**v})
 elif "/private/" in relative:priv.append({"path":relative,"data_base64":base64.b64encode(b).decode(),**v})
 else:pub.append({"path":relative,"content":b.decode(),**v})
for row in manifest["files"]:keep("evidence/"+row["path"],ev/row["path"],row)
for name in ("MANIFEST.json","COMPLETE.json"):keep("evidence/"+name,ev/name)
for name in ("INTENT.json","CHILD_STARTED.json","OWNER_RESULT.json","science.stdout","science.stderr"):keep("owner/"+name,root/"run_v1"/name)
need(json.loads((root/"run_v1/OWNER_RESULT.json").read_bytes())["status"]=="CHILD_SUCCEEDED","owner")
out=root/"retention_v1";out.mkdir(mode=448,exist_ok=False);packages={}
for name,data in (("PUBLIC_ORIGINALS.json",pub),("PRIVATE_ORIGINALS.json",priv)):
 b=(json.dumps({"schema":"native-b4-original-retention-v1","files":data},sort_keys=True,separators=(",",":"))+"\n").encode()
 with (out/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 need((out/name).read_bytes()==b,"package readback");packages[name]=ident(b)
r={"schema":"native-b4-retention-ledger-v1","original_files":ledger,"original_count":len(ledger),"private_entries":len(priv),"public_entries":len(pub),"packages":packages,"exact_byte_aliases":2,"new_science":0,"wall_seconds":time.monotonic()-t}
with (out/"LEDGER.json").open("x") as f:json.dump(r,f,sort_keys=True,separators=(",",":"));f.write("\n");f.flush();os.fsync(f.fileno())
print(json.dumps(r),flush=True)

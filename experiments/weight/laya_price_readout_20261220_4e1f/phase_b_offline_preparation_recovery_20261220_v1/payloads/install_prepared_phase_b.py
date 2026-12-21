"""Create-only private input staging. Stdlib I/O; never executes scientific code."""
from pathlib import Path
import argparse,hashlib,json,os,stat,zipfile,io,time
MAX_FILES=5000
MAX_FILE=4*1024**2
MAX_BODY=32*1024**2
MAX_OUTPUT=40*1024**2
PREFIXES=("/home/alex/wsp_price_readout_4e1f_v1/","/home/alex/wsp_price_readout_4e1f_r7_v1/","/home/alex/wsp_laya_price480_4e1f_20261220_v2/","/home/alex/wsp_laya_price480_stage_4e1f_20261220_v2/")
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def need(v,m):
 if not v:raise ValueError(m)
def read(path,cap=MAX_FILE):
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
 try:
  before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=cap,"FILE_PROFILE")
  data=bytearray()
  while True:
   b=os.read(fd,min(1024**2,cap+1-len(data)))
   if not b:break
   data.extend(b);need(len(data)<=cap,"READ_CAP")
  after=os.fstat(fd);keys=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink","st_mode")
  need(len(data)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in keys),"SOURCE_CHANGED")
  return bytes(data)
 finally:os.close(fd)
def main():
 p=argparse.ArgumentParser();p.add_argument("--plan",required=True);p.add_argument("--plan-sha256",required=True);p.add_argument("--payload",required=True);p.add_argument("--payload-sha256",required=True);a=p.parse_args()
 start=time.monotonic();pr=read(a.plan);need(sha(pr)==a.plan_sha256,"PLAN_SHA");plan=json.loads(pr)
 root=Path(plan["remote_root"]);need(str(root)=="/home/alex/wsp_price_phaseB_fixed14_4e1f_20261220_v1","FIXED_ROOT")
 need(root.parent.resolve()==root.parent and not root.exists(),"CREATE_ONLY_ROOT")
 entries=plan["files"];need(0<len(entries)<=MAX_FILES and sum(x["bytes"] for x in entries)<=MAX_BODY,"TOTAL_INPUT_CAP")
 raw=read(a.payload);need(sha(raw)==a.payload_sha256==plan["payload_sha256"],"PAYLOAD_SHA")
 pending={};borrowed=0;payload_names=set()
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  need(len(z.infolist())==len(set(z.namelist())),"ZIP_DUPLICATE")
  for x in entries:
   rel=Path(x["path"]);need(not rel.is_absolute() and ".." not in rel.parts and str(rel) not in pending and rel.name!="STAGING_COMPLETE.json","DESTINATION_PATH")
   need(0<=x["bytes"]<=MAX_FILE,"PER_FILE_CAP")
   if x.get("remote_borrow") is not None:
    src=x["remote_borrow"];need(any(src.startswith(p) for p in PREFIXES),"BORROW_PREFIX")
    b=read(src);borrowed+=1
   else:
    name=str(rel);zi=z.getinfo(name);need(not zi.is_dir() and zi.file_size<=MAX_FILE,"ZIP_MEMBER")
    b=z.read(name);payload_names.add(name)
   need(len(b)==x["bytes"] and sha(b)==x["sha256"],"SOURCE_IDENTITY")
   pending[str(rel)]=b
  need(set(z.namelist())==payload_names and z.testzip() is None,"ZIP_DOMAIN_OR_CRC")
 need(os.statvfs(root.parent).f_bavail*os.statvfs(root.parent).f_frsize>=sum(len(b) for b in pending.values())+256*1024**2,"FREE_SPACE")
 root.mkdir(mode=0o700);records=[]
 for rel,b in pending.items():
  q=root/rel;q.parent.mkdir(parents=True,exist_ok=True)
  with q.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
  need(read(q)==b,"CREATED_READBACK")
  records.append({"path":rel,"bytes":len(b),"sha256":sha(b)})
 receipt={"schema":"wsp.price.phase-b.create-only-stage.v1","status":"PREPARED_INPUTS_STAGED_NO_SCIENCE","plan_sha256":a.plan_sha256,
  "payload_sha256":a.payload_sha256,"files":records,"count":len(records),"bytes":sum(x["bytes"] for x in records),"borrowed_files":borrowed,
  "payload_files":len(payload_names),"new_model_or_fit_calls":0,"scientific_processes_started":0,
  "execution_release_present":(root/"ROOT_RELEASE.json").exists(),"wall_to_receipt":time.monotonic()-start}
 b=encoded(receipt);need(len(b)<=MAX_FILE and receipt["bytes"]+len(b)<=MAX_OUTPUT,"FINAL_OUTPUT_CAP")
 with (root/"STAGING_COMPLETE.json").open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 print(json.dumps({k:v for k,v in receipt.items() if k!="files"},sort_keys=True))
if __name__=="__main__":main()

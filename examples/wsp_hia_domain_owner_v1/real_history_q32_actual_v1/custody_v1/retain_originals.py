"""Copy fixed completed originals only. No model, native, solver, source import, or child."""
import base64,hashlib,io,json,os,resource,signal,stat,sys,time,zipfile
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_dual_custody_20261215_5177_v1")
PY="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
def need(ok,msg):
 if not ok:raise ValueError(msg)
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def parse(raw):
 def pairs(rows):
  d={}
  for k,v in rows:
   need(k not in d,"duplicate JSON key");d[k]=v
  return d
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _ : (_ for _ in ()).throw(ValueError("nonfinite JSON")))
def safe(name):
 need(type(name) is str and not name.startswith("/") and "\\" not in name and all(p not in ("",".","..") for p in name.split("/")),"safe member")
 return name
def read(row,cap):
 p=Path(row["path"]);need(p.is_absolute() and p.resolve()==p,"real input path")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==row["bytes"]<=cap,"regular bounded input")
  with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
  b=os.fstat(fd);stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  need(stamp(a)==stamp(b)==stamp(p.stat()) and ident(raw)=={k:row[k] for k in ("bytes","sha256")},"stable entire original")
  return raw
 finally:os.close(fd)
def encode(obj):return (json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def syncdir(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:os.fsync(fd)
 finally:os.close(fd)
def put(name,raw):
 need(len(raw)<=2097152,"fixed output cap");p=ROOT/name
 with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 need(p.read_bytes()==raw,"whole output readback");syncdir(ROOT)
 return ident(raw)
start=time.monotonic();cpu=time.process_time()
need(sys.version_info[:3]==(3,12,16) and os.path.realpath(sys.executable)==PY,"fixed stdlib interpreter")
read({"path":PY,"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"},33554432)
need(len(sys.argv)==3,"protocol SHA/bytes")
raw=sys.stdin.buffer.read(65537)
need(len(raw)==int(sys.argv[2])<=65536 and ident(raw)["sha256"]==sys.argv[1],"complete root protocol")
cfg=parse(raw);need(cfg["schema"]=="wsp-two-independent-original-custody-v1" and cfg["root"]==str(ROOT),"fixed custody namespace")
os.umask(0o077);os.sched_setaffinity(0,{0})
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CPU,(10,12))
resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,2097152))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def alarm(*_):raise TimeoutError("custody 25 second deadline")
signal.signal(signal.SIGALRM,alarm);signal.alarm(25)
records=cfg["native_records"];need(len(records)==cfg["native_members"]==34,"all34 original roles")
native={}
for row in records:
 name=safe(row["name"]);need(name not in native,"unique native original")
 value=row["inline"].encode() if "inline" in row else read(row,1048576)
 need(ident(value)=={k:row[k] for k in ("bytes","sha256")},"native entire original SHA")
 native[name]=value
need(sum(map(len,native.values()))==cfg["native_logical_bytes"]<=1048576,"native original sum")
nc=parse(native["evidence/COMPLETE.json"]);no=parse(native["owner/OWNER_RESULT.json"]);nh=parse(native["H_STATUS.json"])
need(no["reaped"] is True and no["exit_code"]==0 and no["error"] is None and no["complete"]==ident(native["evidence/COMPLETE.json"]),"original native owner")
need(nc["manifest"]==ident(native["evidence/MANIFEST.json"]) and nc["results"]==ident(native["evidence/RESULTS.json"]) and nc["new_native_calls"]==nc["new_native_returns"]==6 and nc["native_pending"] is None,"complete original six returns")
need(nh["state"]=="succeeded" and nh["exit_code"]==0 and nh["output_durable"] is True and nh["terminal_publication_confirmed"] is True,"original H terminal")
archive=read(cfg["qual_archive"],1048576);receipt_raw=read(cfg["qual_receipt"],65536);receipt=parse(receipt_raw)
need(receipt["status"]=="PURE_QUALIFICATION_COMPLETE_STDLIB_METADATA_OBSERVED" and receipt["archive_safe"] is True and receipt["nested_child_finality_confirmed"] is True and receipt["owner_process_exit"]==0 and receipt["qualifier_checks"]==18,"original qualification wrapper completed")
need(receipt["source_seal"]==cfg["source_seal"] and receipt["original_archive"]["identity"]==ident(archive),"qualification original seal/archive")
members={};ledger=receipt["original_archive"]["members"]
with zipfile.ZipFile(io.BytesIO(archive),"r") as z:
 infos=z.infolist();need(len(infos)==len(ledger)==cfg["qual_members"]==65,"all65 original qualification entries")
 for info in infos:
  name=safe(info.filename)
  need(name in ledger and name not in members and not info.is_dir() and not info.flag_bits&1 and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG) and info.file_size==ledger[name]["bytes"]<=1048576,"regular bounded qualification entry")
  value=z.read(info);need(ident(value)==ledger[name],"whole member SHA and ZIP CRC")
  members[name]={**ident(value),"base64":base64.b64encode(value).decode("ascii")}
need(sum(p["bytes"] for p in members.values())<=4194304,"bounded original qualification sum")
need(ROOT.parent.resolve()==ROOT.parent,"real owner parent")
ROOT.mkdir(mode=0o700,exist_ok=False);syncdir(ROOT.parent);syncdir(ROOT)
put("PROTOCOL.original.json",raw)
dest=ROOT/"NATIVE_HISTORY_ORIGINALS.zip"
with dest.open("xb") as f:
 with zipfile.ZipFile(f,"w",compression=zipfile.ZIP_STORED) as z:
  for name,value in sorted(native.items()):
   info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.external_attr=(stat.S_IFREG|0o600)<<16;info.create_system=3
   z.writestr(info,value,compress_type=zipfile.ZIP_STORED)
 f.flush();os.fsync(f.fileno())
syncdir(ROOT)
whole=dest.read_bytes();need(len(whole)<=2097152,"bounded native archive")
with zipfile.ZipFile(io.BytesIO(whole),"r") as z:
 need(set(z.namelist())==set(native),"whole native archive closure")
 for name,value in native.items():need(z.read(name)==value,"whole native archive CRC and byte readback")
capture={"schema":"fresh32-resource-v2-complete-original-capture-v1","archive":ident(archive),"wrapper_receipt":ident(receipt_raw),"member_count":65,"logical_bytes":sum(p["bytes"] for p in members.values()),"members":members,"no_execution":True}
capture_pin=put("QUALIFICATION_ORIGINAL_MEMBERS.json",encode(capture))
result={"status":"COMPLETE_TWO_ORIGINAL_CUSTODY_COPIES","protocol":ident(raw),"native_archive":ident(whole),"native_members":{k:ident(v) for k,v in native.items()},"native_logical_bytes":sum(map(len,native.values())),"qualification_capture":capture_pin,"qualification_archive":ident(archive),"qualification_member_count":65,"qualification_logical_bytes":capture["logical_bytes"],"all_members_whole_SHA_CRC_readback":True,"scientific_calls":0,"new_native_calls":0,"children":0,"source_imports":0,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,"source_originals_not_modified":True}
rp=put("RETENTION_RESULT.json",encode(result));signal.alarm(0)
print(json.dumps({"status":result["status"],"result":rp,"native_archive":result["native_archive"],"qualification_capture":capture_pin}),flush=True)

import ast,hashlib,io,json,os,pathlib,resource,signal,stat,sys,time,zipfile
CARRIER=pathlib.Path("/home/qian-qi/wsp_rank_source_carrier_20261215_5177_v1.json")
EXPECTED={"bytes":175668,"sha256":"5b2f9063e77b2e2f5c32d687a30b270936dc9289a4d542cec5bea0f3de606b57"}
started=time.monotonic()
def need(v,s):
 if not v:raise ValueError(s)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(p,pin,cap):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"] and before.st_size<=cap,"input_extent")
  with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
  need(stable(before)==stable(os.fstat(fd)) and identity(b)==pin,"complete_original_identity")
  return b
 finally:os.close(fd)
def save(p,b,pin):
 need(identity(b)==pin,"source_or_selected_identity");p.parent.mkdir(parents=True,exist_ok=True)
 fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 need(identity(read(p,pin,8388608))==pin,"written_readback")
 return pin
os.umask(0o077);os.sched_setaffinity(0,{0})
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
signal.alarm(25)
c=json.loads(read(CARRIER,EXPECTED,1048576));root=pathlib.Path(c["root"])
need(root.is_absolute() and not root.exists(),"create_only_stage_root")
need(os.statvfs(root.parent).f_bavail*os.statvfs(root.parent).f_frsize>=268435456,"free_output_bytes")
py=c["python"];read(pathlib.Path(sys.executable),{"bytes":py["bytes"],"sha256":py["sha256"]},33554432)
root.mkdir(mode=0o700,exist_ok=False);files={};ast_count=0
for f in c["files"]:
 rel=pathlib.PurePosixPath(f["path"]);need(not rel.is_absolute() and ".." not in rel.parts and str(rel)==f["path"],"flat_relative")
 b=f["content"].encode();pin={"bytes":f["bytes"],"sha256":f["sha256"]}
 if f["path"].endswith(".py"):ast.parse(b,filename=f["path"]);ast_count+=1
 files[f["path"]]=save(root/rel,b,pin)
pins=c["input_pins"];selected=[];archives=[]
for a in c["archives"]:
 pin={"bytes":a["bytes"],"sha256":a["sha256"]};raw=read(pathlib.Path(a["path"]),pin,8388608)
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  infos=z.infolist();need(len(infos)==len(set(x.filename for x in infos)),"unique_archive_members")
  if a["key"]=="hidden":
   want=[(v["relative_path"],"inputs/capture/"+v["relative_path"],v["identity"]) for v in pins["hidden_files"].values()]
  else:
   want=[(pins["class_certificate"]["archive_locator"]["member"],"inputs/CLASS_DIAGNOSTICS.jsonl.gz",pins["class_certificate"]["original_gzip"])]
  for suffix,dest,expected in want:
   matches=[i for i in infos if i.filename==suffix or i.filename.endswith("/"+suffix)]
   need(len(matches)==1,"single_exact_pinned_member");i=matches[0]
   need(not i.is_dir() and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and not i.flag_bits&1 and i.compress_type in (0,8),"regular_member")
   need(i.file_size==expected["bytes"] and i.file_size<=1048576,"selected_extent")
   with z.open(i) as f:b=f.read(expected["bytes"]+1)
   files[dest]=save(root/dest,b,expected);selected.append({"archive":a["key"],"member":i.filename,"dest":dest,**expected})
  archives.append({"key":a["key"],**pin,"central_directory_entries":len(infos),"selected_members_read":len(want)})
need(len(selected)==33 and len(files)==56,"complete_stage_count")
report={"schema":"rank-source-original-byte-stage-v1","status":"COMPLETE_BYTES_NO_SCIENCE","files":files,"archives":archives,"selected_members":selected,"source_AST_parses":ast_count,"rank_calls":0,"qualification_calls":0,"target_arrays_read":0,"model_calls":0,"H_decodes":0,"elapsed_seconds":time.monotonic()-started,"python":{"path":str(pathlib.Path(sys.executable)),**{"bytes":py["bytes"],"sha256":py["sha256"]}}}
b=(json.dumps(report,sort_keys=True,separators=(",",":"))+"\n").encode()
save(root/"STAGED_RESULT.json",b,identity(b))
print(json.dumps({"status":report["status"],"files":len(files),"selected_H":32,"selected_class":1,"source_AST_parses":ast_count,"receipt":identity(b),"receipt_path":str(root/"STAGED_RESULT.json"),"rank_calls":0,"elapsed_seconds":report["elapsed_seconds"]},sort_keys=True),flush=True)

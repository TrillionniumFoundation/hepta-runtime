"""Retain the completed single capture; standard-library bytes only, no arrays."""
from pathlib import Path,PurePosixPath
import hashlib,json,os,resource,signal,stat,time,zipfile
ROOT=Path("/tmp/wsp_observable_head_realization_20261215_5177_v1")
RUN=ROOT/"capture_attempt_v1"
OWNER=ROOT/"capture_dispatch_v1"
OUT=ROOT/"capture_retention_v1"
RESULT_SHA="3df44dda15be8df48680e122195820491a65258cbab92b019613ad01a29e060d"
MANIFEST_SHA="03d02da2cd8810f499572042f180466ae9c4e428375fa9646ecd8010f72fef6e"
def need(ok,msg):
 if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def rawfile(path):
 s=path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_size<=16777216,"bounded regular original")
 b=path.read_bytes();t=path.lstat();need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),"stable original")
 return b
def pin(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def write(name,obj):
 b=(json.dumps(obj,indent=2,sort_keys=True)+"\n").encode()
 with (OUT/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return pin(b)
def main():
 start=time.monotonic();cpu=time.process_time()
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
 resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
 resource.setrlimit(resource.RLIMIT_CPU,(15,15))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 signal.alarm(20)
 OUT.mkdir(exist_ok=False)
 result_raw=rawfile(RUN/"RESULTS.json");manifest_raw=rawfile(RUN/"OUTPUT_MANIFEST.json")
 need(sha(result_raw)==RESULT_SHA and sha(manifest_raw)==MANIFEST_SHA,"original complete result identity")
 result=json.loads(result_raw);manifest=json.loads(manifest_raw)
 need(result["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE","actual capture pass")
 original={}
 for name,p in manifest["files"].items():
  rel=PurePosixPath(name);need(not rel.is_absolute() and ".." not in rel.parts,"original relative path")
  b=rawfile(RUN/name);need(pin(b)==p,"all completed output identities")
  original["capture_attempt_v1/"+name]=b
 original["capture_attempt_v1/OUTPUT_MANIFEST.json"]=manifest_raw
 private_expected=set()
 for w in result["worlds"]:
  need(w["H_shape"]==[w["states"],49] and w["H_dtype"]=="<f8","bound cache role")
  for suffix,key,mult in ((".H49.f64","H",392),(".target.i64","target",8)):
   name="capture_attempt_v1/private/"+w["world"]+suffix
   need(pin(original[name])==w[key] and w[key]["bytes"]==w["states"]*mult,"world cache pin and extent")
   private_expected.add(name)
 need(len(private_expected)==64 and sum(w["states"] for w in result["worlds"])==15066,"all32 world cache roles")
 owner_names=("OWNER_COMPLETE.json","CLAIM.json","CHILD_REQUEST.json","CHILD_STARTED.json","stdout.txt","stderr.txt")
 for name in owner_names:original["capture_dispatch_v1/"+name]=rawfile(OWNER/name)
 owner=json.loads(original["capture_dispatch_v1/OWNER_COMPLETE.json"])
 need(owner["status"]=="PASS_CAPTURE_ONLY" and owner["child_launch_count"]==1 and owner["child_exit_code"]==0 and owner["result_identity"]==pin(result_raw),"authoritative owner")
 private={k:v for k,v in original.items() if k in private_expected}
 public={k:v for k,v in original.items() if k not in private_expected}
 need(len(original)==74 and len(private)==64 and len(public)==10,"exact artifact partition")
 archives={}
 for name,members in (("PRIVATE_HIDDEN.zip",private),("PUBLIC_CAPTURE.zip",public)):
  path=OUT/name
  with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
   for rel,b in sorted(members.items()):
    info=zipfile.ZipInfo(rel,(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=(stat.S_IFREG|0o600)<<16
    z.writestr(info,b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
  with zipfile.ZipFile(path) as z:
   need(set(z.namelist())==set(members) and len(z.namelist())==len(members),"exact archive names")
   for rel,b in members.items():need(z.read(rel)==b,"complete member byte equality")
  b=rawfile(path)
  archives[name]={**pin(b),"git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\x00"+b).hexdigest(),"members":len(members),"uncompressed_bytes":sum(map(len,members.values()))}
 evidence={"schema":"observable-hidden-capture-byte-retention-v1","status":"PASS_ORIGINAL_BYTES_AND_ARCHIVES","original_files":len(original),"original_bytes":sum(map(len,original.values())),"original_pins":{k:pin(v) for k,v in sorted(original.items())},"archives":archives,"array_decodes":0,"numeric_imports":0,"new_model_solver_DP_native_calls":0,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu}
 eid=write("RETENTION.json",evidence)
 write("COMPLETE.json",{"status":"PASS","retention":eid,"archives":archives,"scientific_replay":False})
 signal.alarm(0);print(json.dumps({"status":evidence["status"],"original_files":74,"archives":archives,"retention":eid,"wall_seconds":evidence["wall_seconds"],"CPU_seconds":evidence["CPU_seconds"]},sort_keys=True))
if __name__=="__main__":main()

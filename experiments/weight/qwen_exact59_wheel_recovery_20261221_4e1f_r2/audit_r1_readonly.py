"""Read-only byte audit of the terminal R1 wheel cache; no network or package import."""
import sys
sys.dont_write_bytecode=True
import hashlib,json,os,resource,signal,stat,time,zipfile
from pathlib import Path
R=Path("/home/qian-qi/.local/share/hepta-research/wsp4e1f-qwen-rtx4060-wheel-cache-20261221-r1")
S=Path("/home/qian-qi/.local/share/hepta-research/wsp4e1f-qwen-rtx4060-resolve-stage-20261220-v1")
O=Path("/home/qian-qi/.local/share/hepta-research/wsp4e1f-qwen-wheel-r1-recovery-audit-20261221-v1")
def need(x,m):
 if not x:raise ValueError(m)
for k,n in [(resource.RLIMIT_CPU,20),(resource.RLIMIT_AS,536870912),(resource.RLIMIT_FSIZE,16777216),(resource.RLIMIT_CORE,0)]:
 a=resource.getrlimit(k);resource.setrlimit(k,tuple(n if v==resource.RLIM_INFINITY else min(n,v) for v in a))
def timeout(*_):raise TimeoutError("AUDIT_WALL")
signal.signal(signal.SIGALRM,timeout);signal.alarm(60)
start,cpu=time.monotonic(),time.process_time()
def read(path,cap=16777216,expected=None):
 p=Path(path);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=cap,"REGULAR_BOUNDED")
  h=hashlib.sha256();blocks=[];n=0
  while True:
   b=os.read(fd,1048576)
   if not b:break
   n+=len(b);h.update(b);blocks.append(b)
  e=os.fstat(fd);key=lambda q:(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
  need(key(s)==key(e) and n==s.st_size,"STABLE")
  pin={"path":str(p),"bytes":n,"sha256":h.hexdigest(),"stat":{"dev":s.st_dev,"inode":s.st_ino,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}}
  if expected:need(all(pin[k]==expected[k] for k in ("bytes","sha256")),"PIN:"+str(p))
  return b"".join(blocks),pin
 finally:os.close(fd)
def enc(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
metadata={}
def meta(path,expected=None):
 b,pin=read(path,expected=expected);metadata[str(path)]=(b,pin);return json.loads(b),pin
lock,lockpin=meta(S/"DEPENDENCY_LOCK_PUBLIC.json",{"bytes":26333,"sha256":"60768698534b4d8c7a308cdfe49d5f5c5ecbd2661e94ff37ef85b9a6dd188a7c"})
result,resultpin=meta(R/"CACHE_RESULT.json",{"bytes":121536,"sha256":"43049e163d49226eed375cd93841ced594c6af66f8c4abaa0d974bf70a89cc1b"})
protocol,protocolpin=meta(S/"qwen_wheel_cache_r1.private.json",{"bytes":2521,"sha256":"59267779ad497b338043a564f47bbcd7db1f6281e069a19a3f4cd4c9809d17dd"})
for path,pin in [(S/"cache_exact_wheels_once.py",protocol["source_pin"]),(Path(protocol["original_failure_pin"]["path"]),protocol["original_failure_pin"])]:
 b,x=read(path,expected=pin);metadata[str(path)]=(b,x)
need(result["accepted"] is False and result["counts"]=={"completed_segments":46,"failed_attempts":17,"network_body_bytes":225323760,"requests_returned":63,"requests_started":63,"wheels_completed":0},"ORIGINAL_COUNTS")
expected={}
for p in lock["packages"]:
 for first in range(0,p["bytes"],4194304):
  last=min(first+4194304,p["bytes"])-1;expected[(p["name"],first,last)]=p
need(len(expected)==775,"775_SEGMENTS")
outcomes=sorted((R/"logs").glob("*.outcome.json"));intents=sorted((R/"logs").glob("*.intent.json"))
need(len(outcomes)==len(intents)==63,"63_PAIRED_ATTEMPTS")
segments=[];partials=[];seen=set();attempts=[]
for path in outcomes:
 o,op=meta(path);ipath=path.with_name(path.name.replace(".outcome.json",".intent.json"));intent,ip=meta(ipath)
 k=(o["package"],*o["range"]);need(k in expected and intent["package"]==o["package"] and intent["range"]==o["range"] and intent["attempt"]==o["attempt"],"REQUEST_IDENTITY")
 prefix=o["package"]+"_"+str(o["range"][0]).zfill(12)+"_"+str(o["range"][1]).zfill(12)
 need(path.name==prefix+".a"+str(o["attempt"])+".outcome.json","RECEIPT_NAME")
 if o["accepted"]:
  need(k not in seen,"DUPLICATE_SEGMENT");seen.add(k);pp=R/"segments"/(prefix+".bin")
  need(o["segment"]["path"]==str(pp),"SEGMENT_PATH")
  b,sp=read(pp,4194304,o["segment"]);need(len(b)==k[2]-k[1]+1,"SEGMENT_EXTENT")
  segments.append({"package":k[0],"first":k[1],"last":k[2],"segment_pin":sp,"outcome_pin":op,"intent_pin":ip,"whole_wheel_sha256":expected[k]["sha256"],"whole_wheel_metadata_sha256":expected[k]["metadata_sha256"]})
 elif "retained_partial" in o:
  pp=R/"attempts"/(prefix+".a"+str(o["attempt"])+".partial")
  need(o["retained_partial"]["path"]==str(pp),"PARTIAL_PATH")
  b,sp=read(pp,4194304,o["retained_partial"]);partials.append(sp)
 attempts.append({"package":k[0],"range":o["range"],"attempt":o["attempt"],"accepted":o["accepted"],"outcome_pin":op,"intent_pin":ip})
need(len(segments)==46 and len([x for x in attempts if not x["accepted"]])==17,"COMPLETE_COUNTS")
need(set(x["segment_pin"]["path"] for x in segments)==set(str(x) for x in (R/"segments").glob("*")),"NO_UNRECEIPTED_SEGMENT")
need(set(x["path"] for x in partials)==set(str(x) for x in (R/"attempts").glob("*")),"NO_UNRECEIPTED_PARTIAL")
need(not any((R/"wheels").iterdir()),"NO_R1_WHEEL")
for name in ("PROTOCOL.json","BEGIN.json"):meta(R/name)
need(sum(x["segment_pin"]["bytes"] for x in segments)+sum(x["bytes"] for x in partials)==225323760,"BODY_BYTE_ACCOUNTING")
# Re-pin metadata and original numeric files after all reads; no original path is written.
for path,(b,pin) in metadata.items():read(path,expected=pin)
for row in segments:read(row["segment_pin"]["path"],4194304,row["segment_pin"])
need(not O.exists() and not O.is_symlink(),"CREATE_ONLY_AUDIT");O.mkdir(mode=0o700)
manifest={"schema":"hepta.qwen.wheel-r1.readonly-recovery.v1","passed":True,"original_accepted":False,"old_cache_result_pin":resultpin,"old_protocol_pin":protocolpin,"lock_pin":lockpin,"package_count":59,"total_segment_count":775,"reusable_segments":sorted(segments,key=lambda x:(x["package"],x["first"])),"failed_partials":partials,"all_attempts":attempts,"reused_complete_count":len(segments),"reused_complete_bytes":sum(x["segment_pin"]["bytes"] for x in segments),"original_network_body_bytes":225323760,"all_original_paths_unchanged":True,"network_calls":0,"framework_imports":0,"package_installs":0,"model_calls":0,"wall_seconds_before_write":time.monotonic()-start,"CPU_seconds_before_write":time.process_time()-cpu}
mb=enc(manifest);mp=O/"RECOVERY_MANIFEST.json"
with mp.open("xb") as f:f.write(mb)
entries=[]
archive=O/"Hepta_Qwen_Wheel_R1_Readonly_Recovery_Evidence_20261221.private.zip"
with zipfile.ZipFile(archive,"x",zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for i,(path,(b,pin)) in enumerate(sorted(metadata.items())):
  name="original_metadata/"+str(i).zfill(3)+"_"+Path(path).name;z.writestr(name,b);entries.append(dict(pin,archive_path=name))
 z.writestr("RECOVERY_MANIFEST.json",mb);z.writestr("audit_source.py",Path(__file__).read_bytes());z.writestr("ORIGINAL_METADATA_INDEX.json",enc({"files":entries,"segment_and_partial_payloads_retained_remote_not_embedded":True}))
with zipfile.ZipFile(archive) as z:need(z.testzip() is None,"ARCHIVE_CRC")
ab,ap=read(archive);report={"passed":True,"manifest_pin":read(mp)[1],"evidence_archive":ap,"reused_complete_count":46,"reused_complete_bytes":manifest["reused_complete_bytes"],"all63_attempts_and_retained_partials_SHA_passed":True,"old225323760_payload_bytes_read_and_accounted":True,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,"new_network_install_model_calls":0}
with (O/"AUDIT_RESULT.json").open("xb") as f:f.write(enc(report))
print(json.dumps(report))

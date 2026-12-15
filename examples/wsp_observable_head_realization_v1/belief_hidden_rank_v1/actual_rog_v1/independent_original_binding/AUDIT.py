"""Bind only the retained selected minor to original H words and class membership. No producer imports or rank search."""
import gzip,hashlib,json,os,pathlib,resource,signal,stat,time
ROOT=pathlib.Path("/home/qian-qi/wsp_belief_hidden_rank_20261215_5177_v1")
OUT=ROOT/"independent_binding_audit_v1"
start=time.monotonic();counts={"files_read":0,"bytes_read":0,"word_bindings":0,"selected_pairs":0,"selected_classes":0,"producer_imports":0,"rank_search":0,"model":0,"DP":0,"new_H_capture":0}
def need(v,s):
 if not v:raise ValueError(s)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read(p,pin):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"] and a.st_size<=1048576,"regular bounded original")
  with os.fdopen(os.dup(fd),"rb") as f:b=f.read(1048577)
  z=os.fstat(fd);need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"stable original")
  need(identity(b)==pin,"whole bytes/SHA");counts["files_read"]+=1;counts["bytes_read"]+=len(b);return b
 finally:os.close(fd)
def save(name,obj):
 b=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode();need(len(b)<=16384,"small evidence")
 with (OUT/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return identity(b)
os.umask(0o077);os.sched_setaffinity(0,{0});resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_CORE,(0,0));signal.alarm(15)
OUT.mkdir(mode=0o700,exist_ok=False)
save("STARTED.json",{"scope":"retained selected words and membership only","new_scientific_calls":0})
try:
 pins=json.loads(read(ROOT/"source_v1/INPUT_PINS.json",{"bytes":10566,"sha256":"3099fd8ccf2173959874ebbbc2cd4dfd9a24a163bb5dbe0cf2ac68d31e7ce3e2"}))
 cert_pin={"bytes":125408,"sha256":"d46bde0b4474b140a0fdfce4fd28688b543716e4a0bd6d9f6de1254a62bad6dd"}
 cert=json.loads(read(ROOT/"run_attempt_v1/private/MINOR_CERTIFICATE.json",cert_pin))
 need(cert["input_pins_sha256"]=="3099fd8ccf2173959874ebbbc2cd4dfd9a24a163bb5dbe0cf2ac68d31e7ce3e2" and cert["width"]==48 and len(cert["selected_rows"])==48,"certificate source extent")
 cp=pins["class_certificate"];packed=read(ROOT/"inputs/CLASS_DIAGNOSTICS.jsonl.gz",cp["original_gzip"])
 with gzip.GzipFile(fileobj=__import__("io").BytesIO(packed),mode="rb") as f:logical=f.read(cp["logical_bytes"]+1)
 need(identity(logical)=={"bytes":cp["logical_bytes"],"sha256":cp["logical_sha256"]},"original class logical identity")
 lines=logical.splitlines();need(len(lines)==4987 and json.loads(lines[0])=={"schema":"retained-belief-class-diagnostics-v1"},"complete class stream")
 wanted={r["identity"]["class_ordinal"] for r in cert["selected_rows"]};classes={}
 for ordinal in sorted(wanted):
  need(type(ordinal) is int and 0<=ordinal<4986,"class ordinal")
  c=json.loads(lines[ordinal+1]);need(c["ordinal"]==ordinal and hashlib.sha256(c["CB"].encode()).hexdigest()==c["CB_sha256"],"original selected class identity")
  classes[ordinal]=c
 counts["selected_classes"]=len(classes);hs={};pairs=set();previous=(-1,-1)
 for row in cert["selected_rows"]:
  loc=row["identity"];cl=classes[loc["class_ordinal"]]
  need(loc["anchor"]==cl["members"][0] and loc["member"] in cl["members"][1:] and loc["CB_sha256"]==cl["CB_sha256"],"same-class anchor and member")
  ordered=(loc["class_ordinal"],cl["members"].index(loc["member"]));need(ordered>previous,"chronological selected order");previous=ordered
  pair=json.dumps(loc,sort_keys=True);need(pair not in pairs,"unique selected pair");pairs.add(pair)
  for role,field in (("anchor","anchor_48_words_le_hex"),("member","member_48_words_le_hex")):
   world,index=loc[role];need(world in pins["hidden_files"] and type(index) is int and 0<=index<pins["hidden_files"][world]["rows"],"bounded source row")
   hp=pins["hidden_files"][world]
   if world not in hs:hs[world]=read(ROOT/"inputs/capture"/hp["relative_path"],hp["identity"])
   need(len(row[field])==48,"certificate word count")
   for j,hexword in enumerate(row[field]):
    need(type(hexword) is str and len(hexword)==16 and bytes.fromhex(hexword)==hs[world][index*392+j*8:index*392+j*8+8],"selected exact original word")
    counts["word_bindings"]+=1
  counts["selected_pairs"]+=1
 need(counts["word_bindings"]==4608 and counts["selected_pairs"]==48 and set(hs)=={"iid_00"},"fixed selected minor complete")
 result={"schema":"retained-minor-original-word-membership-independent-audit-v1","status":"PASS_EXACT_ORIGINAL_WORD_AND_MEMBERSHIP_BINDING","certificate":cert_pin,"counts":counts,"H_files":{w:pins["hidden_files"][w]["identity"] for w in hs},"class_gzip":cp["original_gzip"],"class_logical_sha256":cp["logical_sha256"],"selected_rows":48,"selected_class_ordinals":sorted(wanted),"determinant_arithmetic":"Separately verified by root BigInt implementation; not rerun here","elapsed_seconds":time.monotonic()-start}
 rid=save("RESULT.json",result);cid=save("COMPLETE.json",{"status":result["status"],"RESULT":rid});signal.alarm(0)
 print(json.dumps({"status":result["status"],"RESULT":rid,"COMPLETE":cid,"counts":counts,"elapsed_seconds":result["elapsed_seconds"]},sort_keys=True),flush=True)
except BaseException as e:
 signal.alarm(0);save("FAILURE.json",{"status":"FAILED_OR_INCOMPLETE","error":type(e).__name__,"message":str(e),"counts":counts});raise

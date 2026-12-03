import hashlib,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1"
source=root/"source"
out=root/"patch-v1"
out.mkdir(mode=0o700,exist_ok=False)
payload=json.loads(sys.stdin.read())
r={"schema":"hepta.runtime.codex-maintenance-stage8-apply.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"changes":[]}
start=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
try:
 registration_raw=(root/"source-before.json").read_bytes();need(sha(registration_raw)=="e6246dedcfe520d66857f2d0387c121db9aa2ab08ef3b731a0d644c50b16b0dc","source preimage manifest changed")
 registered={row["path"]:row for row in json.loads(registration_raw)}
 need(len(payload)==16 and len({x["path"] for x in payload})==16,"patch path set changed")
 for row in payload:
  rel=pathlib.PurePosixPath(row["path"]);p=source/rel
  need(not rel.is_absolute() and ".." not in rel.parts and p.parent.resolve().is_relative_to(source),"unsafe patch path")
  raw=row["after"].encode()
  if row["before"] is None:need(row["path"] not in registered and not p.exists(),"new path already exists")
  else:
   before=row["before"].encode();pin=registered[row["path"]]
   need(sha(before)==pin["sha256"] and len(before)==pin["bytes"] and p.read_bytes()==before,"source preimage differs: "+str(rel))
   s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"patch preimage not independent regular")
  if row["path"].endswith("maintenance_tool_catalog_test.json"):
   value=json.loads(raw);canonical=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
   need(raw==canonical+b"\n" and sha(canonical)=="63dfce5dd077dda88a6b4cc2e47bf7719c5df9a9218d55cde913ccf1c8fa243f","catalog fixture differs")
 for row in payload:
  p=source/row["path"];raw=row["after"].encode()
  if row["before"] is not None:(out/(row["path"].replace("/","__")+".before")).write_bytes(row["before"].encode())
  with p.open("wb" if row["before"] is not None else "xb") as f:f.write(raw)
  p.chmod(0o644);need(p.read_bytes()==raw,"written source differs")
  (out/(row["path"].replace("/","__")+".after")).write_bytes(raw)
  r["changes"].append({"path":row["path"],"before_sha256":None if row["before"] is None else sha(row["before"].encode()),"after_sha256":sha(raw),"bytes":len(raw),"mode":"100644"})
 (out/"patch-payload.json").write_text(json.dumps(payload,sort_keys=True,separators=(",",":"))+"\n")
 fs=os.statvfs(source);r["space"]={"available_bytes":fs.f_bavail*fs.f_frsize,"available_inodes":fs.f_favail}
 r["status"]="APPLIED_PRIVATE_SCOPE_AND_LOSSLESS_SCHEMA_PENDING_FORMAT_AND_NATIVE_TESTS"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
r["elapsed_ns"]=time.monotonic_ns()-start
(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("APPLIED_") else 1)

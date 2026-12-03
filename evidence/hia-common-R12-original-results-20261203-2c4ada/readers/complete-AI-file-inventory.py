import pathlib,os,stat,json,hashlib,sys,time,shutil,subprocess,concurrent.futures
root=pathlib.Path("/home/qq/HeptaRuntimeTasks/hia-R12-current-installed-ai395-20261203-2c4ada-v1")
out=pathlib.Path("/home/qq/HeptaRuntimeTasks/hia-R12-installed-original-complete-inventory-ai395-20261203-2c4ada-v1");out.mkdir(mode=0o700,exist_ok=False)
start=time.monotonic_ns();errors=[];rows=[]
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
unit=subprocess.run(["systemctl","--user","show","hia-R12-common-installed-2c4ada-v1.service","--property=ActiveState,SubState,Result,ExecMainStatus,MainPID,InvocationID,ControlGroup"],capture_output=True,text=True,timeout=5)
props=dict(x.split("=",1) for x in unit.stdout.splitlines() if "=" in x)
if unit.returncode or props.get("InvocationID")!="7c85ed67794d4c9aa2eee0178ecc4ed2" or props.get("ActiveState")!="failed" or props.get("MainPID")!="0":raise ValueError("original campaign not terminal")
paths=[]
for d,ds,fs in os.walk(root,followlinks=False):
 for name in list(ds):
  q=pathlib.Path(d)/name
  if q.is_symlink():paths.append(q);ds.remove(name)
 paths.extend(pathlib.Path(d)/name for name in fs)
def read(p):
 st=p.lstat();r={"path":p.relative_to(root).as_posix(),"identity":ident(st)}
 if stat.S_ISLNK(st.st_mode):
  b=os.fsencode(os.readlink(p));r.update(kind="symlink",target=os.fsdecode(b),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
 elif stat.S_ISREG(st.st_mode):
  h=hashlib.sha256();n=0
  with p.open("rb") as f:
   if ident(os.fstat(f.fileno()))!=ident(st):raise ValueError("file identity")
   while b:=f.read(1<<20):h.update(b);n+=len(b)
  if n!=st.st_size:raise ValueError("file size")
  r.update(kind="regular",bytes=n,sha256=h.hexdigest())
 else:raise ValueError("special artifact "+str(p))
 if ident(p.lstat())!=ident(st):raise ValueError("artifact changed")
 return r
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:rows=sorted(pool.map(read,paths),key=lambda x:x["path"])
raw=(json.dumps(rows,sort_keys=True,separators=(",",":"))+"\n").encode();(out/"FILES.json").write_bytes(raw)
r={"schema":"hia.R12.actual-original-failed-installed-inventory.v1","unit":props,"root":str(root),"status":"ORIGINAL_FAILURE_FULLY_HASHED","model_requests":0,"native_calls":0,"source_rerun":False,"original_campaign_qualified":False,"nodes":len(rows),"regular_files":sum(x["kind"]=="regular" for x in rows),"symlinks":sum(x["kind"]=="symlink" for x in rows),"logical_file_bytes":sum(x["bytes"] for x in rows if x["kind"]=="regular"),"distinct_content_sha256":len({(x["sha256"],x["bytes"]) for x in rows if x["kind"]=="regular"}),"inventory":{"path":str(out/"FILES.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},"disk_free":shutil.disk_usage(out).free,"elapsed_ns":time.monotonic_ns()-start,"symlink_entries":[x for x in rows if x["kind"]=="symlink"],"possible_private_key_names":[x["path"] for x in rows if pathlib.Path(x["path"]).name in ("id_rsa","id_ed25519","id_ecdsa","authorized_keys","auth.json")]}
raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(raw)
print(json.dumps({"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"readback":r},sort_keys=True))

import concurrent.futures,fcntl,hashlib,json,os,pathlib,shutil,stat,subprocess,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
parent=base/"stage7d-exec-http-only-common-v1/source"
out=base/"stage8-frozen-maintenance-tools-v1"
source=out/"source"
payload=json.loads(sys.stdin.read())
out.mkdir(mode=0o700,exist_ok=False)
source.mkdir(mode=0o700)
r={"schema":"hepta.runtime.codex-maintenance-stage8-source-preparation.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"parent_source_modified":False,"registered_source_count":0}
start=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
try:
 raw=(base/"stage7d-original-402-project-gate-v1/REPORT.json").read_bytes()
 need(sha(raw)=="6b02876d2cb9de8489360ff060307f04439486c6988671c18672e0d3f412ad1e","parent full gate receipt changed")
 pr=json.loads(raw);need(pr["status"]=="PASS_ORIGINAL_402_PROJECT_GATE_WITH_EXPLICIT_EXEC_HTTP_ONLY_AND_LOCAL_GIT_FIXTURES" and pr["source_before_after_equal"],"parent not exact passed source")
 snap=(base/"stage7d-exec-http-only-source-index-v2/source-before.json").read_bytes()
 need(sha(snap)=="e6246dedcfe520d66857f2d0387c121db9aa2ab08ef3b731a0d644c50b16b0dc","parent full source inventory changed")
 rows=json.loads(snap);need(len(rows)==5404 and len({x["path"] for x in rows})==5404,"parent source set changed")
 def copy(row):
  rel=pathlib.PurePosixPath(row["path"]);need(not rel.is_absolute() and ".." not in rel.parts,"unsafe source path")
  p=parent/rel;s=p.lstat();dest=source/rel;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  if row["mode"]=="120000":
   need(stat.S_ISLNK(s.st_mode) and p.resolve().is_relative_to(parent),"source symlink differs")
   raw=os.readlink(p).encode();need(not pathlib.PurePosixPath(raw.decode()).is_absolute(),"absolute source link")
  else:
   need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and bool(s.st_mode&0o111)==(row["mode"]=="100755"),"source mode changed")
   fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);need(ident(os.fstat(fd))==ident(s),"source fd identity changed")
   raw=b""
   while True:
    part=os.read(fd,1<<20)
    if not part:break
    raw+=part;need(len(raw)<=row["bytes"],"source grew")
   need(ident(os.fstat(fd))==ident(s),"source changed during read");os.close(fd)
  need(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["blob"],"source bytes changed: "+str(rel))
  need(ident(p.lstat())==ident(s),"source named identity changed")
  if row["mode"]=="120000":
   dest.symlink_to(raw.decode());need(dest.resolve().is_relative_to(source),"copied source link escapes")
   readback=os.readlink(dest).encode()
  else:
   with dest.open("xb") as f:f.write(raw)
   dest.chmod(0o755 if row["mode"]=="100755" else 0o644)
   need(dest.stat().st_nlink==1 and dest.stat().st_ino!=s.st_ino,"source hardlink copied")
   readback=dest.read_bytes()
  need(readback==raw,"copied bytes differ")
  return row
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:copied=list(pool.map(copy,rows))
 need(copied==rows,"source copy set differs")
 (out/"source-before.json").write_bytes(snap)
 catalog=payload["catalog"];need(isinstance(catalog,list) and len(catalog)==8,"frozen catalog absent")
 catalog=sorted(catalog,key=lambda x:x["name"])
 canonical=json.dumps(catalog,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
 (out/"frozen-maintenance-catalog.json").write_bytes(canonical+b"\n")
 r.update(registered_source_count=len(rows),registered_source_bytes=sum(x["bytes"] for x in rows),source=str(source),parent_source=str(parent),parent_had_git=(parent/".git").exists(),source_inventory_sha256=sha(snap),catalog_canonical_sha256=sha(canonical),catalog_bytes=len(canonical),catalog_order=[x["name"] for x in catalog],parent_report_sha256=sha(raw))
 rg=shutil.which("rg")
 need(rg is not None,"rg unavailable")
 p=subprocess.run([rg,"-n","JsonSchema \\{","-g","*.rs",str(source/"codex-rs")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
 need(p.returncode==0 and not p.stderr and len(p.stdout)<1<<20,"schema literal search failed")
 (out/"json-schema-literals.txt").write_bytes(p.stdout)
 r["schema_literal_search"]={"bytes":len(p.stdout),"sha256":sha(p.stdout),"lines":len(p.stdout.splitlines())}
 r["inspection_directories"]=[x.name for x in base.iterdir() if x.is_dir() and ("inspect" in x.name or "cli-live" in x.name)]
 r["status"]="PASS_EXACT_PASSED_PARENT_COPIED_NO_PATCH_YET"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
r["elapsed_ns"]=time.monotonic_ns()-start
(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)

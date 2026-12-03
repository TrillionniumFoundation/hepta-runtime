import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1");root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source";out=root/"original-approval-fixes-apply-v1";out.mkdir(mode=0o700)
r={"schema":"hia.stage8.original-approval-fixes-apply.v1","status":"HOLD","source_before_expected":"52c82de3e2542678ad6ddc9c71345d8b1c86eb514632fbff08d3a3e972296d06","patches_applied":False,"model_requests":0,"input_count_requests":0,"test_invocations":0,"calls":[]};locks=[];rows=None;aux=None;began=False
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def save(): (out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
def ident(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def readrow(row):
 p=source/row["path"];s=p.lstat()
 if row["mode"]=="120000":
  need(stat.S_ISLNK(s.st_mode) and p.resolve(strict=True).is_relative_to(source),"source symlink");raw=os.readlink(p).encode()
 else:
  need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and bool(s.st_mode&0o111)==(row["mode"]=="100755"),"source mode");raw=p.read_bytes()
 need(ident(s)==ident(p.lstat()),"source race")
 new=dict(row);new.update(bytes=len(raw),sha256=sha(raw),blob=blob(raw));return new
def checkaux():
 for row in aux:
  p=source/row["path"];s=p.lstat();need(list(ident(s))==row["identity"],"auxiliary metadata changed")
  raw=os.readlink(p).encode() if row["kind"]=="symlink" else p.read_bytes()
  need(ident(s)==ident(p.lstat()) and len(raw)==row["bytes"] and sha(raw)==row["sha256"],"auxiliary bytes changed")
def snapshot():
 actual=set()
 for d,dirs,names in os.walk(source,topdown=True,followlinks=False):
  p=pathlib.Path(d)
  if p==source:dirs[:]=[n for n in dirs if n!=".git"]
  for n in list(dirs):
   q=p/n
   if q.is_symlink():actual.add(q.relative_to(source).as_posix());dirs.remove(n)
  actual.update((p/n).relative_to(source).as_posix() for n in names)
 expected={x["path"] for x in rows}|{x["path"] for x in aux}
 need(actual in (expected,expected|{"codex-rs/target/nextest/local/junit.xml"}),"unregistered source entry")
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:result=list(pool.map(readrow,rows))
 checkaux();return result
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 oldraw=(root/"original-project-fix-v1/source-after.json").read_bytes();need(sha(oldraw)==r["source_before_expected"],"source manifest preimage")
 rows=json.loads(oldraw);need(len(rows)==5412,"source set")
 auxraw=(root/"format-v1/formatter-auxiliary.json").read_bytes();need(sha(auxraw)=="4a2c856b67d58e46e6e6dd432aab29bc682dbd473a84183f55b24a898b35e994","auxiliary inventory");aux=json.loads(auxraw);need(len(aux)==86,"auxiliary count")
 before=snapshot();need(before==rows,"source before changed");began=True;(out/"source-before.json").write_bytes(oldraw);(out/"formatter-auxiliary-before.json").write_bytes(auxraw)
 specs=[("root-skill-terminal-consumption-fix-v1","codex-rs/core/tests/suite/skill_approval.rs","002bf823adbbb4bd8849eb8098e6a884430e845a7c34602f6364d9a79c6c9b7a"),("root-unified-denied-read-approval-fix-v1","codex-rs/core/src/tools/runtimes/shell/unix_escalation.rs","80faa5f4436dd7c22d8a9847eb353cd788eea75ea81af57aa0e5114b53aaf8")]
 specs[1]=(specs[1][0],specs[1][1],"80faa5f4436dd7c22d8a9847eb353cd78837eea75ea81af57aa0e5114b53aaf8")
 patches=[];expected_after={};r["proposals"]=[]
 for folder,target,pin in specs:
  rr=(root/folder/"REPORT.json").read_bytes();need(sha(rr)==pin,"proposal report changed");value=json.loads(rr);parts={}
  for frow in value["files"]:
   p=pathlib.Path(frow["path"]);data=p.read_bytes();need(len(data)==frow["bytes"] and sha(data)==frow["sha256"] and blob(data)==frow["git_blob"],"proposal file changed")
   parts[p.name]=data
  need((source/target).read_bytes()==parts["original.rs"],"target source preimage differs")
  (out/(folder+".patch")).write_bytes(parts["fix.patch"]);patches.append(parts["fix.patch"]);expected_after[target]=parts["candidate.rs"]
  r["proposals"].append({"path":str(root/folder/"REPORT.json"),"sha256":pin,"target":target,"before_sha256":sha(parts["original.rs"]),"after_sha256":sha(parts["candidate.rs"]),"after_blob":blob(parts["candidate.rs"])})
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py";need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","original owned helper changed")
 sp=importlib.util.spec_from_file_location("approval_apply_owner",helper);own=importlib.util.module_from_spec(sp);sp.loader.exec_module(own)
 env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_NO_REPLACE_OBJECTS":"1"}
 patch=b"".join(patches)
 for label,args in [("git-apply-check",["--check"]),("git-apply",[])]:
  rec,o,e=own.run_owned(["/usr/bin/git","-c","core.autocrlf=false","apply","--whitespace=nowarn",*args],cwd=source,stdin=patch,output=out/label,timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
  r["calls"].append({"label":label,"receipt":rec});save();need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and not o and not e,"normal Git apply failed")
  if label=="git-apply":r["patches_applied"]=True
 for target,data in expected_after.items():need((source/target).read_bytes()==data,"applied bytes differ from reviewed candidate")
 after=snapshot();changed=[a["path"] for a,b in zip(after,rows) if a!=b];need(set(changed)==set(expected_after),"unexpected source changes")
 newraw=(json.dumps(after,sort_keys=True,indent=2)+"\n").encode();(out/"source-after.json").write_bytes(newraw);(out/"formatter-auxiliary-after.json").write_bytes(auxraw)
 r.update(status="PASS_TWO_REVIEWED_FIXES_APPLIED_TESTS_PENDING",source_after_sha256=sha(newraw),source_files=len(after),source_bytes=sum(x["bytes"] for x in after),changed_paths=changed,formatter_auxiliary_before_after_equal=True,full_project_qualification=False)
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 if began and "source_after_sha256" not in r:
  try:
   after=snapshot();raw=(json.dumps(after,sort_keys=True,indent=2)+"\n").encode();(out/"failed-source-after.json").write_bytes(raw);r["failed_source_after_sha256"]=sha(raw)
  except BaseException as e:r["postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 save()
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":r["status"],"path":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"source_after_sha256":r.get("source_after_sha256"),"changed_paths":r.get("changed_paths"),"error":r.get("error"),"postcheck_error":r.get("postcheck_error")},sort_keys=True))
sys.exit(0 if r["status"].startswith("PASS") else 1)

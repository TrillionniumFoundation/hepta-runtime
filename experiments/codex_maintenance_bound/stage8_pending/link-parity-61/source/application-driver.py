import concurrent.futures,fcntl,hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1");root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source";out=root/"original-link-parity-fixtures-apply-v1";out.mkdir(mode=0o700)
r={"schema":"hia.stage8.original-link-parity-fixtures-apply.v1","status":"HOLD","source_before_expected":"b87151dce8db1b1243c640c3b695ab3b7e4135d46f4e32e038905332c69d3a84","patches_applied":False,"model_requests":0,"input_count_requests":0,"test_invocations":0,"calls":[]};locks=[];rows=None;aux=None;began=False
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
 payload=json.loads(sys.stdin.read());need(set(payload)=={"proposals"} and len(payload["proposals"])==2,"two reviewed proposals required")
 oldraw=(root/"original-sandbox-fixture-image-fixes-apply-v1/source-after.json").read_bytes();need(sha(oldraw)==r["source_before_expected"],"source manifest preimage")
 rows=json.loads(oldraw);need(len(rows)==5412,"source set")
 auxraw=(root/"format-v1/formatter-auxiliary.json").read_bytes();need(sha(auxraw)=="4a2c856b67d58e46e6e6dd432aab29bc682dbd473a84183f55b24a898b35e994","auxiliary inventory");aux=json.loads(auxraw);need(len(aux)==86,"auxiliary count")
 before=snapshot();need(before==rows,"source before changed");began=True;(out/"source-before.json").write_bytes(oldraw);(out/"formatter-auxiliary-before.json").write_bytes(auxraw)
 patches=[];expected_after={};r["proposals"]=[]
 for spec in payload["proposals"]:
  directory=root/spec["folder"];report_path=directory/spec["report_name"];rr=report_path.read_bytes();need(sha(rr)==spec["report_sha256"],"proposal report changed")
  pp=directory/spec["patch_name"];ps=pp.lstat();patch=pp.read_bytes()
  need(stat.S_ISREG(ps.st_mode) and ps.st_nlink==1 and ps.st_uid==os.getuid() and ident(ps)==ident(pp.lstat()) and len(patch)==spec["patch_bytes"] and sha(patch)==spec["patch_sha256"],"proposal patch changed")
  patches.append(patch);(out/(spec["folder"]+".patch")).write_bytes(patch)
  for target,pin in spec["targets"].items():
   need(target not in expected_after and target in {row["path"] for row in rows},"duplicate/unregistered proposal target")
   expected_after[target]=pin
  r["proposals"].append({"report_path":str(report_path),"report_bytes":len(rr),"report_sha256":sha(rr),"patch_path":str(pp),"patch_bytes":len(patch),"patch_sha256":sha(patch),"targets":spec["targets"]})
 need(len(expected_after)==2,"reviewed target union differs")
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py";need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","original owned helper changed")
 sp=importlib.util.spec_from_file_location("combined_repairs_apply_owner",helper);owned=importlib.util.module_from_spec(sp);sp.loader.exec_module(owned)
 env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_NO_REPLACE_OBJECTS":"1","PYTHONDONTWRITEBYTECODE":"1"}
 patch=b"".join(patches);(out/"combined-reviewed.patch").write_bytes(patch)
 for label,args in [("git-apply-check",["--check"]),("git-apply",[])]:
  rec,o,e=owned.run_owned(["/usr/bin/git","-c","core.autocrlf=false","apply","--whitespace=nowarn",*args],cwd=source,stdin=patch,output=out/label,timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
  r["calls"].append({"label":label,"receipt":rec});save();need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and not o and not e,"normal Git apply failed")
  if label=="git-apply":r["patches_applied"]=True
 for target,pin in expected_after.items():
  data=(source/target).read_bytes();need(len(data)==pin["bytes"] and sha(data)==pin["sha256"],"applied bytes differ from reviewed candidate: "+target)
 applied=snapshot();changed=[a["path"] for a,b in zip(applied,rows) if a!=b];need(set(changed)==set(expected_after),"unexpected source changes during apply")
 applied_raw=(json.dumps(applied,sort_keys=True,indent=2)+"\n").encode();(out/"source-applied-before-formatter.json").write_bytes(applied_raw)
 r["source_applied_sha256"]=sha(applied_raw);r["applied_changed_paths"]=changed
 legacy_owned=owned
 development_root=root/"development-observer-v2"
 preparation=(development_root/"REPORT.json").read_bytes()
 need(sha(preparation)=="104cbb8f36f91913a5e322ba1788de8b93f1f7f865f75393dfd0502889ed37a0","development observer source capture differs")
 dp=json.loads(preparation)
 need(dp["source_commit"]=="f7c04438094e0b20b020247f3900e20fe4f3a62d" and dp["upstream_native_cases_executed"]==0 and dp["parser_controls"]["tests_run"]==3 and dp["parser_controls"]["failures"]==dp["parser_controls"]["errors"]==dp["parser_controls"]["skips"]==0,"development source checkpoint differs")
 for row in dp["files"]:
  p=pathlib.Path(row["path"]);before_file=p.lstat();raw=p.read_bytes()
  need(stat.S_ISREG(before_file.st_mode) and before_file.st_nlink==1 and before_file.st_uid==os.getuid() and stat.S_IMODE(before_file.st_mode)==0o400 and ident(before_file)==ident(p.lstat()) and len(raw)==row["bytes"] and sha(raw)==row["sha256"],"development observer source custody differs")
  need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["blob"],"development observer Git blob differs")
 ds=importlib.util.spec_from_file_location("stage8_development_owner",development_root/"development_owned.py")
 development=importlib.util.module_from_spec(ds);ds.loader.exec_module(development)
 unit=development.resources.owned_unit_name()
 control_env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","XDG_RUNTIME_DIR":"/run/user/"+str(os.getuid()),"PYTHONDONTWRITEBYTECODE":"1"}
 runtime_path=pathlib.Path(control_env["XDG_RUNTIME_DIR"]);runtime_stat=runtime_path.lstat()
 need(stat.S_ISDIR(runtime_stat.st_mode) and runtime_stat.st_uid==os.getuid() and not runtime_stat.st_mode&0o022 and runtime_path.resolve()==runtime_path,"actual user systemd runtime directory differs")
 show=["/usr/bin/systemctl","--user","show",unit,"-p","Id","-p","MainPID","-p","ControlGroup","-p","ActiveState","-p","MemoryMax","-p","MemorySwapMax"]
 def resource_call(label,args):
  rr,oo,ee=legacy_owned.run_owned(args,cwd=out,stdin=b"",output=out/label,timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=control_env)
  r["calls"].append({"label":label,"receipt":rr});save()
  need(rr["status"]=="RETURNED" and rr["returncode"]==0 and rr["termination_confirmed"] and not ee,"actual resource setup command failed")
  return oo
 before_props=development.resources.systemd_properties(resource_call("actual-unit-before",show))
 need(before_props.get("Id")==unit and before_props.get("MemoryMax")==str(16<<30) and before_props.get("ControlGroup")==development.resources._cgroup()[1],"actual requested H unit memory cap is absent")
 if (development.resources._cgroup()[2]/"memory.swap.max").exists():
  resource_call("actual-own-unit-swap-zero",["/usr/bin/systemctl","--user","set-property","--runtime",unit,"MemorySwapMax=0"])
 after_props=development.resources.systemd_properties(resource_call("actual-unit-after",show))
 r["development_profile"]=development.configure(helper,after_props)
 r["development_profile"]["before_systemd_properties"]=before_props
 r["development_source_capture"]={"path":str(development_root/"REPORT.json"),"bytes":len(preparation),"sha256":sha(preparation),"source_commit":dp["source_commit"],"files":dp["files"]}
 r["original_failed_resource_and_cleanup_parent_reports"]={"address_space":"85f5baf46424224c788f265fc099b4ca6f6852a324d839656240a9d2f68e0e69","adopted_children":"926e884b734dd4c8e0085c7fd5cfa7c82fc43743f42726f6ba86f09972f51604"}

 env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
 env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0",LANG="C",LC_ALL="C",LC_CTYPE="C")
 fixture_config=base/"stage7b-original-resume-local-git-fixture-v1/fixture-git.conf";fraw=fixture_config.read_bytes();need(len(fraw)==277 and sha(fraw)=="a35a6277d34f930cbeb3bfb63d4d36938c11ff7b304695d98fc43f391d9be438","original offline fixture config differs")
 env["GIT_CONFIG_GLOBAL"]=str(fixture_config);env["GIT_TRACE2_EVENT"]=str(out/"git-trace2.jsonl")
 private_tmp=pathlib.Path("/var/tmp/hia-p1-link-parity-fmt-2c4ada-v1")
 for ancestor in (private_tmp.parent,*private_tmp.parent.parents):need(not (ancestor/".git").exists() and not (ancestor/".codex").exists(),"private temporary root has Git/config ancestor")
 private_tmp.mkdir(mode=0o700);ts=private_tmp.lstat();need(ts.st_uid==os.getuid() and stat.S_IMODE(ts.st_mode)==0o700 and private_tmp.resolve()==private_tmp,"private temporary root custody")
 env["TMPDIR"]=str(private_tmp)
 r["format_environment_keys"]=sorted(env);r["format_tmpdir"]=str(private_tmp);r["format_locale"]="C"
 rec,o,e=development.run_owned(["/home/qian-qi/.cargo/bin/just","fmt"],cwd=source/"codex-rs",stdin=b"",output=out/"original-format",timeout_s=1800,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 r["calls"].append({"label":"original-format","receipt":rec});r["format_receipt"]=rec;save()
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"],"original just fmt failed")
 after=snapshot();changed=[a["path"] for a,b in zip(after,rows) if a!=b];formatted=[a["path"] for a,b in zip(after,applied) if a!=b]
 need(set(changed)==set(expected_after) and set(formatted)<=set(expected_after),"formatter changed an unrelated source")
 need(sha(fixture_config.read_bytes())=="a35a6277d34f930cbeb3bfb63d4d36938c11ff7b304695d98fc43f391d9be438","public fixture config changed")
 newraw=(json.dumps(after,sort_keys=True,indent=2)+"\n").encode();(out/"source-after.json").write_bytes(newraw);(out/"formatter-auxiliary-after.json").write_bytes(auxraw)
 for target in sorted(expected_after):
  p=out/"formatted-candidate"/target;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes((source/target).read_bytes());p.chmod(0o400)
 r.update(status="PASS_LINK_PARITY_FIXTURES_APPLIED_AND_FORMATTED_COMPLETE_SOURCE_BINDING_PENDING",source_after_sha256=sha(newraw),source_files=len(after),source_bytes=sum(x["bytes"] for x in after),changed_paths=changed,formatter_changed_paths=formatted,formatter_auxiliary_before_after_equal=True,full_project_qualification=False,formatted_candidate_records=[row for row in after if row["path"] in expected_after])
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 if began and "source_after_sha256" not in r:
  try:
   after=snapshot();raw=(json.dumps(after,sort_keys=True,indent=2)+"\n").encode();(out/"failed-source-after.json").write_bytes(raw);r["failed_source_after_sha256"]=sha(raw)
  except BaseException as e:r["postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 save()
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":r["status"],"path":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"source_after_sha256":r.get("source_after_sha256"),"changed_paths":r.get("changed_paths"),"formatter_changed_paths":r.get("formatter_changed_paths"),"error":r.get("error"),"postcheck_error":r.get("postcheck_error")},sort_keys=True))
sys.exit(0 if r["status"].startswith("PASS") else 1)

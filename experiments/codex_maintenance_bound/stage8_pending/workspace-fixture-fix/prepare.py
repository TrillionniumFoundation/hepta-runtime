import difflib,hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077)
root=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1/stage8-frozen-maintenance-tools-v1");source=root/"source";out=root/"fixture-workspace-initialization-fix-v1";out.mkdir(mode=0o700)
r={"schema":"hia.codex-test-fixture-workspace-initialization-proposal.v1","status":"HOLD","source_mutations":0,"test_invocations":0,"model_requests":0,"input_count_requests":0,"source_parent_manifest_sha256":"842ea71e175baf46fef7c6e4d5b5d014856397fe186e912d461eb542100c5a0a","files":[]};start=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def need(v,msg):
 if not v:raise ValueError(msg)
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def write(name,raw):
 p=out/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(0o400);return {"path":str(p),"bytes":len(raw),"sha256":sha(raw),"blob":blob(raw)}
try:
 data=json.loads(sys.stdin.read());need(len(data)==3,"proposal set differs");patch=[]
 snap=(root/"original-approval-fixes-apply-v1/source-after.json").read_bytes();need(sha(snap)==r["source_parent_manifest_sha256"],"parent manifest differs")
 for row in data:
  path=source/row["path"];before=path.lstat();original=path.read_bytes();need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.getuid() and ident(before)==ident(path.lstat()),"source identity differs")
  expected=row["original"].encode();candidate=row["candidate"].encode();need(original==expected and sha(original)==row["source_sha256"],"source preimage differs")
  need(candidate!=original and candidate.endswith(b"\n"),"candidate invalid")
  patch.extend(difflib.unified_diff(row["original"].splitlines(keepends=True),row["candidate"].splitlines(keepends=True),fromfile="a/"+row["path"],tofile="b/"+row["path"]))
  r["files"].append({"relative_path":row["path"],"source_identity":ident(before),"original":write("original/"+row["path"],original),"candidate":write("candidate/"+row["path"],candidate)})
 patch_bytes="".join(patch).encode();r["patch"]=write("fixture-workspace.patch",patch_bytes)
 helper=root.parent/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py";hb=helper.read_bytes();need(sha(hb)=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper differs")
 sp=importlib.util.spec_from_file_location("fixture_proposal_owned",helper);owner=importlib.util.module_from_spec(sp);sp.loader.exec_module(owner)
 rec,stdout,stderr=owner.run_owned(["/usr/bin/git","-C",str(source),"apply","--check",r["patch"]["path"]],cwd=out,stdin=b"",output=out/"apply-check",timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_NO_REPLACE_OBJECTS":"1","PYTHONDONTWRITEBYTECODE":"1"})
 r["normal_apply_check"]=rec;r["stdout_sha256"]=sha(stdout);r["stderr_sha256"]=sha(stderr)
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and not stdout and not stderr,"normal patch check failed")
 for row in r["files"]:
  p=source/row["relative_path"];need(ident(p.lstat())==row["source_identity"] and sha(p.read_bytes())==row["original"]["sha256"],"source mutated during proposal")
 r["status"]="PASS_PATCH_CHECK_SOURCE_UNMODIFIED_NATIVE_REGRESSION_PENDING"
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
r["elapsed_ns"]=time.monotonic_ns()-start
raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(raw);print(json.dumps({"path":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"report":r},sort_keys=True));sys.exit(0 if r["status"].startswith("PASS_") else 1)

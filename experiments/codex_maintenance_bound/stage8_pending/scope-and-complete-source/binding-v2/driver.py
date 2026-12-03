import concurrent.futures,difflib,fcntl,hashlib,importlib.util,json,os,pathlib,re,stat,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
root=base/"stage8-frozen-maintenance-tools-v1";source=root/"source";donor=base/"stage7d-exec-http-only-common-v1/source"
payload=json.loads(sys.stdin.read());out=root/"complete-source-binding-v2";out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hepta.runtime.stage8-complete-source-binding.v1","status":"HOLD","model_requests":0,"input_count_requests":0,"source_bytes_modified":False,"private_git_metadata_rebased_to_original_upstream":False,"donor_modified":False,"calls":[]}
started=time.monotonic_ns();locks=[];rows=None;source_manifest=None
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def save():
 r["elapsed_ns"]=time.monotonic_ns()-started;(out/"REPORT.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
def identity(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def verify_row(row):
 p=source/row["path"];b=p.lstat()
 if row["mode"]=="120000":
  need(stat.S_ISLNK(b.st_mode) and p.resolve(strict=True).is_relative_to(source),"source link differs");raw=os.readlink(p).encode()
 else:
  need(stat.S_ISREG(b.st_mode) and b.st_nlink==1 and b.st_uid==os.getuid() and bool(b.st_mode&0o111)==(row["mode"]=="100755"),"source file identity differs");raw=p.read_bytes()
 need(identity(p.lstat())==identity(b) and len(raw)==row["bytes"] and sha(raw)==row["sha256"] and blob(raw)==row["blob"],"complete source bytes differ: "+row["path"])
 return row
def snapshot():
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:need(list(pool.map(verify_row,rows))==rows,"complete source inventory differs")
 return source_manifest
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 # This operation changes only the independently created private Git metadata.
 # It waits until the actual scope invocation has terminated and releases no
 # test/model work on failure.
 sr=(root/"original-scope-gate-v2/REPORT.json").read_bytes();sp=json.loads(sr)
 need(sp["status"]=="PASS_ORIGINAL_SCOPE_GATE" and sp["test_receipt"]["returncode"]==0 and sp["test_receipt"]["termination_confirmed"],"actual scope gate is incomplete")
 r["retained_binding_v1_report_sha256"]="376f01d8bd95517fe31aed2f679b2a7da8b5f99202ec5be48dcb04f76148ce1f"
 r["public_object_import_threads"]=1
 r["scope_dependency"]={"path":str(root/"original-scope-gate-v2/REPORT.json"),"bytes":len(sr),"sha256":sha(sr)}
 dr=(root/"complete-upstream-diff-readonly-v1/REPORT.json").read_bytes();need(sha(dr)=="0b4fc8a83e0028ec62d9590710f084c7b2554cfd757d5addf043a0cf387e2e62","whole upstream diff report changed")
 changes_raw=(root/"complete-upstream-diff-readonly-v1/changes.json").read_bytes();need(sha(changes_raw)=="0b45ec4ce088406f1e80a99701790272973fa656c8238234b8011456e9e75d6f","whole upstream diff manifest changed")
 changes=json.loads(changes_raw);need(len(changes)==53 and [c["path"] for c in changes]==payload["approved_paths"],"cumulative registered source scope changed")
 source_manifest=(root/"original-project-fix-v1/source-after.json").read_bytes();need(sha(source_manifest)=="52c82de3e2542678ad6ddc9c71345d8b1c86eb514632fbff08d3a3e972296d06","current whole source manifest changed")
 rows=json.loads(source_manifest);need(len(rows)==5412 and sp["source_after_sha256"]==sha(source_manifest),"test/source authority differs")
 (out/"source-before.json").write_bytes(snapshot())
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py";need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper changed")
 spec=importlib.util.spec_from_file_location("stage8_binding_owned",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR"}}
 env.update(PATH="/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1")
 def call(label,argv,*,cwd=source,stdin=b"",timeout=60,allowed=(0,)):
  rec,o,e=owned.run_owned(argv,cwd=cwd,stdin=stdin,output=out/label,timeout_s=timeout,cleanup_s=3,memory_bytes=1<<30,maximum_output=16<<20,env=env)
  r["calls"].append({"label":label,"receipt":rec});save();need(rec["status"]=="RETURNED" and rec["returncode"] in allowed and rec["termination_confirmed"],"source binding command failed: "+label);return o,e
 first,_=call("donor-identity-before",["/usr/bin/git","rev-parse","HEAD","HEAD^{tree}"],cwd=donor)
 need(first==b"65ff1dc04ebdfba864f46cd9c520d48fc9359753\n6c4d9c247f20ef879c8572eec76798edf9e96425\n","original donor Git identity changed")
 gitdir=source/".git";need(gitdir.is_dir() and not gitdir.is_symlink(),"private Git directory differs")
 for name in ("HEAD","index","config"):
  p=gitdir/name;raw=p.read_bytes();(out/("private-git-before-"+name)).write_bytes(raw)
  r.setdefault("private_git_before",{})[name]={"bytes":len(raw),"sha256":sha(raw)}
 # No checkout/reset of the source worktree and no shared-object alternate.
 call("fetch-original-public-objects",["/usr/bin/git","-c","pack.threads=1","fetch","--no-tags","--no-write-fetch-head","--upload-pack=/usr/bin/git -c pack.threads=1 upload-pack",str(donor),"HEAD"],timeout=120)
 call("register-original-reference",["/usr/bin/git","update-ref","refs/heads/stage8-original-source","65ff1dc04ebdfba864f46cd9c520d48fc9359753"])
 call("register-private-head",["/usr/bin/git","symbolic-ref","HEAD","refs/heads/stage8-original-source"])
 call("register-original-index",["/usr/bin/git","read-tree","HEAD"])
 r["private_git_metadata_rebased_to_original_upstream"]=True
 need(not (gitdir/"objects/info/alternates").exists() and not list((gitdir/"objects").rglob("*.promisor")),"source object authority is external")
 batch=b"".join((c["original"]["blob"]+"\n").encode() for c in changes if c["original"] is not None)
 output,_=call("original-changed-source-blobs",["/usr/bin/git","cat-file","--batch"],stdin=batch)
 at=0;originals={}
 for c in changes:
  old=c["original"]
  if old is None:originals[c["path"]]=b"";continue
  end=output.index(b"\n",at);header=output[at:end].decode().split();need(len(header)==3 and header[:2]==[old["blob"],"blob"],"original blob frame differs")
  count=int(header[2]);at=end+1;raw=output[at:at+count];at+=count
  need(len(raw)==count and blob(raw)==old["blob"] and output[at:at+1]==b"\n","original blob bytes differ");at+=1;originals[c["path"]]=raw
 need(at==len(output),"original blob trailing bytes")
 patch=[];members=[]
 for c in changes:
  path=c["path"];candidate=c["candidate"];raw=(source/path).read_bytes();need(len(raw)==candidate["bytes"] and sha(raw)==candidate["sha256"] and blob(raw)==candidate["blob"],"registered changed source changed")
  old=originals[path];need(raw.endswith(b"\n") and (not old or old.endswith(b"\n")),"unregistered non-LF patch")
  patch.append("diff --git a/"+path+" b/"+path+"\n")
  if c["original"] is None:patch.append("new file mode 100644\n")
  patch.extend(difflib.unified_diff(old.decode().splitlines(keepends=True),raw.decode().splitlines(keepends=True),fromfile="/dev/null" if c["original"] is None else "a/"+path,tofile="b/"+path))
  members.append({"path":path,"bytes":len(raw),"sha256":sha(raw),"git_blob":blob(raw),"upstream_git_blob":None if c["original"] is None else c["original"]["blob"]})
 package=out/"package";package.mkdir(mode=0o700)
 patch_raw="".join(patch).encode();(package/"stage1.patch").write_bytes(patch_raw)
 original_apply=payload["original_apply"].encode();need(blob(original_apply)=="1f557ed3ae0ccf9620e64e7ba74890a4b36ffadf","original full-source verifier changed")
 replacement="EXPECTED = {"+",".join(json.dumps(p) for p in payload["approved_paths"])+"}"
 apply_text=re.sub(r"(?m)^EXPECTED = .+$",lambda _:replacement,original_apply.decode())
 need(apply_text!=original_apply.decode() and apply_text==payload["candidate_apply"],"full-source verifier differs beyond exact registered paths")
 (package/"apply.py").write_text(apply_text)
 manifest={"schema":"hepta.runtime.codex-maintenance-complete-derived-source.v1","status":"PENDING_FULL_PROJECT_GATES_AND_REAL_CLI_INSPECTION","upstream_commit":"44918ea10c0f99151c6710411b4322c2f5c96bea","upstream_import_commit":"65ff1dc04ebdfba864f46cd9c520d48fc9359753","upstream_tree":"6c4d9c247f20ef879c8572eec76798edf9e96425","upstream_file_count":5389,"candidate_file_count":5412,"candidate_manifest_sha256":sha(source_manifest),"registered_changed_files":53,"registered_new_files":23,"files":members,"patch_sha256":sha(patch_raw),"scope_gate_report_sha256":sha(sr),"model_requests":0,"provider_admitted":False,"real_model_comparison_qualified":False}
 (package/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
 call("normal-patch-forward-index-check",["/usr/bin/git","apply","--cached","--check","--whitespace=error-all",str(package/"stage1.patch")])
 call("normal-patch-reverse-worktree-check",["/usr/bin/git","apply","--reverse","--check","--whitespace=error-all",str(package/"stage1.patch")])
 call("original-complete-source-verifier",["/usr/bin/python3","-I","-B",str(package/"apply.py"),"--source",str(source),"--output",str(out/"verified-source"),"--verify-applied"],cwd=out,timeout=120)
 verified=(out/"verified-source/report.json").read_bytes();vr=json.loads(verified)
 need(vr["status"]=="APPLIED_VERIFIED" and vr["verified_upstream_files"]==5389 and vr["verified_registered_files"]==5412 and vr["files"]==members and vr["patch_sha256"]==sha(patch_raw),"normal complete-source closure differs")
 final,_=call("donor-identity-after",["/usr/bin/git","rev-parse","HEAD","HEAD^{tree}"],cwd=donor);need(final==first,"read-only donor changed")
 after=snapshot();(out/"source-after.json").write_bytes(after)
 r.update(status="PASS_COMPLETE_NORMAL_SOURCE_BINDING_PENDING_FULL_PROJECTS_AND_CLI",source_manifest_sha256=sha(after),source_before_after_equal=True,upstream_original_members=5389,candidate_members=5412,changed_members=53,new_members=23,normal_forward_and_reverse_checks=True,verifier_only_changed_expected_paths=True,verified_source_receipt={"path":str(out/"verified-source/report.json"),"bytes":len(verified),"sha256":sha(verified)},package_files=[{"path":p.name,"bytes":p.stat().st_size,"sha256":sha(p.read_bytes()),"git_blob":blob(p.read_bytes())} for p in sorted(package.iterdir())])
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 if rows is not None and source_manifest is not None and "source_before_after_equal" not in r:
  try:after=snapshot();(out/"source-after.json").write_bytes(after);r["source_before_after_equal"]=after==source_manifest
  except BaseException as e:r["postcheck_error"]={"type":type(e).__name__,"message":str(e)}
 save()
 for f in locks:fcntl.flock(f,fcntl.LOCK_UN);f.close()
raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":r["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":r.get("error"),"postcheck_error":r.get("postcheck_error"),"verified_source_receipt":r.get("verified_source_receipt"),"package_files":r.get("package_files")},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)

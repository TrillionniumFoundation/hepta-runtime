import pathlib,json,hashlib,os,stat,subprocess,sys,time,traceback,concurrent.futures,fcntl,importlib.util,difflib
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prepared=base/"stage7d-exec-http-only-common-v1";source=prepared/"source";old=base/"stage7c-resume-http-only-v3/source"
out=base/"stage7d-exec-http-only-source-index-v2";out.mkdir(mode=0o700,exist_ok=False)
report={"schema":"hepta.runtime.codex-exec-http-only-source-index.v2","status":"HOLD","original_preparation_retained":"HOLD","original_formatter_repeated":False,"rust_source_modified":False,"git_index_reconstructed_from_original_head":False,"product_model_requests":0,"product_input_count_requests":0,"steps":[]}
started=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(c,m):
 if not c:raise ValueError(m)
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started;(out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+chr(10))
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_INCREMENTAL="0")
locks=[]
def call(name,argv):
 r,o,e=owned.run_owned(["/usr/bin/python3","-I","-B",str(out/"capture-original-git.py"),json.dumps(argv),str(source),str(out/(name+"-git"))],cwd=source,stdin=b"",output=out/name,timeout_s=30,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 row={"phase":name,"actual_command":argv,"call":r};report["steps"].append(row);save()
 need(r["status"]=="RETURNED" and r["returncode"]==0 and r["termination_confirmed"] and not e,name+" failed")
 metadata=json.loads(o);need(metadata["schema"]=="hepta.codex.original-git-direct-capture.v1" and metadata["argv"]==argv and metadata["cwd"]==str(source) and metadata["returncode"]==0,"Git capture identity differs")
 data=[]
 for key in ("stdout","stderr"):
  record=metadata["files"][key];p=pathlib.Path(record["path"]);need(p==out/(name+"-git")/key,"Git output path differs");st=p.lstat();need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"Git output is not ordinary")
  raw=p.read_bytes();need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"Git output bytes differ");data.append(raw)
 row["direct_file_capture"]=metadata;save();return tuple(data)
def inventory(root,template,allow_changes):
 def check(row):
  p=root/row["path"];st=p.lstat()
  if row["mode"]=="120000":
   need(stat.S_ISLNK(st.st_mode) and p.resolve().is_relative_to(root),"source link invalid");b=os.readlink(p).encode()
  else:
   need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and bool(st.st_mode&0o111)==(row["mode"]=="100755"),"source mode invalid");b=p.read_bytes()
  after=p.lstat();need((st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_mode,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"source changed while read")
  actual={"path":row["path"],"mode":row["mode"],"bytes":len(b),"sha256":sha(b),"blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
  if row["path"] not in allow_changes:need(actual==row,"unrelated source bytes changed: "+row["path"])
  return actual
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:return list(pool.map(check,template))
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  lock=(base/name).open("a+b");fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(lock)
 (out/"capture-original-git.py").write_text("import pathlib,json,subprocess,sys,hashlib,os,stat\nargv=json.loads(sys.argv[1]);cwd=pathlib.Path(sys.argv[2]);target=pathlib.Path(sys.argv[3])\nassert argv and argv[0]==\"/usr/bin/git\"\ntarget.mkdir(mode=0o700,exist_ok=False)\npaths=[target/\"stdout\",target/\"stderr\"]\nfds=[os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600) for p in paths]\ntry:\n result=subprocess.run(argv,cwd=cwd,stdin=subprocess.DEVNULL,stdout=fds[0],stderr=fds[1],check=False)\n for fd in fds:os.fsync(fd)\nfinally:\n for fd in fds:os.close(fd)\nfiles={}\nfor key,p in zip((\"stdout\",\"stderr\"),paths):\n before=p.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1\n raw=p.read_bytes();after=p.lstat()\n assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)\n files[key]={\"path\":str(p),\"bytes\":len(raw),\"sha256\":hashlib.sha256(raw).hexdigest()}\nprint(json.dumps({\"schema\":\"hepta.codex.original-git-direct-capture.v1\",\"argv\":argv,\"cwd\":str(cwd),\"returncode\":result.returncode,\"files\":files}),flush=True)\nsys.exit(0 if result.returncode==0 else 1)\n")
 report["original_git_output_transport"]={"scope":"full stdout and stderr retained in owned regular files","per_command_seconds":30,"cleanup_seconds":3,"prior_pipe_timeout_retained":True}
 original_raw=(prepared/"REPORT.json").read_bytes();need(sha(original_raw)=="60df8812f789f2e72a050cc67b0850b93947f5e35838715c5b85f8f977c64dca","original preparation changed")
 original=json.loads(original_raw);need(original["status"]=="HOLD" and original["error"]["message"]=="unexpected new source path","different original failure")
 for name in ("clone-standalone","official-head","strict-git-objects","original-complete-formatter","unregistered-paths"):
  row=next(x for x in original["steps"] if x["phase"]==name);need(row["call"]["status"]=="RETURNED" and row["call"]["returncode"]==0 and row["call"]["termination_confirmed"],"original prerequisite incomplete: "+name)
 report["original_preparation"]={"path":str(prepared/"REPORT.json"),"bytes":len(original_raw),"sha256":sha(original_raw)}
 report["original_formatter"]=next(x["call"] for x in original["steps"] if x["phase"]=="original-complete-formatter")
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py";need(sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","owned helper changed")
 spec=importlib.util.spec_from_file_location("original_index_owner",helper);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 snapshot=(base/"stage7c-resume-http-only-v3/source-before.json").read_bytes();need(sha(snapshot)=="d72b5ece79a9d64c2807a2e8e298b9ae21df3773409acf2b73bb0c41ed99dcff","prior source snapshot changed")
 rows=json.loads(snapshot);payload=json.loads((prepared/"submitted-patch.json").read_bytes());allowed={x["path"] for x in payload["entries"]}
 need(len(rows)==5403 and len(allowed)==15 and sum(x["call_sites"] for x in payload["entries"])==38,"scope changed")
 need(all(x.startswith("codex-rs/exec/tests/suite/") for x in allowed),"non Exec scope")
 report["full_source_reader"]={"workers":8,"all_paths_required":True,"prior_serial_observation_retained":True,"prior_serial_report_sha256":"4e3bc5562291eba79a613a115526a559115e20d11dfc6576f540d069f83ad448"};save()
 before=inventory(source,rows,allowed)
 newpath="codex-rs/exec/tests/suite/http_only_fixture.rs";p=source/newpath;st=p.lstat();b=p.read_bytes();need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_mode&0o111,"new helper mode")
 before.append({"path":newpath,"mode":"100644","bytes":len(b),"sha256":sha(b),"blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()});before.sort(key=lambda x:x["path"])
 oldmap={x["path"]:x for x in rows};changed=[x["path"] for x in before if x["path"] not in oldmap or x!=oldmap[x["path"]]]
 need(set(changed)==allowed,"formatter changed unexpected source")
 tree,_=call("official-tree-members",["/usr/bin/git","ls-tree","-r","-z","HEAD"])
 tree_rows={}
 for item in tree.split(bytes([0])):
  if not item:continue
  meta,name=item.split(bytes([9]),1);mode,kind,blob=meta.decode().split();need(kind=="blob","tree nonblob");tree_rows[name.decode()]=(mode,blob)
 need(len(tree_rows)==5389,"official tree members changed")
 head,_=call("official-identity",["/usr/bin/git","rev-parse","HEAD","HEAD^{tree}"])
 need(head.decode().splitlines()==["65ff1dc04ebdfba864f46cd9c520d48fc9359753","6c4d9c247f20ef879c8572eec76798edf9e96425"],"official identity changed")
 stage,_=call("original-index",["/usr/bin/git","ls-files","--stage","-z"])
 initial_index={}
 for item in stage.split(bytes([0])):
  if not item:continue
  meta,name=item.split(bytes([9]),1);mode,blob,position=meta.decode().split();need(position=="0","unmerged original index");initial_index[name.decode()]=(mode,blob)
 need(not initial_index or initial_index==tree_rows,"original index contains unknown authority: do not overwrite")
 report["index_was_already_exact_original_tree"]=bool(initial_index)
 original_others=(prepared/"unregistered-paths/stdout").read_bytes();need(sha(original_others)=="6767c17a6aa8f67a3a3fe47ce42a94a439681699bc22cecd5a132335066cf0b7","original untracked output changed")
 others={x.decode() for x in original_others.split(bytes([0])) if x};need(others<={x["path"] for x in before},"original unexpected path is real, not just empty index")
 report["verified_original_index_entries"]=len(initial_index);report["original_untracked_paths"]=len(others);report["index_path_existed"]=(source/".git/index").exists()
 call("populate-original-index",["/usr/bin/git","read-tree","HEAD"])
 staged,_=call("populated-index",["/usr/bin/git","ls-files","--stage","-z"]);actual={}
 for item in staged.split(bytes([0])):
  if not item:continue
  meta,name=item.split(bytes([9]),1);mode,blob,stage=meta.decode().split();need(stage=="0","unmerged index");actual[name.decode()]=(mode,blob)
 need(actual==tree_rows,"index differs from exact original tree");report["git_index_reconstructed_from_original_head"]=True;report["index_entries"]=len(actual)
 current,_=call("unregistered-paths",["/usr/bin/git","ls-files","--others","--exclude-standard","-z"])
 need({x.decode() for x in current.split(bytes([0])) if x}=={x["path"] for x in before}-set(tree_rows),"unregistered source differs after normal index reconstruction")
 after=inventory(source,before,set());need(after==before,"Git index operation modified Rust source")
 full=(json.dumps(after,sort_keys=True)+chr(10)).encode();(out/"source-before.json").write_bytes(full)
 report["source"]={"path":str(source),"members":len(after),"bytes":sum(x["bytes"] for x in after),"snapshot_bytes":len(full),"snapshot_sha256":sha(full),"all_prior_source_paths_verified":True,"changed_paths":changed,"core_helper_unchanged":next(x for x in after if x["path"]=="codex-rs/core/tests/common/test_codex_exec.rs")["blob"]=="4020a4d9acf8c3379f3d6c2bbe178e2035dc9d89"}
 need(report["source"]["core_helper_unchanged"],"shared helper changed")
 patch=[];candidate=[]
 for entry in payload["entries"]:
  p=source/entry["path"];raw=p.read_bytes();q=out/"candidate"/entry["path"];q.parent.mkdir(mode=0o700,parents=True,exist_ok=True);q.write_bytes(raw)
  patch.extend(difflib.unified_diff(("" if entry["before"] is None else entry["before"]).splitlines(True),raw.decode().splitlines(True),fromfile="a/"+entry["path"],tofile="b/"+entry["path"]))
  candidate.append({"path":entry["path"],"bytes":len(raw),"sha256":sha(raw)})
 patch_raw="".join(patch).encode();(out/"exec-http-only-fixture.patch").write_bytes(patch_raw);report["patch"]={"bytes":len(patch_raw),"sha256":sha(patch_raw)};report["candidate_files"]=candidate
 need(inventory(old,rows,set())==rows,"prior source changed")
 need((prepared/"REPORT.json").read_bytes()==original_raw,"original HOLD rewritten")
 report["prior_source_after_equal"]=True;report["source_bytes_before_after_index_equal"]=True;report["status"]="SOURCE_INDEX_AND_ORIGINAL_FORMATTER_CLOSED_TESTS_PENDING"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"source":report.get("source")}),flush=True)
 for lock in locks:fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
sys.exit(0 if report["status"]=="SOURCE_INDEX_AND_ORIGINAL_FORMATTER_CLOSED_TESTS_PENDING" else 1)

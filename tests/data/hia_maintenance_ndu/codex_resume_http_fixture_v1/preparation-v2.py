import fcntl,hashlib,importlib.util,json,os,pathlib,shutil,stat,subprocess,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
prior=base/"stage7b-namespace-controls-v2";oldsource=prior/"source"
out=base/"stage7c-resume-http-only-v2";out.mkdir(mode=0o700,exist_ok=False)
payload=json.loads(sys.stdin.buffer.read());(out/"submitted-input.json").write_text(json.dumps(payload,sort_keys=True,indent=2)+chr(10))
report={"schema":"hepta.runtime.codex-http-only-resume-source-preparation.v1","status":"HOLD","parent_revision":"7b-pending","source_revision":"7c-http-only-resume-fixture-pending","original_gates_remain_hold":True,"model_requests":0,"input_token_count_requests":0,"study_cell_started":False,"production_websocket_retry_changed":False,"original_nextest_seconds":60,"original_retry_count":1,"original_test_threads":8,"original_full_gate_seconds":1800,"cleanup_seconds":3,"calls":[]}
started=time.monotonic_ns();source=out/"source";locks=[];owned=None
def sha(b):return hashlib.sha256(b).hexdigest()
def require(c,m):
 if not c:raise ValueError(m)
def save():
 report["elapsed_ns"]=time.monotonic_ns()-started;(out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+chr(10))
env={k:v for k,v in os.environ.items() if k in {"HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TERM","XDG_CACHE_HOME","RUSTUP_HOME","CARGO_HOME"}}
env.update(PATH="/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/public-build-tools-v1/uv-prefix/bin:/home/qian-qi/.cargo/bin:/home/qian-qi/.local/bin:/usr/local/bin:/usr/bin:/bin",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_TERMINAL_PROMPT="0",CARGO_TARGET_DIR=str(base/"cargo-target"),CARGO_BUILD_JOBS="8",PYTHONDONTWRITEBYTECODE="1",RUST_BACKTRACE="0",CARGO_INCREMENTAL="0")
def call(name,argv,timeout=120,cwd=None):
 r,o,e=owned.run_owned(argv,cwd=cwd or out,stdin=b"",output=out/name,timeout_s=timeout,cleanup_s=3,memory_bytes=16<<30,maximum_output=4<<30,env=env)
 report["calls"].append({"name":name,"receipt":r});save()
 require(r["status"]=="RETURNED" and r["returncode"]==0 and r["termination_confirmed"],"preparation command failed: "+name)
 return o,e
try:
 for name in ("stage7b-namespace-build.lock","resume-diagnostic-v1.lock"):
  f=(base/name).open("a+b");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(f)
 owner=prior/"observer-tools/hia_maintenance_adapter.py";require(sha(owner.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad","original owner changed")
 spec=importlib.util.spec_from_file_location("http_fixture_original_owner",owner);owned=importlib.util.module_from_spec(spec);spec.loader.exec_module(owned)
 old_failure=(base/"stage7c-resume-http-only-v1/REPORT.json").read_bytes();require(sha(old_failure)=="22615e758082f948053386457c23c5d639d997961f55088068a5dc3abdac8450","original source-preflight failure differs")
 identity=(base/"stage7c-source-identity-v2/REPORT.json").read_bytes();require(sha(identity)=="5f982d12f1b8d931480f07bb4bec365f0f770f81a666960bdfb5feaf885d50cb","independent source identity proof differs")
 require(json.loads(identity)["status"]=="EXACT_OFFICIAL_TREE_UNDER_EXPLICIT_LOCAL_SNAPSHOT_COMMIT","source identity is not closed")
 report["prior_preflight_hold"]={"bytes":len(old_failure),"sha256":sha(old_failure),"status":"HOLD","test_calls":0}
 report["independent_source_identity"]={"bytes":len(identity),"sha256":sha(identity)}
 oldmanifest=(prior/"source-before.json").read_bytes();require(sha(oldmanifest)=="9ef366a5d9f51d5e5d6a0ac3aeaf328768bec46d02d74051b731d713d8097bd2","original source snapshot changed")
 rows=json.loads(oldmanifest);require(len(rows)==5403,"original source inventory extent differs")
 oldfile=oldsource/payload["original_path"];require(sha(oldfile.read_bytes())==payload["original_sha256"],"original fixture preimage changed")
 after_original=(base/"stage7b-original-project-gate-local-git-v1/source-after.json").read_bytes();require(after_original==oldmanifest,"last failed complete gate had another source")
 before_stat=os.statvfs(out);free=before_stat.f_bavail*before_stat.f_frsize
 require(free>(4<<30),"insufficient own filesystem space for immutable prior binaries and new source")
 probe=out/"space-write-probe";probe.write_bytes(bytes(65536));probe.unlink()
 report["filesystem"]={"free_bytes_before":free,"fragment_size":before_stat.f_frsize,"actual_write_probe_bytes":65536}
 stdout,_=call("upstream-head",["/usr/bin/git","rev-parse","HEAD"],30,oldsource)
 require(stdout.decode().strip()==payload["local_snapshot_commit"],"local source snapshot commit differs")
 treeout,_=call("official-source-tree",["/usr/bin/git","rev-parse","HEAD^{tree}"],30,oldsource)
 require(treeout.decode().strip()==payload["official_tree"],"local snapshot tree differs from official upstream tree")
 report["source_authority"]={"official_commit":payload["official_upstream"],"official_tree":payload["official_tree"],"local_snapshot_commit":payload["local_snapshot_commit"],"exact_tree_equal":True}
 call("clone-source",["/usr/bin/git","clone","--no-hardlinks","--no-checkout","--",str(oldsource),str(source)],120)
 call("checkout-upstream",["/usr/bin/git","checkout","--detach",payload["local_snapshot_commit"]],60,source)
 require(not (source/".git/objects/info/alternates").exists(),"new source uses alternate object storage")
 listing,_=call("source-tree",["/usr/bin/git","ls-tree","-r","-z","HEAD"],30,source);upstream={}
 for item in listing.split(bytes([0])):
  if not item:continue
  meta,name=item.split(bytes([9]),1);mode,kind,blob=meta.decode().split();require(kind=="blob","unexpected upstream entry");upstream[name.decode()]=(mode,blob)
 require(len(upstream)==5389,"upstream source extent changed")
 overlays=[]
 for row in rows:
  path=row["path"]
  if path in upstream and row["blob"]==upstream[path][1]:continue
  original=oldsource/path;s=original.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"registered overlay is not an ordinary file")
  raw=original.read_bytes();require(len(raw)==row["bytes"] and sha(raw)==row["sha256"],"registered original overlay differs")
  target=source/path;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True);target.write_bytes(raw);target.chmod(0o700 if row["mode"]=="100755" else 0o600);overlays.append(path)
 new=payload["source"].encode();(source/payload["original_path"]).write_bytes(new)
 (out/"resume.rs").write_bytes(new)
 report["fixture_patch"]={"path":payload["original_path"],"old_sha256":payload["original_sha256"],"new_bytes":len(new),"new_sha256":sha(new),"inverse_guard_complete":payload["inverse_guard_complete"],"only_http_fixture_and_readonly_observation_changed":payload["only_http_fixture_and_readonly_observation_changed"]}
 import difflib
 diff="".join(difflib.unified_diff(oldfile.read_text().splitlines(keepends=True),new.decode().splitlines(keepends=True),fromfile="a/"+payload["original_path"],tofile="b/"+payload["original_path"]))
 (out/"resume-fixture.patch").write_text(diff)
 expected={row["path"]:row for row in rows};newrows=[]
 for path in sorted(expected):
  p=source/path;old=expected[path];s=p.lstat()
  if old["mode"]=="120000":
   require(stat.S_ISLNK(s.st_mode) and p.resolve().is_relative_to(source),"source link differs");raw=os.readlink(p).encode()
  else:
   require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"source member is not an ordinary file");require(bool(s.st_mode&0o111)==(old["mode"]=="100755"),"source mode differs");raw=p.read_bytes()
  blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()
  row={"path":path,"mode":old["mode"],"bytes":len(raw),"sha256":sha(raw),"blob":blob}
  if path!=payload["original_path"]:require(row==old,"unrelated candidate member differs: "+path)
  newrows.append(row)
 inventory=(json.dumps(newrows,sort_keys=True)+chr(10)).encode();(out/"source-before.json").write_bytes(inventory)
 report["source"]={"path":str(source),"upstream":payload["official_upstream"],"members":len(newrows),"snapshot_bytes":len(inventory),"snapshot_sha256":sha(inventory),"registered_existing_overlays":overlays,"only_new_delta_path":payload["original_path"]}
 call("object-integrity",["/usr/bin/git","fsck","--full","--strict","--no-reflogs"],120,source)
 # Preserve the exact prior diagnostic executable bytes before cargo can overwrite its target.
 custody=out/"prior-image-custody";custody.mkdir(mode=0o700)
 images=[]
 for name in ("debug/codex-exec","debug/deps/all-e85a334a32ab75e9"):
  p=base/"cargo-target"/name;s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"prior image is not ordinary")
  target=custody/p.name;call("copy-prior-"+p.name,["/usr/bin/cp","--reflink=auto","--preserve=mode,timestamps","--",str(p),str(target)],120)
  def digest(path):
   h=hashlib.sha256()
   with path.open("rb") as f:
    for b in iter(lambda:f.read(4<<20),b""):h.update(b)
   return h.hexdigest()
  original_sha=digest(p);saved_sha=digest(target);require(original_sha==saved_sha and p.stat().st_size==target.stat().st_size and target.stat().st_nlink==1,"prior image copy differs")
  images.append({"source":str(p),"retained":str(target),"bytes":s.st_size,"sha256":original_sha})
 report["prior_image_custody"]=images
 call("fixture-rust-format-check",["/home/qian-qi/.cargo/bin/rustfmt","--edition","2024","--check",str(source/payload["original_path"])],60,source)
 require((source/payload["original_path"]).read_bytes()==new,"format check mutated source")
 require(oldfile.read_bytes().decode()==payload.get("original_source",oldfile.read_text()),"original source fixture changed")
 report["original_source_modified"]=False
 report["status"]="SOURCE_PREPARED_NO_TEST_OR_MODEL_EXECUTED"
except BaseException as e:report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
finally:
 save();raw=(out/"REPORT.json").read_bytes();print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"error":report.get("error"),"source":report.get("source"),"fixture_patch":report.get("fixture_patch"),"prior_image_custody":report.get("prior_image_custody")},sort_keys=True),flush=True)
 for lock in locks:fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
sys.exit(0 if report["status"]=="SOURCE_PREPARED_NO_TEST_OR_MODEL_EXECUTED" else 1)

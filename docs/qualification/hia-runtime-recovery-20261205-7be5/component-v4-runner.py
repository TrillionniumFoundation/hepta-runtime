import os,sys,subprocess,signal,time,json,hashlib,re,shutil,traceback
from pathlib import Path
ROOT=Path.home()/"hia-runtime-integration-7be5-20261205-v4";SOURCE=ROOT/"source";LOG=ROOT/"gate-logs";LOG.mkdir(mode=0o700)
OLD=Path.home()/"hia-runtime-integration-7be5-20261205-v2";TC=Path.home()/".rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin"
TMP=Path.home()/"rt7be5-t4";TMP.mkdir(mode=0o700);os.umask(0o022);deadline=time.monotonic()+3600
raw=(ROOT/"source-manifest-formatted.json").read_bytes();assert hashlib.sha256(raw).hexdigest()=="3bcab2f6f3ab9a91ec541223df2592a12c3dd1b493cc527f195105a72c11298c";M=json.loads(raw)
env=dict(os.environ)
for key in ("LD_PRELOAD","LD_LIBRARY_PATH","RUSTFLAGS","RUSTDOCFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","CARGO_HOME","BASH_ENV"):env.pop(key,None)
env.update(PATH=str(OLD/"bin")+":"+str(TC)+":"+str(Path.home()/".cargo/bin")+":/usr/bin:/bin",RUSTUP_TOOLCHAIN="1.95.0",RUSTC=str(TC/"rustc"),CARGO_TARGET_DIR=str(OLD/"target"),CARGO_INCREMENTAL="0",CARGO_BUILD_JOBS="1",TMPDIR=str(TMP),PYTHONDONTWRITEBYTECODE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_GLOBAL="/dev/null",GIT_CONFIG_NOSYSTEM="1",GIT_NO_REPLACE_OBJECTS="1")
def sha(b):return hashlib.sha256(b).hexdigest()
def save(name,value):
 with (LOG/name).open("xb") as f:f.write((json.dumps(value,sort_keys=True,indent=2)+"\n").encode());f.flush();os.fsync(f.fileno())
steps=[]
report={"schema":"hepta.runtime.integration-component-gate.v2","qualification":"COMPONENT_ONLY","host":"ai395","source_base":M["base"],"expected_source_tree":M["expected_tree"],"source_manifest_sha256":M["source_manifest_sha256"],"source_manifest_file_sha256":sha(raw),"source":str(SOURCE),"patch_sha256":M["patch"]["sha256"],"steps":steps,"passed":False,"full_ci_passed":False,"installed_mcp_qualified":False,"production_changed":False,"derived_target_cache_reused":True,"cargo_build_jobs":1,"temporary_directory":str(TMP),"prior_failure":{"job_id":"1a246b427e6-e37d-1037b","result_sha256":"e3a2692e3d5022a641b9ac90959c1a13792fc426ec6e4d5d4d7a9608cbd6a05f","passed":95,"failed":15,"classification":"EDQUOT in hard-coded /tmp fixture writes","preserved":True}}
def run(label,argv,limit=1800):
 remaining=deadline-time.monotonic();assert remaining>0;limit=min(limit,remaining);save(label+".intent.json",{"argv":argv,"cwd":str(SOURCE),"timeout_seconds":limit});started=time.monotonic();timeout=False
 with (LOG/(label+".stdout")).open("xb") as out,(LOG/(label+".stderr")).open("xb") as err:
  child=subprocess.Popen(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
  try:child.wait(timeout=limit)
  except subprocess.TimeoutExpired:
   timeout=True;os.killpg(child.pid,signal.SIGTERM)
   try:child.wait(timeout=3)
   except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=3)
  for f in (out,err):f.flush();os.fsync(f.fileno())
 row={"label":label,"exit_code":child.returncode,"timed_out":timeout,"wall_seconds":time.monotonic()-started}
 for channel in ("stdout","stderr"):
  data=(LOG/(label+"."+channel)).read_bytes();row[channel]={"bytes":len(data),"sha256":sha(data)}
 steps.append(row);save(label+".result.json",row);print(json.dumps(row,sort_keys=True),flush=True)
 assert child.returncode==0 and not timeout,label+" did not pass; complete original evidence retained"
 return (LOG/(label+".stdout")).read_bytes()
def source_identity():
 p=subprocess.run(["git","ls-tree","-rz","HEAD"],cwd=SOURCE,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30);assert p.returncode==0
 rows=[]
 for r in p.stdout.rstrip(b"\0").split(b"\0"):
  head,path=r.split(b"\t",1);mode,kind,old=head.decode().split();assert kind=="blob" and mode in ("100644","100755");name=path.decode();data=(SOURCE/name).read_bytes()
  blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest();expected=M["changed_files"].get(name,{}).get("git_blob",old);assert blob==expected,name
  rows.append([name,mode,len(data),blob])
 p=subprocess.run(["git","ls-files","--others","--exclude-standard"],cwd=SOURCE,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30);assert p.returncode==0 and not p.stdout,"unexpected untracked source"
 return {"files":len(rows),"manifest_sha256":sha(json.dumps(rows,separators=(",",":")).encode())}
try:
 for ancestor in (SOURCE,*SOURCE.parents):
  for name in ("config","config.toml"):assert not (ancestor/".cargo"/name).exists(),"unreviewed ancestor Cargo configuration"
 assert shutil.disk_usage(ROOT).free>=15*1024**3
 assert TMP.stat().st_uid==os.getuid() and TMP.stat().st_mode&0o777==0o700
 binary=(OLD/"bin/cargo-nextest").read_bytes();assert len(binary)==33831936 and sha(binary)=="9c05bd3c7c5da1286b193873f12b37db386485fa483d8fa0554e68a53d9df550"
 report["rustc"]=run("rustc-version",[str(TC/"rustc"),"--version"],30).decode().strip();assert report["rustc"].startswith("rustc 1.95.0 ")
 report["cargo"]=run("cargo-version",[str(TC/"cargo"),"--version"],30).decode().strip()
 report["nextest"]=run("nextest-version",[str(TC/"cargo"),"nextest","--version"],30).decode().strip();assert report["nextest"].startswith("cargo-nextest 0.9.137 ")
 report["source_before"]=source_identity();assert report["source_before"]=={"files":5306,"manifest_sha256":M["source_manifest_sha256"]}
 save("source-before.json",report["source_before"])
 run("format",[str(TC/"cargo"),"fmt","--all","--","--check"],120)
 selection="test(hia_) | test(ssh_observation_postspawn) | test(native::observation) | test(parse_path_source) | test(parse_remote_path) | test(remote_path_at_signs) | test(remote_authority_without_path) | test(at_signs_in_remote_workdir) | test(rea_files) | test(rea_evidence_file) | test(rea_evidence_root_string)"
 for label,feature in (("focused-all-features","--all-features"),("focused-no-default","--no-default-features")):
  run(label,[str(TC/"cargo"),"nextest","run","--locked","--offline","--all-targets",feature,"--test-threads","1","--retries","0","--no-fail-fast","-E",selection],1800)
  text=(LOG/(label+".stderr")).read_text();match=re.search(r"Summary[^\n]*?(\d+) tests run: (\d+) passed",text);assert match,"complete nextest summary missing"
  counts={"run":int(match[1]),"passed":int(match[2])};assert counts["run"]==counts["passed"] and counts["run"]>0
  if label=="focused-all-features":assert counts["run"]==110,"original selected all-feature scope changed"
  report.setdefault("test_counts",{})[label]=counts
 report["source_after"]=source_identity();assert report["source_after"]==report["source_before"];report["passed"]=True
except BaseException as e:
 report["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
 try:report["source_after"]=source_identity()
 except BaseException as inner:report["source_after_error"]=str(inner)
finally:
 report["wall_seconds"]=3600-(deadline-time.monotonic());save("result.json",report);print(json.dumps({"terminal":True,"passed":report["passed"],"result":str(LOG/"result.json"),"error":report.get("error")},sort_keys=True),flush=True)
sys.exit(0 if report["passed"] else 1)

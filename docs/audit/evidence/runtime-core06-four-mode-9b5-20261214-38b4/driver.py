import hashlib,json,os,pathlib,stat,subprocess,time,traceback
B=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211")
S=B/"runtime-worker-release-common-capture-core06-38b4";T=B/"runtime-worker-release-common-capture-core06-target-38b4"
O=B/"evidence/runtime/core06-common-capture-38b4/four-mode-build-9b5aff51-v1";O.mkdir(mode=0o700);os.umask(0o022)
HEAD="9b5aff51053ab040b474880d49955dbb606d2216";TREE="fc6024484f05049f7f199183f2275d7f0d603fec"
BOUND=B/"evidence/runtime/core06-common-capture-38b4/source-bind-9b5aff51-v2/RESULT.json"
BOUND_SHA="14351fc73b8cff93e9b75c2894dad4f57c4b914051c3842fdbddd0a24953a8a3"
FROZEN="c9f44cb80ea6cdeb1229f17d442f603ae7e6557dfbe2cb11523a3a1ef13b9d15"
def sha(b):return hashlib.sha256(b).hexdigest()
def rawjson(v):return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def put(name,v):
 raw=rawjson(v);p=O/name;p.write_bytes(raw);return {"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
def git(*a):return subprocess.check_output(["git",*a],cwd=S).decode().strip()
def snap():
 out={}
 for raw in subprocess.check_output(["git","ls-files","--stage","-z"],cwd=S).split(b"\0"):
  if not raw:continue
  fields,name=raw.split(b"\t",1);mode,blob,stage=fields.decode().split();assert stage=="0";name=name.decode();p=S/name
  data=os.readlink(p).encode() if mode=="120000" else p.read_bytes()
  assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==blob,name
  out[name]={"bytes":len(data),"mode":oct(stat.S_IMODE(p.lstat().st_mode)),"sha256":sha(data),"git_blob":blob,"git_mode":mode}
 return dict(sorted(out.items()))
def check_source():
 assert git("rev-parse","HEAD")==HEAD and git("rev-parse","HEAD^{tree}")==TREE
 assert not git("status","--porcelain"),"exact source is not clean"
 data=snap();assert sha(rawjson(data))==FROZEN,"exact full source bytes or observed modes changed";return data
env=os.environ.copy();env.update(TMPDIR="/home/qian-qi/hia06-38b4-tmp",PYTHONDONTWRITEBYTECODE="1",CARGO_TARGET_DIR=str(T),CARGO_BUILD_JOBS="1",CARGO_INCREMENTAL="0",CARGO_NET_OFFLINE="true",PATH=str(B/"audit-rust-tools/bin")+":/home/qian-qi/.cargo/bin:/usr/bin:/bin")
env.pop("RUSTFLAGS",None);env.pop("CARGO_ENCODED_RUSTFLAGS",None)
R={"status":"HOLD","head":HEAD,"tree":TREE,"scope":"exact capture-only common source, actual c703 release and original targeted four build-contract/feature combinations; no whole Runtime or actual Worker business claim","commands":[],"actual_worker_business":False,"lease_release_or_gc":False,"test_threads":1,"retries":0,"command_timeout_seconds":1800,"filter":"test(hia_) | test(native_jobs) | test(native_job_)","previous_8c7_c703_36_failures_preserved":True,"later_terminal_consumer_not_in_source":True}
before=None
def run(tag,argv,profile):
 check_source();env["HEPTA_HIA_BUILD_CONTRACT_PROFILE"]=profile
 print(json.dumps({"event":"COMMAND_STARTED","tag":tag,"profile":profile,"argv":argv,"unix_ns":time.time_ns(),"timeout_seconds":1800}),flush=True)
 row={"tag":tag,"profile":profile,"argv":argv,"timeout_seconds":1800,"started_unix_ns":time.time_ns()};t=time.monotonic_ns();p=O/(tag+".log")
 try:
  with p.open("wb") as f:result=subprocess.run(argv,cwd=S,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=1800)
  row["rc"]=result.returncode
 except BaseException:
  row["error"]=traceback.format_exc();raise
 finally:
  raw=p.read_bytes() if p.exists() else b"";row["elapsed_ns"]=time.monotonic_ns()-t;row["log"]={"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
  R["commands"].append(row);put("PROGRESS.json",R);print(json.dumps(row),flush=True)
 if result.returncode:raise RuntimeError(tag+" failed")
 return row
try:
 bound_raw=BOUND.read_bytes();assert sha(bound_raw)==BOUND_SHA
 bound=json.loads(bound_raw);assert bound["status"]=="EXACT_SOURCE_AND_COMPLETED_CACHE_READY" and bound["source"]==HEAD and bound["tree"]==TREE
 assert bound["source_snapshot"]["sha256"]==FROZEN
 before=check_source();assert len(before)==5406;R["before"]=put("SOURCE-BEFORE.json",before)
 ready=B/"evidence/runtime/core06-common-capture-38b4/source-controls-v3/RESULT.json";assert sha(ready.read_bytes())=="85f57d8bf6f184fffebd6dc0a1d633e803cf07bc34e918f7a79a44f2470443dd"
 R["source_controls"]={"path":str(ready),"sha256":sha(ready.read_bytes()),"qualification":"normal mapping, 29 source controls and 12 launch AST controls; not Cargo"}
 tools={}
 for name in ("rustc","cargo"):
  path=subprocess.check_output(["/home/qian-qi/.cargo/bin/rustup","which","--toolchain","1.95.0",name],env=env).decode().strip();raw=pathlib.Path(path).read_bytes()
  tools[name]={"path":path,"bytes":len(raw),"sha256":sha(raw),"version":subprocess.check_output([path,"--version","--verbose"],env=env).decode()}
 nxt=B/"audit-rust-tools/bin/cargo-nextest";nxt_raw=nxt.read_bytes();version=subprocess.check_output([str(nxt),"--version"],env=env).decode();assert "0.9.137" in version
 tools["cargo-nextest"]={"path":str(nxt),"bytes":len(nxt_raw),"sha256":sha(nxt_raw),"version":version}
 R["build_inputs"]=put("BUILD-INPUTS.json",{"source":HEAD,"tree":TREE,"tools":tools,"cargo_lock":{"bytes":(S/"Cargo.lock").stat().st_size,"sha256":sha((S/"Cargo.lock").read_bytes())},"build_rs":{"bytes":(S/"build.rs").stat().st_size,"sha256":sha((S/"build.rs").read_bytes()),"git_metadata_embedded":False},"cache_sources":bound["cache_sources"],"cache_qualification_not_transferred":True,"env":{k:env[k] for k in ("TMPDIR","CARGO_TARGET_DIR","CARGO_BUILD_JOBS","CARGO_INCREMENTAL","CARGO_NET_OFFLINE","PATH")}})
 run("c703-release",["/home/qian-qi/.cargo/bin/cargo","+1.95.0","build","--locked","--offline","--release","--bin","hepta-runtime"],"c703-native-v1")
 binary=(T/"release/hepta-runtime").read_bytes();assert binary.startswith(b"\x7fELF")
 dest=O/"hepta-runtime-core06-common-c703";dest.write_bytes(binary);dest.chmod(0o500)
 R["binary"]={"path":str(dest),"bytes":len(binary),"sha256":sha(binary),"mode":"0o500","source":HEAD,"tree":TREE,"build_contract":"c703-native-v1","catalog_sha256":"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68"}
 R["release_source_unchanged"]=check_source()==before;assert R["release_source_unchanged"]
 ready=put("BINARY-READY.json",{"status":"RELEASE_BUILD_PASS_TARGETED_GATES_PENDING","binary":R["binary"],"source_map":R["before"],"release":R["commands"][-1],"build_inputs":R["build_inputs"],"source_unchanged":True})
 print(json.dumps({"event":"BINARY_READY",**ready,"binary":R["binary"]}),flush=True)
 for profile in ("default","c703-native-v1"):
  for feature in ("all","no-default"):
   flags=["--all-features"] if feature=="all" else ["--no-default-features"]
   argv=["/home/qian-qi/.cargo/bin/cargo","+1.95.0","nextest","run","--locked","--offline","--all-targets",*flags,"--test-threads","1","--retries","0","--no-fail-fast","-E",R["filter"]]
   run(profile+"-"+feature,argv,profile)
 R["status"]="TARGETED_FOUR_MODES_AND_C703_BUILD_PASS"
except BaseException:R["error"]=traceback.format_exc()
finally:
 try:
  after=snap();R["after"]=put("SOURCE-AFTER.json",after);R["source_unchanged"]=before is not None and before==after;R["clean_after"]=not bool(git("status","--porcelain"))
  if not R["source_unchanged"] or not R["clean_after"]:R["status"]="HOLD"
 except BaseException:R["after_error"]=traceback.format_exc();R["status"]="HOLD"
 print(json.dumps({"event":"RESULT","result":put("RESULT.json",R),"status":R["status"],"binary":R.get("binary")}),flush=True)
if R["status"]!="TARGETED_FOUR_MODES_AND_C703_BUILD_PASS":raise SystemExit(1)

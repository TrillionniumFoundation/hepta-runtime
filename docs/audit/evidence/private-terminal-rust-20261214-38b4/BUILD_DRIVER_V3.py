SPEC={"repo":"https://github.com/TrillionniumFoundation/hepta-runtime.git","branch":"audit/hia-terminal-lease-consumer-20261214-38b4","commit":"b1107e3427144a38c5a1904c3306fe66c1d1e03e","tree":"2ab25f8cf1845d6239ce9e136e8f2c47ffea3762","work":"/home/qian-qi/hia-audit-38b4-20261211/runtime-terminal-rust-compiled-b110-38b4-v1","evidence":"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-terminal-rust-build-b110-38b4-v3","target":"/home/qian-qi/hia-audit-38b4-20261211/runtime-terminal-rust-compiled-b110-target-38b4-v1","cache":"/home/qian-qi/hia-audit-38b4-20261211/runtime-worker-release-owner-core06-target-38b4/debug","filter":"test(hia_release_terminal)","profile":"c703-native-v1","stage_seconds":1800,"outer_seconds":2400,"preparation_v1_result_sha256":"60d4abe55f8ba89c3f42eee5791566c88f4a505190d812ce3ea815ec78e31fcd","build_tools":{"cargo":{"bytes":42185192,"path":"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo","sha256":"841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66","version":"cargo 1.95.0 (f2d3ce0bd 2026-03-21)\nrelease: 1.95.0\ncommit-hash: f2d3ce0bd7f24a49f8f72d9000448f8838c4e850\ncommit-date: 2026-03-21\nhost: x86_64-unknown-linux-gnu\nlibgit2: 1.9.2 (sys:0.20.4 vendored)\nlibcurl: 8.15.0-DEV (sys:0.4.83+curl-8.15.0 vendored ssl:OpenSSL/3.5.4)\nssl: OpenSSL 3.5.4 30 Sep 2025\nos: Ubuntu 26.4.0 (resolute) [64-bit]\n"},"cargo-nextest":{"bytes":27850008,"path":"/home/qian-qi/hia-audit-38b4-20261211/audit-rust-tools/bin/cargo-nextest","sha256":"e5a7a990c08c34dec5184f30fc3cbc21860f0a0dc89d0aa09efd19b53e910aa8","version":"cargo-nextest 0.9.137 (75ddba7e9 2026-05-26)\nrelease: 0.9.137\ncommit-hash: 75ddba7e911b44c5c0700dac0415d824403de9bd\ncommit-date: 2026-05-26\nhost: x86_64-unknown-linux-gnu\n"},"rustc":{"bytes":644784,"path":"/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc","sha256":"bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6","version":"rustc 1.95.0 (59807616e 2026-04-14)\nbinary: rustc\ncommit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860\ncommit-date: 2026-04-14\nhost: x86_64-unknown-linux-gnu\nrelease: 1.95.0\nLLVM version: 22.1.2\n"}},"preparation_v2_result_sha256":"8f47b53580fb039ebe303f73568ef0651d543f9fc5317fd91474bbabd5153cfa"}

import os,sys,json,hashlib,pathlib,subprocess,time,signal,traceback
from pathlib import Path
S=SPEC; E=Path(S["evidence"]); W=Path(S["work"]); T=Path(S["target"])
E.mkdir(mode=0o700,parents=True,exist_ok=False)
started=time.monotonic(); R={"schema":"hepta.audit.rust-terminal-build.v1","spec":S,"commands":[],"scope":"ordinary Cargo compilation and two private terminal source controls; no Worker launch or permission probes"}
def sha(b): return hashlib.sha256(b).hexdigest()
def write(name,obj):
 b=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode(); p=E/name
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def meta(p):
 b=p.read_bytes();return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def run(name,args,seconds,cwd=None,env=None):
 a=E/(name+".stdout");b=E/(name+".stderr"); before=time.monotonic_ns()
 with a.open("xb") as out,b.open("xb") as err:
  p=subprocess.Popen(args,cwd=cwd,env=env,stdout=out,stderr=err,start_new_session=True)
  timeout=False
  try:rc=p.wait(timeout=seconds)
  except subprocess.TimeoutExpired:
   timeout=True;os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=3)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
   rc=p.returncode
 row={"name":name,"argv":args,"rc":rc,"timeout":timeout,"budget_seconds":seconds,"elapsed_ns":time.monotonic_ns()-before,"stdout":meta(a),"stderr":meta(b)}
 R["commands"].append(row);write("STEP-"+name+".json",row)
 if rc!=0 or timeout:raise RuntimeError(name+" failed rc="+str(rc)+" timeout="+str(timeout))
 return a.read_bytes()
def inventory(name):
 raw=run(name+"-index",["git","ls-files","-s","-z"],30,str(W)); rows=[]
 for entry in raw.split(b"\0"):
  if not entry:continue
  head,path=entry.split(b"\t",1);mode,expected,stage=head.decode().split()
  if stage!="0":raise RuntimeError("unmerged source")
  relative=os.fsdecode(path); p=W/relative
  data=os.fsencode(os.readlink(p)) if mode=="120000" else p.read_bytes()
  git=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
  if git!=expected:raise RuntimeError("source bytes differ: "+relative)
  actual="120000" if p.is_symlink() else ("100755" if p.stat().st_mode&0o111 else "100644")
  if actual!=mode:raise RuntimeError("source mode differs: "+relative)
  rows.append({"path":relative,"mode":mode,"git_blob":git,"bytes":len(data),"sha256":sha(data)})
 result=write(name+".json",rows);result["count"]=len(rows);return result
try:
 write("BEGIN.json",R)
 tmp=E/"tmp";tmp.mkdir(mode=0o700)
 if not W.is_dir() or not T.is_dir():raise RuntimeError("original preparation unavailable")
 head=run("head",["git","rev-parse","HEAD"],30,str(W)).decode().strip()
 tree=run("tree",["git","rev-parse","HEAD^{tree}"],30,str(W)).decode().strip()
 if head!=S["commit"] or tree!=S["tree"]:raise RuntimeError("frozen source mismatch")
 if run("clean-before",["git","status","--porcelain"],30,str(W)):raise RuntimeError("dirty source")
 R["source_before"]=inventory("source-before")
 env=dict(os.environ);env.update({"PATH":"/home/qian-qi/hia-audit-38b4-20261211/audit-rust-tools/bin:/home/qian-qi/.cargo/bin:/usr/bin:/bin","CARGO_TARGET_DIR":str(T),"CARGO_BUILD_JOBS":"1","CARGO_INCREMENTAL":"0","CARGO_NET_OFFLINE":"true","HEPTA_HIA_BUILD_CONTRACT_PROFILE":S["profile"],"TMPDIR":str(tmp),"PYTHONDONTWRITEBYTECODE":"1"})
 env.pop("RUSTFLAGS",None);env.pop("CARGO_ENCODED_RUSTFLAGS",None)
 R["tools"]={}
 for name,expected in S["build_tools"].items():
  info=meta(Path(expected["path"]))
  if info["sha256"]!=expected["sha256"] or info["bytes"]!=expected["bytes"]:raise RuntimeError("build tool identity differs: "+name)
  R["tools"][name]=info
 version=run("nextest-version",["/home/qian-qi/.cargo/bin/cargo","+1.95.0","nextest","--version"],15,str(W),env).decode()
 if not version.startswith("cargo-nextest 0.9.137 "):raise RuntimeError("nextest version differs")
 R["build_env"]={k:env[k] for k in ("PATH","CARGO_TARGET_DIR","CARGO_BUILD_JOBS","CARGO_INCREMENTAL","CARGO_NET_OFFLINE","HEPTA_HIA_BUILD_CONTRACT_PROFILE","TMPDIR","PYTHONDONTWRITEBYTECODE")}
 run("two-terminal-controls",["/home/qian-qi/.cargo/bin/cargo","+1.95.0","nextest","run","--locked","--offline","--all-targets","--all-features","--test-threads","1","--retries","0","--no-fail-fast","-E",S["filter"]],S["stage_seconds"],str(W),env)
 R["status"]="COMPILED_TWO_TERMINAL_CONTROLS_PASS"
except Exception as ex:
 R["status"]="HOLD";R["error"]=str(ex);R["traceback"]=traceback.format_exc()
finally:
 try:
  if (W/".git").exists() and "source_before" in R:
   R["source_after"]=inventory("source-after")
   R["source_unchanged"]=R["source_before"]["sha256"]==R["source_after"]["sha256"]
   if not R["source_unchanged"]:R["status"]="HOLD"
   R["clean_after"]=not run("clean-after",["git","status","--porcelain"],30,str(W))
   if not R["clean_after"]:R["status"]="HOLD"
 except Exception as ex:R["final_read_error"]=str(ex);R["status"]="HOLD"
 R["elapsed_seconds"]=time.monotonic()-started
 record=write("RESULT.json",R); print(json.dumps({"status":R["status"],"result":record,"error":R.get("error")}),flush=True)
sys.exit(0 if R["status"]=="COMPILED_TWO_TERMINAL_CONTROLS_PASS" else 1)

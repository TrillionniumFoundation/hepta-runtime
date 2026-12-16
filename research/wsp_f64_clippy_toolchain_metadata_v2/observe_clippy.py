# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Observe exact compiler/Clippy versions after the original v3 result; no build."""
import hashlib,sys
from pathlib import Path
COMMON=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/controls/control_common.py")
b=COMMON.read_bytes()
if len(b)!=10812 or hashlib.sha256(b).hexdigest()!="76eda13af228b2754118881bc415d56273646dc2807bc2ae4c179fa582ffbd59":
 raise RuntimeError("EXACT_V3_COMMON")
exec(compile(b,str(COMMON),"exec"),globals())
import shutil,re
ROOT=Path("/home/qq/wsp_f64_clippy_toolchain_metadata_20261215_5177_v2")
OLD=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/qualification_attempt_v1")
RESULT={"path":str(OLD/"RESULTS.json"),"bytes":31697,"sha256":"997ec2affdfb73a63f7067eb4066233c7e8753c0f7cb0e9c8ead818ab2a58c7d"}
STDERR={"path":str(OLD/"logs/CLIPPY.stderr"),"bytes":27505,"sha256":"6cfe4862a6bd4c3b5859a9cb8649f27fce8cb993cb6e56b5618641268e9b7cf1"}
BASE=Path("/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu")
PY={"bytes":7477160,"sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}
def version_fields(text):
 out={}
 for line in text.splitlines():
  if ":" in line:
   k,v=line.split(":",1)
   if k in ("release","commit-hash","commit-date","host","LLVM version"):out[k]=v.strip()
 return out
def interrupted(sig,frame):raise TimeoutError("VERSION_METADATA_SIGNAL:"+str(sig))
def main():
 initialize_owner(0,15,20,536870912,2147483648)
 identity(Path(sys.executable).resolve(),33554432,PY)
 need(ROOT.parent.resolve()==ROOT.parent and not ROOT.exists() and not ROOT.is_symlink(),"NEW_METADATA_ROOT")
 os.umask(0o077);ROOT.mkdir(mode=0o700);syncdir(ROOT.parent)
 for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT):signal.signal(sig,interrupted)
 signal.alarm(60);start=time.monotonic()
 env=dict(os.environ);env.update(CARGO_NET_OFFLINE="true",RUSTUP_SKIP_UPDATE_CHECK="1",RUST_BACKTRACE="0",NO_COLOR="1")
 run=Runner(ROOT,0,start+60,env);code=1
 result={"schema":"wsp-f64-clippy-toolchain-observation.v1","status":"FAILED_OR_PARTIAL",
  "Rust_compilation":0,"Rust_tests":0,"old25_rerun":0,"native":0,"models":0,"network":0,
  "source_target_writes":0,"toolchain_writes":0,"configuration_writes":0}
 result["previous_observation"]=parse("{\"job\":\"1a27e9e9fdf-10ced-20fbe\",\"state\":\"UNKNOWN_HISTORY\",\"request_sha256\":\"67571fc88339c673aef1b6a381eb5480117041576c293d51f7c1ba0db884ae50\",\"source_sha256\":\"30f3646f9e4a6b76b3d083cf3513e22888b3df21c5c90727f3ba873382a54442\",\"later_observation\":\"Root reported original private job directory FileNotFound; this does not prove the original never ran.\",\"future_fence\":\"ROOT_CONTROLLED; no old request re-submitted by this source\"}")
 try:
  _,rr=identity(RESULT["path"],1048576,RESULT,True);old=parse(rr)
  need(old["status"]=="FAILED_OR_PARTIAL" and old["tests_executed"]==old["tests_passed"]==25 and
       old["tests_failed"]==0 and old["fmt_exit"]==old["operator_build_exit"]==0 and
       old["clippy_exit"]==101 and old["all_descendants_reaped"] is True and
       old["native_calls"]==old["model_calls"]==0,"EXACT_V3_PARTIAL_SUCCESS")
  build=[x for x in old["runs"] if x["label"]=="BUILD_TEST"]
  need(len(build)==1 and build[0]["returncode"]==0,"ORIGINAL_BUILD_TEST_ZERO")
  clippy=[x for x in old["runs"] if x["label"]=="CLIPPY"]
  need(len(clippy)==1 and clippy[0]["returncode"]==101 and clippy[0]["stderr"]==STDERR,"EXACT_ORIGINAL_CLIPPY_FAILURE")
  _,err=identity(STDERR["path"],1048576,STDERR,True)
  need(b"E0514" in err,"ORIGINAL_COMPILER_VERSION_DIAGNOSTIC")
  save(ROOT,"ORIGINAL_V3_RESULTS.json",rr);save(ROOT,"ORIGINAL_CLIPPY.stderr",err)
  stdout=clippy[0]["stdout"]
  need(stdout["path"]==str(OLD/"logs/CLIPPY.stdout"),"EXACT_STDOUT_ROLE")
  identity(stdout["path"],33554432,stdout)
  result["originals"]={"result":RESULT,"stderr":STDERR,"stdout":stdout}
  result["context_presence_only"]={k:k in os.environ for k in
    ("CARGO","CARGO_HOME","RUSTUP_TOOLCHAIN","RUSTC","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER",
     "CLIPPY_ARGS","CLIPPY_DRIVER_PATH","SYSROOT","LD_LIBRARY_PATH")}
  result["PATH_lookup"]={k:shutil.which(k) for k in ("cargo","rustc","cargo-clippy","clippy-driver","rustup")}
  roots={BASE};names=[]
  parent=BASE.parent
  need(parent.is_dir() and parent.resolve()==parent,"EXISTING_TOOLCHAIN_ROOT")
  with os.scandir(parent) as it:
   for e in it:
    names.append(e.name);need(len(names)<=64,"BOUNDED_TOOLCHAIN_NAMES")
    if e.name.endswith("-x86_64-unknown-linux-gnu") and e.name.startswith(("1.95.","stable-")):
     need(e.is_dir(follow_symlinks=False),"REAL_TOOLCHAIN_ENTRY");roots.add(Path(e.path))
  need(len(roots)<=4,"FOUR_OBSERVED_ROOTS_CAP")
  result["direct_toolchain_names"]=sorted(names)
  result["candidates"]=[];hashed=0
  for i,root in enumerate(sorted(roots,key=str)):
   item={"root":str(root),"exists":root.exists(),"tools":{},"versions":{}}
   if not root.exists():result["candidates"].append(item);continue
   for name in ("cargo","rustc","cargo-clippy","clippy-driver"):
    p=root/"bin"/name
    if not p.exists():item["tools"][name]={"present":False};continue
    actual=p.resolve(strict=True)
    if not actual.is_relative_to(root.resolve()):
     item["tools"][name]={"present":False,"requested_path":str(p),"observed_external_target":str(actual),"reason":"External shim not executed by this bounded observation"};continue
    q=identity(actual,134217728);hashed+=q["bytes"];need(hashed<=536870912,"TOTAL_TOOL_HASH_CAP")
    s=actual.stat()
    item["tools"][name]={"present":True,"path":str(p),"resolved_path":str(actual),**q,
      "device":str(s.st_dev),"inode":str(s.st_ino),"mtime_ns":str(s.st_mtime_ns),
      "ctime_ns":str(s.st_ctime_ns),"mode":s.st_mode&0o7777,"nlink":s.st_nlink}
   commands=[("rustc",["-vV"]),("cargo",["-Vv"]),("cargo-clippy",["--version"]),
             ("clippy-driver",["--rustc","-vV"])]
   for name,argv in commands:
    tool=item["tools"][name]
    if not tool.get("present"):continue
    row=run.run("TC%d_%s"%(i,name),[tool["resolved_path"]]+argv,ROOT,3,3,2147483648)
    role=row["stdout"];need(role["bytes"]<=32768 and row["stderr"]["bytes"]<=32768,"SMALL_VERSION_OUTPUT")
    text=Path(role["path"]).read_text("utf-8")
    item["versions"][name]={"returncode":row["returncode"],"stdout":role,"stderr":row["stderr"],
      "text":text,"fields":version_fields(text)}
   for tool in item["tools"].values():
    if tool.get("present"):identity(tool["resolved_path"],134217728,tool)
   result["candidates"].append(item)
  reference=next((x for x in result["candidates"] if x["root"]==str(BASE)),None)
  need(reference is not None and "rustc" in reference["versions"],"ORIGINAL_RUSTC_PRESENT")
  ref=reference["versions"]["rustc"]
  need(ref["returncode"]==0 and ref["fields"].get("release")=="1.95.0","ORIGINAL_RUSTC_VERSION")
  result["reference_compiler"]=ref
  for item in result["candidates"]:
   versions=item.get("versions",{})
   driver=versions.get("clippy-driver",{});front=versions.get("cargo-clippy",{})
   keys=("release","commit-hash","host")
   item["metadata_same_1_95_pair"]=(driver.get("returncode")==0 and front.get("returncode")==0 and
    all(driver.get("fields",{}).get(k)==ref["fields"].get(k) and ref["fields"].get(k) for k in keys) and
    front.get("text","").startswith("clippy 0.1.95"))
  result["matching_pair_roots"]=[x["root"] for x in result["candidates"] if x.get("metadata_same_1_95_pair")]
  result["status"]="METADATA_COMPLETE"
  result["qualification"]="NOT_RUN; versions and tool pins only. A corrected clippy-only request needs root binding."
  code=0
 except BaseException as exc:result["failure"]={"type":type(exc).__name__,"message":str(exc)[:2000]}
 finally:
  signal.alarm(0);signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(15)
  clean=run.finish();result.update(runs=run.rows,all_descendants_reaped=clean,wall_seconds=time.monotonic()-start)
  if not clean:result["status"]="FAILED_OR_PARTIAL";code=1
  rp=save(ROOT,"RESULTS.json",canonical(result));save(ROOT,"COMPLETE.json",canonical({"result":rp,"exit_code":code,"compilation":0}))
  print(canonical({"status":result["status"],"RESULTS":rp,"matching_pairs":result.get("matching_pair_roots",[]),"Rust_tests":0}).decode(),end="")
  signal.alarm(0)
 return code
if __name__=="__main__":raise SystemExit(main())


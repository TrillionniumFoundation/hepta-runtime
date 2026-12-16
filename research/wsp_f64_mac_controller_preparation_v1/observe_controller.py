# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Mac controller metadata only: no SSH, compilation, install, or model."""
import datetime, hashlib, json, os, platform, resource, shutil, signal, stat, subprocess, sys, time
from pathlib import Path
TASK=Path("/Users/qianqi/wsp_f64_mac_controller_metadata_20261215_5177_v1")
CONFIG=Path("/Users/qianqi/.config/hepta-runtime-mac/runtime.json")
CONFIG_PIN={"bytes":4420,"sha256":"b6a943830d88d02c4dd9dcfe7233a3328bc3655e1dc18b27ed3cbff2b033ed69"}
CONFIG_META={"inode":"598728863","mtime_ns":"1794279194382158985","ctime_ns":"1794279194382381025","uid":501,"mode":384}
RUNTIME=Path("/Users/qianqi/.local/lib/hepta-runtime/current/hepta-runtime")
RUSTUP_ROOT=Path("/Users/qianqi/.rustup/toolchains")
total_hashed=0
active=None
runs=[]
began=time.monotonic()
deadline=began+40
def need(x,label):
 if not x:raise RuntimeError(label)
def canonical(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def signature(s):return(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink,s.st_mode,s.st_uid)
def syncdir(p):
 fd=os.open(p,os.O_RDONLY)
 try:os.fsync(fd)
 finally:os.close(fd)
def save(name,b):
 need(type(b) is bytes and len(b)<=1048576 and "/" not in name and ".." not in name,"SMALL_FIXED_OUTPUT")
 p=TASK/name
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  v=memoryview(b)
  while v:
   n=os.write(fd,v);need(n>0,"WRITE");v=v[n:]
  os.fsync(fd)
 finally:os.close(fd)
 syncdir(TASK);need(p.read_bytes()==b,"OUTPUT_READBACK")
 return {"path":str(p),**pin(b)}
def identity(path,cap=536870912,wanted=None,header=False):
 global total_hashed
 need(time.monotonic()<deadline,"METADATA_DEADLINE")
 requested=Path(path);real=requested.resolve(strict=True)
 fd=os.open(real,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();size=0;head=b""
 try:
  s=os.fstat(fd)
  need(stat.S_ISREG(s.st_mode) and 0<=s.st_size<=cap,"BOUNDED_REGULAR_FILE")
  need(total_hashed+s.st_size<=1073741824,"TOTAL_HASH_CAP")
  while True:
   b=os.read(fd,65536)
   if not b:break
   if header and not head:head=b[:16]
   size+=len(b);need(size<=cap and time.monotonic()<deadline,"FILE_BOUND");h.update(b)
  need(signature(s)==signature(os.fstat(fd)) and size==s.st_size,"STABLE_FILE")
 finally:os.close(fd)
 total_hashed+=size
 r={"requested_path":str(requested),"resolved_path":str(real),"bytes":size,"sha256":h.hexdigest(),
    "device":str(s.st_dev),"inode":str(s.st_ino),"mtime_ns":str(s.st_mtime_ns),
    "ctime_ns":str(s.st_ctime_ns),"uid":s.st_uid,"mode":s.st_mode&0o7777,"nlink":s.st_nlink}
 if header:r["executable_header16_hex"]=head.hex()
 if wanted:need({k:r[k] for k in ("bytes","sha256")}==wanted,"EXACT_ORIGINAL_PIN")
 return r
def stop():
 global active
 if active is None:return
 if active.poll() is None:
  try:os.killpg(active.pid,signal.SIGKILL)
  except ProcessLookupError:pass
 active.wait(timeout=3);active=None
def command(label,argv):
 global active
 need(len(runs)<24 and time.monotonic()<deadline-4,"COMMAND_BUDGET")
 out=TASK/(label+".stdout");err=TASK/(label+".stderr");start=time.monotonic()
 row={"label":label,"argv":argv,"returncode":None}
 def setup():
  os.setsid()
  resource.setrlimit(resource.RLIMIT_CPU,(3,3))
  resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
  resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 env=dict(os.environ)
 env.update(CARGO_NET_OFFLINE="true",RUSTUP_SKIP_UPDATE_CHECK="1",RUST_BACKTRACE="0",NO_COLOR="1")
 failure=None
 with out.open("xb") as so,err.open("xb") as se:
  try:
   active=subprocess.Popen(argv,cwd=TASK,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,preexec_fn=setup)
   while active.poll() is None:
    need(time.monotonic()-start<3 and time.monotonic()<deadline,"VERSION_COMMAND_DEADLINE")
    need(out.stat().st_size<=32768 and err.stat().st_size<=32768,"VERSION_OUTPUT_CAP")
    time.sleep(.02)
   row["returncode"]=active.wait()
  except BaseException as exc:
   failure=exc;row["failure"]={"type":type(exc).__name__,"message":str(exc)[:1000]}
  finally:
   stop();so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
 ob=out.read_bytes();eb=err.read_bytes()
 need(len(ob)<=32768 and len(eb)<=32768,"FINAL_VERSION_OUTPUT_CAP")
 row.update(stdout={"path":str(out),**pin(ob)},stderr={"path":str(err),**pin(eb)},
    stdout_text=ob.decode("utf-8","strict"),stderr_text=eb.decode("utf-8","strict"),
    wall_seconds=time.monotonic()-start,direct_child_reaped=True)
 runs.append(row)
 if failure:raise failure
 return row
def directory_metadata(path):
 p=Path(path)
 if not p.exists():return {"path":str(p),"exists":False}
 need(p.is_dir(),"CACHE_DIRECTORY");count=0
 with os.scandir(p) as it:
  for _ in it:
   count+=1
   if count>128:return {"path":str(p),"exists":True,"entries_at_least":129,"truncated":True}
 return {"path":str(p),"exists":True,"entries":count,"truncated":False,"scope":"Direct entry metadata only"}
def interrupted(sig,frame):raise TimeoutError("METADATA_SIGNAL:"+str(sig))
def main():
 need(sys.platform=="darwin" and os.geteuid()==501,"EXACT_MAC_ACCOUNT")
 need(TASK.parent.resolve()==TASK.parent and not TASK.exists() and not TASK.is_symlink(),"NEW_PRIVATE_TASK")
 os.umask(0o077);TASK.mkdir(mode=0o700);syncdir(TASK.parent)
 resource.setrlimit(resource.RLIMIT_CPU,(20,25))
 resource.setrlimit(resource.RLIMIT_FSIZE,(8388608,8388608))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT):signal.signal(sig,interrupted)
 signal.alarm(40)
 r={"schema":"wsp-f64-mac-controller-metadata.v1","status":"FAILED_OR_PARTIAL",
    "observed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"host":"mac","uid":501,
    "Rust_build":0,"Rust_tests":0,"native":0,"SSH":0,"network":0,"model":0,"config_mutations":0,"installs":0}
 code=1
 try:
  cfg=identity(CONFIG,1048576,CONFIG_PIN)
  need(all(cfg[k]==v for k,v in CONFIG_META.items()),"ACTUAL_OBSERVED_CONFIG_VERSION")
  r["config_identity"]=cfg
  r["runtime_image"]=identity(RUNTIME,header=True)
  r["python_image"]=identity(Path(sys.executable).resolve(),67108864,header=True)
  r["platform"]={"system":platform.system(),"machine":platform.machine(),"release":platform.release(),
     "python":platform.python_version(),"cpu_count":os.cpu_count()}
  r["filesystem"]={"free_bytes":shutil.disk_usage(TASK).free,"device":str(TASK.stat().st_dev),"quota_remaining":"NOT_OBSERVED"}
  r["resource_limits"]={k:list(resource.getrlimit(getattr(resource,k))) for k in ("RLIMIT_CPU","RLIMIT_FSIZE","RLIMIT_AS","RLIMIT_NOFILE")}
  r["Mac_limit_scope"]="No unsupported H CPUQuota/MemoryMax or affinity/AS enforcement claim"
  r["PATH_lookup"]={n:shutil.which(n) for n in ("cargo","rustc","rustfmt","cargo-clippy","rustup","git","xcrun")}
  tc=[];seen=[]
  if RUSTUP_ROOT.exists():
   need(RUSTUP_ROOT.is_dir(),"TOOLCHAIN_DIRECTORY")
   with os.scandir(RUSTUP_ROOT) as it:
    for entry in it:
     seen.append(entry.name);need(len(seen)<=64,"BOUNDED_TOOLCHAIN_DIRECTORY")
     if entry.name.endswith("-apple-darwin") and entry.name.startswith(("1.95.","stable-")):
      need(entry.is_dir(follow_symlinks=False),"REAL_TOOLCHAIN_DIRECTORY");tc.append(Path(entry.path))
  need(len(tc)<=4,"TOOLCHAIN_CANDIDATE_CAP")
  r["toolchain_root"]={"path":str(RUSTUP_ROOT),"exists":RUSTUP_ROOT.exists(),"names":sorted(seen),
    "selection":"Observed direct 1.95.* or stable Apple-Darwin directories only"}
  r["toolchains"]=[]
  for i,root in enumerate(sorted(tc)):
   tools={}
   for name in ("cargo","rustc","rustfmt","cargo-fmt","clippy-driver","cargo-clippy"):
    p=root/"bin"/name
    if not p.exists():tools[name]={"present":False};continue
    need(p.resolve().is_relative_to(root.resolve()),"TOOL_REMAINS_IN_OBSERVED_ROOT")
    tools[name]={"present":True,**identity(p,header=True)}
   versions={}
   for name in ("rustc","cargo","clippy-driver","cargo-clippy"):
    if tools[name].get("present"):
     flag="-vV" if name=="clippy-driver" else ("-V" if name=="cargo-clippy" else "-Vv")
     versions[name]=command("tc%d_%s"%(i,name),[tools[name]["resolved_path"],flag])
   r["toolchains"].append({"root":str(root),"tools":tools,"versions":versions})
  x=r["PATH_lookup"]["xcrun"]
  if x:
   r["xcrun_image"]=identity(x,33554432,header=True)
   r["clang_locator"]=command("clang_locator",[x,"--find","clang"])
   r["sdk_locator"]=command("sdk_locator",[x,"--show-sdk-path"])
   line=r["clang_locator"]["stdout_text"].strip()
   if r["clang_locator"]["returncode"]==0 and line.startswith("/") and "\n" not in line:
    r["clang_image"]=identity(line,header=True);r["clang_version"]=command("clang_version",[line,"--version"])
  r["cache_metadata"]=[directory_metadata("/Users/qianqi/.cargo/registry/cache"),
    directory_metadata("/Users/qianqi/.cargo/registry/src"),directory_metadata("/Users/qianqi/.cargo/git/checkouts")]
  need(identity(CONFIG,1048576,CONFIG_PIN)==cfg,"CONFIG_CHANGED_DURING_OBSERVATION")
  r["status"]="METADATA_COMPLETE_NO_BUILD"
  r["qualification"]="NOT_RUN; tool/cache/SDK existence does not prove any build or controller authority"
  code=0
 except BaseException as exc:r["failure"]={"type":type(exc).__name__,"message":str(exc)[:2000]}
 finally:
  signal.alarm(0);signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(5);stop()
  r.update(runs=runs,total_hashed_bytes=total_hashed,wall_seconds=time.monotonic()-began)
  rp=save("RESULTS.json",canonical(r));save("COMPLETE.json",canonical({"result":rp,"exit_code":code,"new_science":0}))
  print(json.dumps({"status":r["status"],"RESULTS":rp,"Rust_build":0,"SSH":0}));signal.alarm(0)
 return code
if __name__=="__main__":raise SystemExit(main())


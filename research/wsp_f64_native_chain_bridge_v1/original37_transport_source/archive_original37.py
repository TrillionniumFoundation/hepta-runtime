# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Copy exactly 37 retained originals into a new private transport ZIP; no decode."""
import hashlib,json,os,resource,signal,stat,sys,time,zipfile
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_f64_axis1_original_inputs_20261215_5177_v1")
PY_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
PARENT="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/research/fit53_historical/value_edit/inputs/fit_53_A.json.gz"
CHILD="/home/qian-qi/wsp_axis_union_actual_20261215_5177_v1/validate_attempt_v1/evidence/private/candidate_01.json.gz"
def need(ok,label):
 if not ok:raise RuntimeError(label)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def sig(s):return(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def read(path,want):
 path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path,"REAL_INPUT")
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);chunks=[];count=0
 try:
  before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_size==want["bytes"],"INPUT_SIZE")
  while True:
   block=os.read(fd,65536)
   if not block:break
   count+=len(block);need(count<=want["bytes"],"INPUT_BOUND");chunks.append(block)
  need(sig(before)==sig(os.fstat(fd)) and sig(before)==sig(os.lstat(path)),"INPUT_CHANGED")
 finally:os.close(fd)
 raw=b"".join(chunks);need(pin(raw)=={k:want[k] for k in ("bytes","sha256")},"INPUT_HASH")
 return raw,{"path":str(path),"version":":".join(map(str,sig(before))),**pin(raw)}
def syncdir(path):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def save(name,raw):
 fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(raw)
  while view:
   n=os.write(fd,view);need(n>0,"WRITE");view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 syncdir(ROOT);return {"path":str(ROOT/name),**pin(raw)}
def canonical(obj):return(json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode()
def main():
 resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(12,15))
 resource.setrlimit(resource.RLIMIT_FSIZE,(4194304,4194304));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 signal.signal(signal.SIGALRM,lambda a,b:(_ for _ in ()).throw(TimeoutError("BYTE_ARCHIVE_DEADLINE")));signal.alarm(20)
 need(0 in os.sched_getaffinity(0),"CPU0");os.sched_setaffinity(0,{0})
 image=Path(sys.executable).resolve();read(image,{"bytes":21233840,"sha256":PY_SHA})
 raw=sys.stdin.buffer.read(65537)
 need(len(raw)<=65536,"SMALL_CARRIER")
 carrier=json.loads(raw)
 need(carrier["schema"]=="wsp-f64-original37-inputs.v1" and set(carrier)=={"schema","history","root_review"},"CARRIER")
 hp_raw=carrier["history"].encode();rv_raw=carrier["root_review"].encode()
 need(pin(hp_raw)=={"bytes":10806,"sha256":"2be36131d2f6f4d6d8fd4507093ade465c61fdb7a332363a85e79d3d8d5a2a6a"},"HISTORY_SOURCE")
 need(pin(rv_raw)=={"bytes":6725,"sha256":"f1a49a7f69021350086f1cc048a4918138a6679dcc925a38cff6ab3834ffd852"},"ROOT_REVIEW_SOURCE")
 need(ROOT.parent.resolve(strict=True)==ROOT.parent and not os.path.lexists(ROOT),"CREATE_ONLY_ROOT")
 os.umask(0o077);ROOT.mkdir(mode=0o700);syncdir(ROOT.parent)
 started=time.monotonic();failure=None;manifest=[];before=[];archive_role=None
 try:
  hp=json.loads(hp_raw);need(len(hp["members"])==34,"EXACT34")
  values={"ROOT_FULL_REVIEW.json":rv_raw}
  for role in hp["members"]:
   name=role["name"];need(name and not name.startswith("/") and ".." not in name.split("/"),"RELATIVE_ROLE")
   if "inline" in role:
    value=role["inline"].encode();need(pin(value)=={k:role[k] for k in ("bytes","sha256")},"INLINE_PIN")
   else:
    value,observed=read(role["path"],role);before.append(observed)
   need("history/"+name not in values,"DISTINCT_ROLE");values["history/"+name]=value
  for name,path,want in (
   ("parent.json.gz",PARENT,{"bytes":162370,"sha256":"f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"}),
   ("candidate.json.gz",CHILD,{"bytes":162368,"sha256":"cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0"})):
   values[name],observed=read(path,want);before.append(observed)
  need(len(values)==37 and sum(map(len,values.values()))==844991,"FIXED37_TOTAL")
  target=ROOT/"INPUTS.original.zip"
  with target.open("xb") as output:
   with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
    for name in sorted(values):
     archive.writestr(name,values[name]);manifest.append({"path":name,**pin(values[name])})
   output.flush();os.fsync(output.fileno())
  syncdir(ROOT)
  need(target.stat().st_size<=2097152,"ZIP_CAP")
  with zipfile.ZipFile(target) as archive:
   need(len(archive.infolist())==37 and len(set(archive.namelist()))==37 and set(archive.namelist())==set(values),"ZIP_MEMBERS")
   for name,value in values.items():need(archive.read(name)==value,"ORIGINAL_BYTE_READBACK")
  for role in before:
   _,after=read(role["path"],role)
   need(after["version"]==role["version"],"SOURCE_VERSION_CHANGED")
  archive_role={"path":str(target),**pin(target.read_bytes())}
 except BaseException as exc:failure={"type":type(exc).__name__,"message":str(exc)[:2000]}
 finally:
  signal.alarm(0)
  signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(5)
  result={"schema":"wsp-f64-original37-byte-archive.v1",
   "status":"ORIGINAL37_ARCHIVED" if failure is None else "FAILED_OR_PARTIAL",
   "failure":failure,"archive":archive_role,"members":manifest,"sources":before,
   "wall_seconds":time.monotonic()-started,"new_container":True,"original_member_bytes":844991,
   "checkpoint_gzip_files_read":2,"checkpoint_decode":0,"models":0,"native":0,"DP":0,"refs":0}
  rp=save("RESULTS.json",canonical(result));save("COMPLETE.json",canonical({"RESULTS":rp,"status":result["status"]}))
  print(canonical({"status":result["status"],"RESULTS":rp,"archive":archive_role,"native":0}).decode(),end="")
  signal.alarm(0)
 return 0 if failure is None else 1
if __name__=="__main__":raise SystemExit(main())

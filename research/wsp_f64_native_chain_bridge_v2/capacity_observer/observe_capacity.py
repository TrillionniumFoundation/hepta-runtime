# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only capacity metadata for the exact task-owned build filesystem."""
import datetime, hashlib, json, os, pathlib, resource, signal, stat, sys, time
BASE=pathlib.Path("/home/qq")
OLD=BASE/"wsp_f64_native_chain_bridge_20261215_5177_v2"
NEW=BASE/"wsp_f64_native_chain_bridge_20261215_5177_v3"
OUT=BASE/"wsp_f64_crate_capacity_20261215_5177_v1"
PY={"bytes":7477160,"sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}
def need(ok,s):
 if not ok:raise RuntimeError(s)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def raw(obj):return (json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode()
def version(s):return [str(s.st_dev),str(s.st_ino),s.st_size,str(s.st_mtime_ns),str(s.st_ctime_ns),s.st_nlink]
def entry(p):
 s=p.lstat();need(stat.S_ISDIR(s.st_mode) and p.resolve()==p,"REAL_DIRECTORY")
 v=os.statvfs(p)
 return {"path":str(p),"device":str(s.st_dev),"inode":str(s.st_ino),"uid":s.st_uid,
  "mode":stat.S_IMODE(s.st_mode),"free_bytes_for_user":v.f_bavail*v.f_frsize,
  "total_bytes":v.f_blocks*v.f_frsize,"free_inodes_for_user":v.f_favail,
  "readonly_flag":bool(v.f_flag & getattr(os,"ST_RDONLY",1))}
def mount_rows():
 data=pathlib.Path("/proc/self/mountinfo").read_bytes()
 need(len(data)<=1048576,"MOUNTINFO_CAP")
 def unescape(s):
  for a,b in (("\\040"," "),("\\011","\t"),("\\012","\n"),("\\134","\\")):s=s.replace(a,b)
  return s
 selected=[]
 for line in data.decode("utf-8","strict").splitlines():
  fields=line.split();k=fields.index("-")
  mount=unescape(fields[4])
  if str(BASE)==mount or str(BASE).startswith(mount.rstrip("/")+"/"):
   options=set(fields[5].split(",")+fields[k+3].split(","))
   selected.append({"mountpoint":mount,"filesystem":fields[k+1],
    "quota_option_flags":sorted(x for x in options if x in
     ("quota","usrquota","grpquota","prjquota","pquota","uquota","gquota",
      "usrjquota","grpjquota","jqfmt=vfsv0","jqfmt=vfsv1")),
    "mount_readonly": "ro" in options})
 return sorted(selected,key=lambda x:len(x["mountpoint"]),reverse=True)[:1]
def save(name,obj):
 b=raw(obj);need(len(b)<=262144,"OUTPUT_CAP")
 fd=os.open(OUT/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 d=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)
 return pin(b)
def main():
 resource.setrlimit(resource.RLIMIT_CPU,(5,6))
 resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
 resource.setrlimit(resource.RLIMIT_FSIZE,(262144,262144))
 affinity=sorted(os.sched_getaffinity(0));need(0 in affinity,"OBSERVED_CPU0_REQUIRED")
 os.sched_setaffinity(0,{0});os.umask(0o077)
 signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("MAIN10")))
 signal.alarm(10);t=time.monotonic()
 need(BASE.resolve()==BASE and OUT.parent==BASE,"REAL_OWNER_PARENT")
 OUT.mkdir(mode=0o700)
 result={"schema":"wsp-f64-crate-capacity-observation.v1","status":"FAILED_OR_PARTIAL",
  "host":"ai395","observed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
  "native":0,"models":0,"Rust":0,"SSH":0,"configuration_mutations":0}
 code=1
 try:
  p=pathlib.Path(sys.executable).resolve();s=p.stat();b=p.read_bytes()
  need(len(b)<=33554432 and pin(b)==PY and version(s)==version(p.stat()),"PYTHON_PIN")
  result["python"]={"path":str(p),**PY}
  result["directories"]=[entry(BASE),entry(OLD),entry(OLD/"workspace")]
  result["new_execution_root"]={"path":str(NEW),"exists":NEW.exists(),"symlink":NEW.is_symlink()}
  result["proposed_TMPDIR"]=str(NEW/"qualification_attempt_v1"/"tmp")
  result["selected_mount"]=mount_rows()
  result["quota"]={"per_user_remaining_bytes":"NOT_OBSERVED",
   "reason":"statvfs and mount flags cannot prove user/project quota headroom.",
   "quota_utility_not_executed":True,"write_probe_not_performed":True}
  result["affinity"]=[0]
  result["memory_available"]=next(int(x.split()[1])*1024 for x in
   pathlib.Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:"))
  result["status"]="READONLY_CAPACITY_METADATA_COMPLETE"
  result["admission_hint"]={"filesystem_free_ge_8GiB":all(x["free_bytes_for_user"]>=8589934592 for x in result["directories"]),
   "memory_ge_8GiB":result["memory_available"]>=8589934592,
   "new_root_absent":not result["new_execution_root"]["exists"] and not result["new_execution_root"]["symlink"],
   "not_a_quota_or_future_availability_guarantee":True}
  code=0
 except BaseException as e:
  result["failure"]={"type":type(e).__name__,"message":str(e)[:2000]}
 finally:
  signal.alarm(0);result["wall_seconds"]=time.monotonic()-t
  rp=save("RESULTS.json",result)
  save("COMPLETE.json",{"result":rp,"exit_code":code,"new_science":0})
  sys.stdout.buffer.write(raw(result));sys.stdout.flush()
 return code
if __name__=="__main__":raise SystemExit(main())

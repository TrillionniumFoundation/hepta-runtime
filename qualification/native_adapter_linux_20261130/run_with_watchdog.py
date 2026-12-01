# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""External watchdog for the one actual adapter observation; no retry."""
import ctypes,hashlib,json,os,pathlib,resource,signal,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parent
PRCTL=ctypes.CDLL(None,use_errno=True).prctl
PRCTL.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
PRCTL.restype=ctypes.c_int
def sha(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  for b in iter(lambda:f.read(65536),b""):h.update(b)
 return h.hexdigest()
def main():
 start=time.perf_counter();before=resource.getrusage(resource.RUSAGE_CHILDREN)
 record={"schema":"hepta.native-adapter-watchdog.v1","wall_limit_seconds":55,"external_coreutils_limit_seconds":60,"driver_sha256":sha(ROOT/"observe_once.py"),"protocol_sha256":sha(ROOT/"OBSERVATION_PROTOCOL.json"),"timed_out":False,"cleanup_completed":False}
 expected_parent=os.getpid()
 def setup():
  if PRCTL(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=expected_parent:
   raise OSError("qualification driver parent-death binding failed")
 with (ROOT/"OUTER.stdout").open("xb") as out,(ROOT/"OUTER.stderr").open("xb") as err:
  process=subprocess.Popen([sys.executable,"-B",str(ROOT/"observe_once.py"),*sys.argv[1:]],stdout=out,stderr=err,start_new_session=True,preexec_fn=setup)
  try:
   process.wait(timeout=max(0,55-(time.perf_counter()-start)))
   record["cleanup_completed"]=True
  except subprocess.TimeoutExpired:
   record["timed_out"]=True;record["kill_requested_at_wall_seconds"]=time.perf_counter()-start
   try:os.killpg(process.pid,signal.SIGKILL)
   except ProcessLookupError:pass
   try:process.wait(timeout=5);record["cleanup_completed"]=True
   except subprocess.TimeoutExpired:record["execution_completion"]="UNKNOWN"
  record["exit_code"]=process.returncode
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 record.update(wall_seconds=time.perf_counter()-start,child_user_cpu_seconds=after.ru_utime-before.ru_utime,child_system_cpu_seconds=after.ru_stime-before.ru_stime,children_peak_rss_kib=after.ru_maxrss,cpu_accounting_complete=record["cleanup_completed"] and not record["timed_out"])
 result=ROOT/"actual_once"/"RESULT.json"
 record["actual_result_sha256"]=sha(result) if result.exists() else None
 record["pass"]=not record["timed_out"] and process.returncode==0 and result.exists() and json.loads(result.read_text())["status"]=="PASS"
 with (ROOT/"OUTER_RESULT.json").open("x") as f:json.dump(record,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
 print(json.dumps(record,sort_keys=True))
 return 0 if record["pass"] else 1
if __name__=="__main__":raise SystemExit(main())

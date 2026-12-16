# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded private locator for an existing Runtime process; no SSH or config change."""
import datetime
import hashlib
import json
import os
import pathlib
import re
import resource
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time

MAX_PROC = 8192
MAX_MATCH = 8
MAX_ARG = 65536
MAX_CONFIG = 1048576
MAX_RESULT = 262144
VALUE_FLAGS = {"--path", "--bind", "--ssh-key", "--ssh-timeout", "--runtime-config",
               "--auth-token-file", "--runtime-observation-pool-profile"}
BOOL_FLAGS = {"--runtime-private-config-receipt", "--runtime-prewarm",
              "--runtime-audit-group-commit", "--runtime-file-observation-pool"}
PERMISSIONS = ("allow_execute", "allow_pty", "allow_write", "allow_job_network",
               "allow_detached_fallback")
TASKS = {
 "ai395": "/home/qq/wsp_f64_runtime_config_discovery_20261215_5177_v1",
 "mac": "/Users/qianqi/wsp_f64_runtime_config_discovery_20261215_5177_v1",
}
PYTHON = {"bytes":7477160,
 "sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}

class Refusal(Exception):
 pass

def need(ok, code):
 if not ok:
  raise Refusal(code)

def keep_deadline(e):
 if isinstance(e,Refusal) and str(e)=="WALL_DEADLINE":
  raise e

def pin(raw):
 return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}

def encode(obj):
 return (json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,
                    allow_nan=False)+"\n").encode()

def pairs(rows):
 d={}
 for k,v in rows:
  need(k not in d, "DUPLICATE_JSON_KEY")
  d[k]=v
 return d

def decode(raw):
 def bad(_):
  raise Refusal("NONFINITE_JSON")
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)

def absolute(s):
 need(type(s) is str and s.startswith("/") and len(s)<=4096 and
      not any(c in s for c in ("\x00","\r","\n")), "ABSOLUTE_PATH_REQUIRED")
 return s

def metadata(st):
 return {"device":str(st.st_dev),"inode":str(st.st_ino),"bytes":st.st_size,
         "mode":stat.S_IMODE(st.st_mode),"uid":st.st_uid,"gid":st.st_gid,
         "nlink":st.st_nlink,"mtime_ns":str(st.st_mtime_ns),
         "ctime_ns":str(st.st_ctime_ns)}

def read_regular(path,cap,private=False):
 path=absolute(str(path))
 resolved=os.path.realpath(path)
 fd=os.open(resolved,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
 try:
  a=os.fstat(fd)
  need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=cap,"REGULAR_FILE_CAP")
  if private:
   need(a.st_uid==os.geteuid(),"CONFIG_NOT_OWNED_BY_CURRENT_USER")
  pieces=[];n=0
  while True:
   b=os.read(fd,min(65536,cap+1-n))
   if not b:break
   pieces.append(b);n+=len(b)
   need(n<=cap,"REGULAR_READ_CAP")
  raw=b"".join(pieces)
  z=os.fstat(fd)
  need(metadata(a)==metadata(z) and n==a.st_size and
       os.path.realpath(path)==resolved and
       metadata(os.stat(resolved,follow_symlinks=False))==metadata(a),
       "FILE_CHANGED_DURING_OBSERVATION")
  return raw,{"path":path,"resolved_path":resolved,"metadata":metadata(a),**pin(raw),
              "group_or_other_writable":bool(a.st_mode & 0o022)}
 finally:
  os.close(fd)

def parse_argv(argv):
 need(type(argv) is list and 2<=len(argv)<=256 and
      pathlib.PurePosixPath(argv[0]).name=="hepta-runtime" and argv[1]=="mcp",
      "NOT_EXACT_MCP_CLI")
 seen=set();config=None;receipt=False;i=2
 while i<len(argv):
  arg=argv[i];i+=1
  key,sep,value=arg.partition("=")
  need(key not in seen,"DUPLICATE_CLI_FLAG");seen.add(key)
  if key in BOOL_FLAGS:
   need(not sep,"BOOLEAN_FLAG_ENCODING")
   if key=="--runtime-private-config-receipt":receipt=True
  else:
   need(key in VALUE_FLAGS,"UNSUPPORTED_CLI_FLAG")
   if not sep:
    need(i<len(argv),"MISSING_CLI_VALUE")
    value=argv[i];i+=1
   need(value!="" and not value.startswith("--"),"EMPTY_OR_FLAG_VALUE")
   if key=="--runtime-config":config=absolute(value)
 need(config is not None,"NO_EXPLICIT_RUNTIME_CONFIG")
 return {"config_path":config,"startup_receipt_flag":receipt}

def projection(obj):
 need(type(obj) is dict and type(obj.get("hosts")) is dict and
      1<=len(obj["hosts"])<=256,"CONFIG_HOST_MAP")
 hosts=[]
 for alias,h in sorted(obj["hosts"].items()):
  need(type(alias) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",alias) is not None
       and type(h) is dict,"HOST_ENTRY_SCHEMA")
  flags={}
  for k in PERMISSIONS:
   v=h.get(k,False);need(type(v) is bool,"BOOLEAN_PERMISSION");flags[k]=v
  platform=h.get("platform","linux");mode=h.get("execution_mode","isolated")
  need(platform in ("linux","macos") and mode in ("operator","isolated"),
       "ENUM_CAPABILITY")
  counts={}
  for k in ("allowed_cwd_prefixes","allowed_read_path_prefixes",
            "allowed_write_path_prefixes","protected_path_prefixes"):
   v=h.get(k,[]);need(type(v) is list and len(v)<=4096,"PATH_LIST_CAP")
   counts[k+"_count"]=len(v)
  actions=h.get("privileged_actions",{})
  need(type(actions) is dict and len(actions)<=4096,"PRIVILEGED_ACTION_COUNT_CAP")
  hosts.append({"alias":alias,"platform":platform,"execution_mode":mode,
    "permissions":flags,"path_counts":counts,
    "named_privileged_action_count":len(actions),
    "checkpoint_pin_configured":h.get("checkpoint_binary") is not None and
     h.get("checkpoint_binary_sha256") is not None})
 roots=obj.get("controller_workspace_roots",[])
 need(type(roots) is list and len(roots)<=4096,"CONTROLLER_ROOT_COUNT")
 return {"hosts":hosts,"controller_workspace_root_count":len(roots),
  "semantics":"Current on-disk JSON flags/counts only; not loaded-policy, SSH authentication, availability or argument authorization."}

def receipt_join(obj,pid,config_pin,flag):
 if not flag:return {"status":"NOT_REQUESTED_BY_OBSERVED_CLI"}
 state=obj.get("state_dir")
 if type(state) is not str or not state.startswith("/"):
  return {"status":"IMPLICIT_STATE_DIR_NOT_GUESSED"}
 directory=pathlib.Path(absolute(state))/"startup-receipts"
 try:
  ds=directory.lstat()
  need(stat.S_ISDIR(ds.st_mode) and ds.st_uid==os.geteuid() and
       not ds.st_mode & 0o077,"PRIVATE_RECEIPT_DIRECTORY")
  rows=[];scanned=0
  with os.scandir(directory) as it:
   for e in it:
    scanned+=1;need(scanned<=4096,"RECEIPT_DIRECTORY_CAP")
    if re.fullmatch(r"config-"+str(pid)+r"-[0-9a-f]{32}\.json",e.name):
     need(len(rows)<8,"RECEIPT_MATCH_CAP")
     raw,identity=read_regular(e.path,4096,True)
     need(identity["metadata"]["mode"]==0o600 and identity["metadata"]["nlink"]==1,
          "RECEIPT_FILE_MODE")
     r=decode(raw)
     process=r.get("process",{})
     matched=(r.get("schema")=="hepta.runtime.private-config-startup.v1" and
      r.get("stage")=="configuration_initialized" and process.get("pid")==pid and
      process.get("euid")==os.geteuid() and
      r.get("raw_input")=={"byte_len":config_pin["bytes"],
                           "sha256":config_pin["sha256"]})
     rows.append({"identity":identity,"raw_input_and_pid_match":matched})
  return {"status":"OBSERVED" if rows else "NO_MATCHING_RECEIPT_OBSERVED",
   "records":rows,"limit_note":"PID/hash match alone is not a proof against process-ID reuse; root must join actual startup/owner identity before treating this as the running process's same-read receipt."}
 except FileNotFoundError:
  return {"status":"RECEIPT_DIRECTORY_NOT_PRESENT"}
 except Exception as e:
  keep_deadline(e)
  return {"status":"RECEIPT_OBSERVATION_INCOMPLETE","exception_type":type(e).__name__,
          "code":str(e) if isinstance(e,Refusal) else "IO_OR_SCHEMA_ERROR"}

def linux_instance(pid):
 p=pathlib.Path("/proc")/str(pid)
 st=p.stat()
 need(st.st_uid==os.geteuid(),"OTHER_UID")
 raw=(p/"stat").read_bytes()
 need(len(raw)<=16384,"PROC_STAT_CAP")
 tail=raw[raw.rfind(b")")+2:].split()
 need(len(tail)>=20,"PROC_STAT_SCHEMA")
 start=tail[19].decode("ascii")
 executable=os.readlink(p/"exe")
 need(pathlib.PurePosixPath(executable).name=="hepta-runtime","EXECUTABLE_NAME")
 return {"pid":pid,"uid":st.st_uid,"start_ticks":start,"executable_path":executable,"executable_observation_basis":"proc_exe_symlink"}

def bounded_ps(args,cap):
 # Output is transient, never a raw artifact; child env contains no inherited credentials.
 p=subprocess.Popen(["/bin/ps"]+args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","TZ":"UTC"})
 selector=selectors.DefaultSelector()
 chunks=[];total=0;deadline=time.monotonic()+3
 try:
  selector.register(p.stdout,selectors.EVENT_READ)
  while True:
   remaining=deadline-time.monotonic()
   need(remaining>0,"PS_DEADLINE")
   need(selector.select(remaining),"PS_DEADLINE")
   b=os.read(p.stdout.fileno(),min(65536,cap+1-total))
   if not b:break
   total+=len(b);need(total<=cap,"PS_OUTPUT_CAP")
   chunks.append(b)
  need(p.wait(timeout=max(0.01,deadline-time.monotonic()))==0,"PS_EXIT")
  return b"".join(chunks)
 finally:
  selector.close()
  if p.stdout is not None:p.stdout.close()
  if p.poll() is None:
   p.kill();p.wait(timeout=2)

def mac_identity(pid,expected):
 raw=bounded_ps(["-p",str(pid),"-o","pid=,uid=,lstart=,comm="],16384)
 text=raw.decode("utf-8","strict").strip()
 fields=text.split(None,7)
 need(len(fields)==8 and fields[0]==str(pid) and int(fields[1])==os.geteuid()
      and fields[7]==expected and pathlib.PurePosixPath(expected).name=="hepta-runtime",
      "MAC_PROCESS_IDENTITY")
 return {"pid":pid,"uid":os.geteuid(),"start_utc_ps":" ".join(fields[2:7]),
         "executable_path":expected,"executable_observation_basis":"ps_comm_rendering"}

def candidates():
 out=[];count=0;truncated=False
 if sys.platform.startswith("linux"):
  with os.scandir("/proc") as it:
   for e in it:
    if not e.name.isdecimal():continue
    count+=1
    if count>MAX_PROC:truncated=True;break
    try:
     row=linux_instance(int(e.name))
    except (OSError,Refusal,UnicodeError) as e:
     keep_deadline(e)
     continue
    if len(out)>=MAX_MATCH:truncated=True;break
    out.append(row)
 elif sys.platform=="darwin":
  raw=bounded_ps(["-U",str(os.geteuid()),"-o","pid=,comm="],1048576)
  for line in raw.decode("utf-8","strict").splitlines():
   count+=1
   if count>MAX_PROC:truncated=True;break
   fields=line.strip().split(None,1)
   if len(fields)!=2 or not fields[0].isdigit():continue
   if pathlib.PurePosixPath(fields[1]).name!="hepta-runtime":continue
   if len(out)>=MAX_MATCH:truncated=True;break
   out.append(mac_identity(int(fields[0]),fields[1]))
 else:
  raise Refusal("UNSUPPORTED_OBSERVATION_PLATFORM")
 return out,{"enumerated_pid_records":count,"truncated":truncated,
             "same_uid_only":True,"executable_basename":"hepta-runtime"}

def observe(row):
 pid=row["pid"]
 if sys.platform.startswith("linux"):
  fd=os.open("/proc/"+str(pid)+"/cmdline",os.O_RDONLY|os.O_CLOEXEC)
  try:raw=os.read(fd,MAX_ARG+1)
  finally:os.close(fd)
  need(len(raw)<=MAX_ARG and raw.endswith(b"\0"),"CMDLINE_CAP_OR_TERMINATOR")
  argv=[x.decode("utf-8","strict") for x in raw[:-1].split(b"\0")]
  basis="kernel_NUL_argv"
 else:
  raw=bounded_ps(["-ww","-p",str(pid),"-o","args="],MAX_ARG)
  argv=shlex.split(raw.decode("utf-8","strict"))
  basis="ps_rendered_arguments_NOT_an_exact_argv_attestation"
 # Do not retain raw argv, environment, ssh key path, auth-token path or values.
 selected=parse_argv(argv)
 del argv,raw
 config_raw,identity=read_regular(selected["config_path"],MAX_CONFIG,True)
 obj=decode(config_raw)
 summary=projection(obj)
 receipt=receipt_join(obj,pid,identity,selected["startup_receipt_flag"])
 del config_raw,obj
 after=linux_instance(pid) if sys.platform.startswith("linux") else mac_identity(pid,row["executable_path"])
 need(after==row,"PROCESS_IDENTITY_CHANGED")
 return {"process":row,"argument_observation":basis,"config":identity,
  "startup_receipt_flag":selected["startup_receipt_flag"],"capabilities":summary,
  "startup_receipt_join":receipt,"full_argv_retained":False,
  "environment_read":False,"credential_files_read":False,
  "loaded_policy_equivalence_claimed":False}

def save(root,name,obj):
 raw=encode(obj);need(len(raw)<=MAX_RESULT,"OUTPUT_CAP")
 fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 finally:
  pass
 d=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)
 return pin(raw)

def main():
 start=time.monotonic()
 binding_raw=sys.stdin.buffer.read(8193)
 need(len(binding_raw)<=8192,"BINDING_CAP")
 binding=decode(binding_raw)
 need(set(binding)=={"schema","host","task_root"} and
      binding["schema"]=="wsp-f64-runtime-config-discovery-request.v1"
      and TASKS.get(binding["host"])==binding["task_root"],"FROZEN_BINDING")
 need((binding["host"]=="ai395" and sys.platform.startswith("linux")) or
      (binding["host"]=="mac" and sys.platform=="darwin"),"HOST_PLATFORM")
 os.umask(0o077)
 resource.setrlimit(resource.RLIMIT_CPU,(10,12))
 resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_RESULT,MAX_RESULT))
 if sys.platform.startswith("linux"):
  resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024))
  affinity=sorted(os.sched_getaffinity(0));need(affinity,"CPU_AFFINITY")
  os.sched_setaffinity(0,{affinity[0]})
 signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(Refusal("WALL_DEADLINE")))
 signal.alarm(18)
 root=pathlib.Path(binding["task_root"])
 need(root.parent.is_dir() and os.path.realpath(root.parent)==str(root.parent),
      "REAL_TASK_PARENT")
 root.mkdir(mode=0o700)
 save(root,"STARTED.json",{"schema":binding["schema"],"host":binding["host"],
  "scope":"read-only existing Runtime metadata","created_utc":datetime.datetime.now(
   datetime.timezone.utc).isoformat(),"no_ssh":True,"no_environment_read":True})
 result={"schema":"wsp-f64-runtime-config-discovery-result.v1",
  "host":binding["host"],"status":"INCOMPLETE","observations":[],
  "new_runtime_initializations":0,"native_calls":0,"model_calls":0,
  "SSH_connections":0,"configuration_mutations":0,"credential_files_read":0,
  "private_result":True}
 code=1
 try:
  py_raw,py=read_regular(sys.executable,32*1024*1024)
  if binding["host"]=="ai395":need(pin(py_raw)==PYTHON,"EXACT_AI395_PYTHON")
  del py_raw
  result["observer_python"]=py
  rows,inventory=candidates();result["inventory"]=inventory
  for row in rows:
   try:
    result["observations"].append({"status":"PATH_AND_CAPABILITIES_OBSERVED",**observe(row)})
   except Exception as e:
    keep_deadline(e)
    result["observations"].append({"process":row,"status":"MATCH_OBSERVATION_INCOMPLETE",
     "exception_type":type(e).__name__,"code":str(e) if isinstance(e,Refusal) else "IO_OR_SCHEMA_ERROR"})
  result["status"]="BOUNDED_METADATA_OBSERVED"
  result["complete_match_enumeration"]=not inventory["truncated"]
  result["matching_executable_count"]=len(rows)
  result["bound_config_count"]=sum(x["status"]=="PATH_AND_CAPABILITIES_OBSERVED"
                                    for x in result["observations"])
  code=0
 except Exception as e:
  result["failure"]={"exception_type":type(e).__name__,
                    "code":str(e) if isinstance(e,Refusal) else "IO_OR_SCHEMA_ERROR"}
 finally:
  signal.alarm(0)
  result["wall_seconds"]=time.monotonic()-start
  rp=save(root,"RESULTS.json",result)
  save(root,"COMPLETE.json",{"status":"METADATA_OBSERVATION_ENDED","exit_code":code,
   "result":rp,"new_science_calls":0,"no_automatic_retry":True})
  sys.stdout.buffer.write(encode(result));sys.stdout.flush()
 return code

if __name__=="__main__":
 raise SystemExit(main())

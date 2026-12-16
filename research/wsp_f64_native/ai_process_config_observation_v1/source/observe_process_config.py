# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read only documented config candidates and SSH image metadata; no connection."""
import datetime,hashlib,json,os,resource,shutil,signal,stat,sys,time
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_runtime_process_config_observation_20261215_5177_v1")
PYTHON={"path":"/usr/bin/python3.14","bytes":7477160,
 "sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}
def need(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def canonical(value):return(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def unique(pairs):
    out={}
    for key,value in pairs:need(key not in out,"DUPLICATE_CONFIG_KEY");out[key]=value
    return out
def signature(st):
    return tuple(str(x)for x in(st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_uid,st.st_gid,
                                st.st_nlink,st.st_mtime_ns,st.st_ctime_ns))
def metadata(st):
    return {"device":str(st.st_dev),"inode":str(st.st_ino),"bytes":st.st_size,
      "mode":stat.S_IMODE(st.st_mode),"uid":st.st_uid,"gid":st.st_gid,"nlink":st.st_nlink,
      "mtime_ns":str(st.st_mtime_ns),"ctime_ns":str(st.st_ctime_ns)}
def read_exact_path(path,cap):
    path=Path(path);before=os.lstat(path)
    need(stat.S_ISREG(before.st_mode)and before.st_size<=cap and
         path.resolve(strict=True)==path,"BOUNDED_REAL_REGULAR_PATH")
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(signature(os.fstat(descriptor))==signature(before),"OPEN_IDENTITY")
        parts=[];count=0
        while True:
            block=os.read(descriptor,min(65536,cap+1-count))
            if not block:break
            count+=len(block);need(count<=cap,"INPUT_CAP");parts.append(block)
        need(count==before.st_size and signature(os.fstat(descriptor))==signature(before),"READ_IDENTITY")
    finally:os.close(descriptor)
    need(signature(os.lstat(path))==signature(before),"FINAL_PATH_IDENTITY")
    raw=b"".join(parts)
    return raw,{"path":str(path),**metadata(before),**pin(raw),"before_after_stable":True}
def error_record(error):
    # Never include config text, an argv, a secret-file path or environment value.
    return {"type":type(error).__name__,"errno":getattr(error,"errno",None)}
def digest_string(value):
    return hashlib.sha256(value.encode()).hexdigest()if type(value)is str else None
def config_projection(raw):
    obj=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in()).throw(ValueError("NONFINITE_JSON")))
    need(type(obj)is dict and type(obj.get("hosts"))is dict and len(obj["hosts"])<=64,"BOUNDED_HOST_MAP")
    host=obj["hosts"].get("rog")
    projection={"host_count":len(obj["hosts"]),"rog_present":host is not None,
      "state_dir_absolute":type(obj.get("state_dir"))is str and obj["state_dir"].startswith("/"),
      "state_dir_sha256":digest_string(obj.get("state_dir")),
      "controller_roots_count":len(obj.get("controller_workspace_roots",[]))
         if type(obj.get("controller_workspace_roots",[]))is list else None,
      "all_other_config_values": "NOT_EMITTED"}
    if host is None:return projection
    need(type(host)is dict,"ROG_HOST_OBJECT")
    destination=host.get("ssh_target")
    remote=host.get("remote_state_dir")
    projection["rog"]={
      "execution_mode":host.get("execution_mode","isolated")if host.get("execution_mode","isolated")in("operator","isolated")else"UNRECOGNIZED",
      "platform":host.get("platform","linux")if host.get("platform","linux")in("linux","macos")else"UNRECOGNIZED",
      "allow_execute":host.get("allow_execute")is True,"allow_write":host.get("allow_write")is True,
      "allow_job_network":host.get("allow_job_network")is True,
      "allow_detached_fallback":host.get("allow_detached_fallback")is True,
      "ssh_target_nonempty":type(destination)is str and bool(destination.strip()),
      "ssh_target_sha256":digest_string(destination),
      "remote_state_dir_absolute":type(remote)is str and remote.startswith("/"),
      "remote_state_dir_sha256":digest_string(remote),
      "allowed_read_roots_count":len(host.get("allowed_read_path_prefixes",[]))
         if type(host.get("allowed_read_path_prefixes",[]))is list else None,
      "allowed_write_roots_count":len(host.get("allowed_write_path_prefixes",[]))
         if type(host.get("allowed_write_path_prefixes",[]))is list else None}
    p=projection["rog"]
    projection["candidate_for_exact_fourcall_policy_review"]=(p["execution_mode"]=="operator"and
      p["platform"]=="linux"and p["allow_execute"]and p["allow_write"]and p["allow_job_network"]and
      p["ssh_target_nonempty"]and p["remote_state_dir_absolute"]and projection["state_dir_absolute"])
    return projection
def sync(path):
    descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)
def save(name,obj):
    raw=canonical(obj);need(len(raw)<=262144,"RECEIPT_CAP");path=ROOT/name
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(descriptor,view);need(n>0,"WRITE");view=view[n:]
        os.fsync(descriptor)
    finally:os.close(descriptor)
    sync(ROOT);need(path.read_bytes()==raw,"RECEIPT_READBACK")
    return {"path":str(path),**pin(raw)}
def stopped(number,_frame):raise TimeoutError("CONFIG_OBSERVATION_SIGNAL:"+str(number))
# Only the source-declared executable and config flag are inspected.
KNOWN_EXECUTABLE="hepta-runtime"
MAX_PIDS=8192
MAX_MATCHES=16

def proc_read(path,cap):
    with open(path,"rb",buffering=0)as source:
        raw=source.read(cap+1)
    need(len(raw)<=cap,"BOUNDED_PROC_RECORD")
    return raw

def process_stamp(pid):
    raw=proc_read(Path("/proc")/str(pid)/"stat",8192).decode("ascii")
    close=raw.rfind(")")
    need(close>0,"PROC_STAT_FRAMING")
    tail=raw[close+2:].split()
    need(len(tail)>19 and tail[19].isdigit(),"PROC_START_TICKS")
    return tail[19]

def process_candidates(result):
    pids=[]
    with os.scandir("/proc")as entries:
        for entry in entries:
            if not entry.name.isdecimal():continue
            need(len(pids)<MAX_PIDS,"PID_INVENTORY_CAP")
            pids.append(int(entry.name))
    result["numeric_pid_inventory"]=len(pids)
    configs={}
    for pid in sorted(pids):
        p=Path("/proc")/str(pid)
        try:
            if os.stat(p,follow_symlinks=False).st_uid!=1000:
                result["other_uid_skipped"]+=1;continue
            status=proc_read(p/"status",32768).decode("ascii")
            uids=[x for x in status.splitlines()if x.startswith("Uid:")]
            need(len(uids)==1,"ONE_UID_RECORD")
            uid_words=uids[0].split()[1:]
            need(len(uid_words)==4 and all(x.isdecimal()for x in uid_words),"UID_RECORD")
            if int(uid_words[0])!=1000 or int(uid_words[1])!=1000:
                result["different_real_or_effective_uid_skipped"]+=1;continue
            result["same_uid_processes"]+=1
            started=process_stamp(pid)
            executable=os.readlink(p/"exe")
            if Path(executable).name!=KNOWN_EXECUTABLE:
                continue
            need(len(result["matches"])<MAX_MATCHES,"RUNTIME_MATCH_CAP")
            row={"pid":pid,"start_ticks":started,"executable":executable,
                 "state":"ARGUMENTS_NOT_READ","loaded_policy_proof":False}
            result["matches"].append(row)
            # Do not read environ, auth-token files, private keys or other argv.
            raw=proc_read(p/"cmdline",65536)
            need(raw.endswith(b"\0"),"COMPLETE_CMDLINE")
            argv=[x.decode("utf-8")for x in raw[:-1].split(b"\0")]
            need(len(argv)<=256 and len(argv)>=2,"BOUNDED_RUNTIME_ARGV")
            paths=[]
            for i,arg in enumerate(argv):
                if arg=="--runtime-config":
                    need(i+1<len(argv),"CONFIG_FLAG_VALUE")
                    paths.append(argv[i+1])
                elif arg.startswith("--runtime-config="):
                    paths.append(arg.split("=",1)[1])
            need(len(paths)<=1,"ONE_EXPLICIT_RUNTIME_CONFIG")
            need(process_stamp(pid)==started and os.readlink(p/"exe")==executable,
                 "PROCESS_IDENTITY_CHANGED")
            row.update(state="EXACT_EXECUTABLE_OBSERVED",
                       source_declared_mcp_command_present="mcp"in argv[1:],
                       explicit_config_count=len(paths))
            if not paths:continue
            value=paths[0]
            need(value.startswith("/") and "\x00"not in value and
                 all(x not in(".","..")for x in value.split("/")),"ABSOLUTE_CONFIG_FLAG")
            row["runtime_config_path"]=value
            if value in configs:
                row["config_observation_index"]=configs[value];continue
            need(len(result["configurations"])<MAX_MATCHES,"CONFIGURATION_CAP")
            observed={"path":value,"state":"NOT_OBSERVED","source":"actual --runtime-config flag"}
            configs[value]=len(result["configurations"])
            row["config_observation_index"]=configs[value]
            result["configurations"].append(observed)
            try:
                data,identity=read_exact_path(value,1048576)
                observed.update(state="PRESENT_READ",identity=identity,
                  projection=config_projection(data),
                  metadata_private_or_administrator_owned=(
                    identity["uid"]in(0,1000)and identity["mode"]&0o022==0 and identity["nlink"]==1))
            except TimeoutError:raise
            except FileNotFoundError:observed["state"]="ABSENT_AT_OBSERVATION"
            except BaseException as error:
                observed.update(state="UNREADABLE_OR_UNSUITABLE",error=error_record(error))
        except TimeoutError:raise
        except FileNotFoundError:result["vanished_processes"]+=1
        except PermissionError:result["permission_denied_process_metadata"]+=1
        except BaseException as error:
            result["process_errors"].append({"pid":pid,**error_record(error)})
            need(len(result["process_errors"])<=64,"PROCESS_ERROR_CAP")
    result["complete_bounded_inventory"]=True

def main():
    need(ROOT.parent.resolve(strict=True)==ROOT.parent and os.geteuid()==1000,"EXACT_HOME_UID")
    os.umask(0o077);os.mkdir(ROOT,0o700);sync(ROOT.parent)
    start=time.monotonic()
    for number in(signal.SIGALRM,signal.SIGXCPU,signal.SIGINT,signal.SIGTERM):
        signal.signal(number,stopped)
    signal.alarm(35)
    result={"schema":"wsp-f64-ai-process-runtime-config-observation.v1","status":"FAILED_OR_PARTIAL",
      "failure":None,"matches":[],"configurations":[],"process_errors":[],
      "same_uid_processes":0,"other_uid_skipped":0,"different_real_or_effective_uid_skipped":0,
      "vanished_processes":0,"permission_denied_process_metadata":0,
      "complete_bounded_inventory":False,"H_calls_by_payload":0,"Rust":0,"tests":0,"native":0,
      "models":0,"DP":0,"subprocesses":0,"network_connections":0,"SSH_executions":0,
      "signals_sent":0,"config_writes":0,"environment_reads":0,"credential_files_opened":0,
      "raw_config_retained":False,"sensitive_values_emitted":False,"full_argv_emitted":False}
    try:
        need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),
             "FIXED_METADATA_RUNTIME")
        resource.setrlimit(resource.RLIMIT_CPU,(15,20))
        resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
        resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        need(0 in os.sched_getaffinity(0),"CPU0");os.sched_setaffinity(0,{0})
        raw,role=read_exact_path(PYTHON["path"],16777216)
        need(pin(raw)=={key:PYTHON[key]for key in("bytes","sha256")},"PYTHON_IMAGE")
        result["python"]=role
        process_candidates(result)
        result["status"]="CURRENT_RUNTIME_PROCESS_FLAGS_OBSERVED"
    except BaseException as error:result["failure"]=error_record(error)
    finally:
        signal.alarm(0);signal.alarm(10)
        result.update(wall_seconds=time.monotonic()-start,
          observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
          selection="Observed explicit paths only; no policy selected or copied.",
          loaded_policy_proof=False,
          absence_scope="A complete inventory concerns only currently visible exact executable processes with both UID1000; it proves no past deployment or other inactive configuration absent.",
          source_binding={"commit":"6ca0a2a6dd7404901e49e725b57209ddfa1a4964",
            "Cargo.toml":"hepta-runtime binary","main_blob":"a1619ac4dbc9c5c61049731705f36f3983ec8191",
            "cli_blob":"5866ce8ac6f8a377cd83e955a574034c52a3b380",
            "flag":"--runtime-config","config_environment_variable":None},
          limits={"work_wall":35,"receipt_wall":10,"H":60,"CPU_soft":15,"CPU_hard":20,
                  "AS":268435456,"H_memory":536870912,"pid_cap":MAX_PIDS,"match_cap":MAX_MATCHES})
        rr=save("RESULTS.json",result)
        cc=save("COMPLETE.json",{"schema":"wsp-f64-ai-process-config-observation-complete.v1",
             "status":result["status"],"RESULTS":rr})
        print(canonical({"status":result["status"],"RESULTS":rr,"COMPLETE":cc}).decode(),end="")
        signal.alarm(0)
    return 0 if result["status"]=="CURRENT_RUNTIME_PROCESS_FLAGS_OBSERVED"else 1
if __name__=="__main__":raise SystemExit(main())

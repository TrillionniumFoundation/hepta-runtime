# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read only documented config candidates and SSH image metadata; no connection."""
import datetime,hashlib,json,os,resource,shutil,signal,stat,sys,time
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_runtime_existing_config_observation_20261215_5177_v1")
CANDIDATES=[
 {"path":"/home/qq/.config/hepta-runtime-operator/runtime.json",
  "source_path":"deploy/install-operator-user.py","source_blob":"cc7d9f96adebfcbf37fdb9c8db23e458cd5bec2a"},
 {"path":"/etc/hepta-runtime/runtime.json",
  "source_path":"docs/HEPTA_RUNTIME.md","source_blob":"ce959ece70ba51cfb0c651a1a80f8bb0c4481db5"}]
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
def main():
    need(ROOT.parent.resolve(strict=True)==ROOT.parent and os.geteuid()==1000,"EXACT_HOME_UID")
    os.umask(0o077);os.mkdir(ROOT,0o700);sync(ROOT.parent)
    start=time.monotonic()
    for number in(signal.SIGALRM,signal.SIGXCPU,signal.SIGINT,signal.SIGTERM):signal.signal(number,stopped)
    signal.alarm(20)
    result={"schema":"wsp-f64-ai-existing-runtime-config-observation.v1",
      "status":"FAILED_OR_PARTIAL","failure":None,"candidates":[],
      "H_calls_by_payload":0,"Rust":0,"tests":0,"native":0,"models":0,"DP":0,"subprocesses":0,
      "network_connections":0,"SSH_executions":0,"config_writes":0,"credential_files_opened":0,
      "raw_config_retained":False,"sensitive_values_emitted":False}
    try:
        need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),"FIXED_METADATA_RUNTIME")
        resource.setrlimit(resource.RLIMIT_CPU,(10,15));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
        resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        affinity=os.sched_getaffinity(0);need(0 in affinity,"CPU0");os.sched_setaffinity(0,{0})
        raw,role=read_exact_path(PYTHON["path"],16777216)
        need(pin(raw)=={key:PYTHON[key]for key in("bytes","sha256")},"PYTHON_IMAGE")
        result["python"]=role
        for candidate in CANDIDATES:
            row={"candidate":candidate,"state":"NOT_OBSERVED"}
            try:
                raw,role=read_exact_path(candidate["path"],1048576)
                row.update(state="PRESENT_READ",identity=role,projection=config_projection(raw),
                    metadata_private_or_administrator_owned=(role["uid"]in(0,1000)and
                      role["mode"]&0o022==0 and role["nlink"]==1))
            except TimeoutError:raise
            except FileNotFoundError:row["state"]="ABSENT_AT_OBSERVATION"
            except PermissionError as error:row.update(state="PERMISSION_DENIED",error=error_record(error))
            except BaseException as error:row.update(state="UNSUITABLE_OR_UNREADABLE",error=error_record(error))
            result["candidates"].append(row)
        ssh=shutil.which("ssh")
        result["ssh_PATH_resolved"]=None
        if ssh is not None:
            requested=Path(ssh);resolved=requested.resolve(strict=True)
            raw,role=read_exact_path(resolved,16777216)
            result["ssh_PATH_resolved"]={"requested_path":str(requested),"image":role,
              "executable":os.access(resolved,os.X_OK),"selected_by_fixed_runtime_source":"Command::new(ssh); no connection attempted"}
        result["status"]="DOCUMENTED_CONFIG_CANDIDATES_OBSERVED"
    except BaseException as error:result["failure"]=error_record(error)
    finally:
        signal.alarm(0);signal.alarm(10)
        result.update(wall_seconds=time.monotonic()-start,
          observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
          selection="No automatic config selection, policy installation, SSH connection or native dispatch.",
          loaded_policy_proof=False,
          source_defined_defaults="RuntimeConfig requires explicit load(path); default_state_dir is not a default config locator.",
          next_requirement="Root selects an actually present fixed policy; separately verify its existing SSH route without changing credentials. An absent pair does not establish no other config exists.",
          limits={"work_wall":20,"receipt_wall":10,"H":40,"CPU_soft":10,"CPU_hard":15,"AS":268435456,"H_memory":536870912})
        rr=save("RESULTS.json",result);cc=save("COMPLETE.json",{"schema":"wsp-f64-ai-config-observation-complete.v1","status":result["status"],"RESULTS":rr})
        print(canonical({"status":result["status"],"RESULTS":rr,"COMPLETE":cc}).decode(),end="");signal.alarm(0)
    return 0 if result["status"]=="DOCUMENTED_CONFIG_CANDIDATES_OBSERVED"else 1
if __name__=="__main__":raise SystemExit(main())

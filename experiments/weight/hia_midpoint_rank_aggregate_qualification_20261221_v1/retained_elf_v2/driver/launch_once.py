"""Create-only ordinary supervisor for one fixed40 retained-ELF functional qualification.
No retry, no old qualification, no deliberate failure or crash test. Descendant
cleanup exists only for the frozen resource envelope and is independently reported.
"""
from pathlib import Path
import ctypes
import json
import os
import resource
import signal
import stat
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.dont_write_bytecode=True
from io_support import need, read_file, read_pin, decode, digest, encoded
from closure_binding import KEY, check_inputs
from process_supervision import sample_tree, kill_tree, rusage_dict
from saved_frame_check import check as saved_check

START_CPU=0  # all parent CPU since process creation, including imports
START_WALL=time.monotonic()
CONTROL_WRITTEN=0
CONTROL_LIMIT=4<<20


def save(root,name,value,cap=262144):
    global CONTROL_WRITTEN
    data=encoded(value)
    need(len(data)<=cap and CONTROL_WRITTEN+len(data)<=CONTROL_LIMIT,
         "bounded parent metadata")
    fd=os.open(Path(root)/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        offset=0
        while offset<len(data):
            n=os.write(fd,data[offset:])
            need(n>0,"parent metadata progress")
            offset+=n
            CONTROL_WRITTEN+=n
        os.fsync(fd)
    finally:
        os.close(fd)
    need(read_file(Path(root)/name,cap,private=True)==data,"parent complete metadata readback")
    return {"bytes":len(data),"sha256":digest(data)}


def usage():
    own=resource.getrusage(resource.RUSAGE_SELF)
    return {"own":rusage_dict(own),"elapsed_own_CPU_seconds":(time.process_time_ns()-START_CPU)/1e9,
            "elapsed_wall_seconds":time.monotonic()-START_WALL}


def collect_existing(root,cap):
    """Hash complete regular owned prefix only, never rerun a numerical function."""
    root=Path(root)
    records=[]
    total=0
    stack=[(root,0)]
    while stack:
        directory,depth=stack.pop()
        need(depth<=4,"bounded own output nesting")
        for path in sorted(directory.iterdir()):
            st=path.lstat()
            need(st.st_uid==os.getuid() and not path.is_symlink(),"owned nonsymlink output")
            if stat.S_ISDIR(st.st_mode):
                stack.append((path,depth+1))
                continue
            need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and len(records)<256,
                 "bounded ordinary artifact set")
            need(st.st_size<=32<<20 and total+st.st_size<=cap,"total actual collection bound")
            raw=read_file(path,st.st_size)
            records.append({"path":str(path.relative_to(root)),"bytes":len(raw),"sha256":digest(raw)})
            total+=len(raw)
    return {"complete_readback":True,"files":records,"bytes":total,
            "count":len(records),"numerical_calls":0}


def main(protocol_path,protocol_sha,execution_root):
    p=None
    out=Path(execution_root)
    claim=None
    pid=None
    status=None
    child_usage=None
    started=None
    finished=None
    error=None
    stop_reason=None
    cleanup=[]
    observations=[]
    identities=set()
    checked_before=None
    worker=None
    acceptance=None
    immutable_after=False
    hz=os.sysconf("SC_CLK_TCK")
    try:
        resource.setrlimit(resource.RLIMIT_CPU,(30,31))
        resource.setrlimit(resource.RLIMIT_AS,(1<<30,1<<30))
        resource.setrlimit(resource.RLIMIT_FSIZE,(32<<20,32<<20))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
        raw=read_file(protocol_path,1<<20,private=True)
        need(digest(raw)==protocol_sha,"frozen exact protocol")
        p=decode(raw)
        need(p["execution_state"]=="FROZEN_READY_FOR_ROOT_ADMISSION", "draft cannot execute")
        need(p["key"]==KEY and p["preparation_root"]==str(ROOT) and
             p["execution_root"]==str(out) and p["worker_root"]==str(out/"worker") and
             Path(protocol_path)==ROOT/"PROTOCOL_FROZEN.json","new exact paths/key")
        need(sys.flags.isolated==sys.flags.no_site==1 and sys.dont_write_bytecode,
             "isolated no-site no-bytecode parent")
        need(str(Path(sys.executable).resolve())==p["host"]["python"],"actual pinned Python")
        need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64" and
             sys.byteorder=="little" and ctypes.sizeof(ctypes.c_void_p)==8,
             "frozen host family")
        need(p["cpu"] in os.sched_getaffinity(0),"one approved available CPU")
        need(not out.exists() and not out.is_symlink(),"new execution absent")
        claim=Path(p["claim_root"])
        need(not claim.exists() and not claim.is_symlink(),"durable unique claim absent")
        need(out.parent.is_dir() and claim.parent.is_dir(),"real output parents")
        free=os.statvfs(out.parent)
        durable_free=os.statvfs(claim.parent)
        need(free.f_bavail*free.f_frsize>=64<<20 and
             durable_free.f_bavail*durable_free.f_frsize>=1<<20,"unaltered output/claim free-space gates")
        checked_before=check_inputs(p)
        need(len([x for x in p["inputs"] if x["role"]=="compiler"])==99,
             "retained compiler99 provenance only; not imported or executed")
        request_raw=read_file(ROOT/"REQUEST_FROZEN.json",65536,private=True)
        request=decode(request_raw)
        argv=[p["host"]["timeout"],"--signal=KILL","55s",p["host"]["python"],"-I","-S","-B",
              str(ROOT/"launch_once.py"),str(ROOT/"PROTOCOL_FROZEN.json"),protocol_sha,str(out)]
        need(request["key"]==KEY and request["argv"]==argv and
             request["protocol_sha256"]==protocol_sha,"unique exact requested argv")
        retention_raw=read_file(ROOT/"PREPARATION_LIBRARY_RETENTION.json",65536,private=True)
        retention=decode(retention_raw)
        need(retention.get("schema")=="hepta.midagg40.preparation-retention.v1" and
             retention.get("status")=="succeeded" and retention.get("current_version_number")==0 and
             retention.get("protocol_sha256")==protocol_sha and
             type(retention.get("library_file_id")) is str and
             retention["library_file_id"].startswith("libfile_"),
             "actual complete Library receipt, not an inferred success marker")
        archive_raw=read_pin(retention["archive_pin"])
        original=decode(read_pin(retention["library_original_pin"]))
        actual=original["structuredContent"]
        need(actual.get("status")=="succeeded" and
             actual.get("library_file_id")==retention["library_file_id"] and
             actual.get("current_version_number")==0 and
             actual.get("file_size_bytes")==len(archive_raw), "actual Library returned metadata")
        archive_path=retention["archive_pin"]["resolved"]
        need(os.getxattr(archive_path,"user.library-file-id").decode()==retention["library_file_id"] and
             os.getxattr(archive_path,"user.library-file-version")==b"0",
             "actual local Library identity and version attrs")
        import io as bytes_io
        import zipfile
        with zipfile.ZipFile(bytes_io.BytesIO(archive_raw)) as z:
            member="driver/PROTOCOL_FROZEN.json"
            info=z.getinfo(member)
            need(info.file_size==len(raw) and z.read(member)==raw,
                 "retained package contains exact frozen protocol")
        # Claim is durable before child. It is never removed or rewritten.
        claim.mkdir(mode=0o700)
        save(claim,"CLAIM.json",{"key":KEY,"protocol_sha256":protocol_sha,
              "request_sha256":digest(request_raw),"execution_root":str(out),
              "created_pid":os.getpid(),"no_automatic_retry":True})
        out.mkdir(mode=0o700)
        save(out,"INPUTS_AND_REQUEST.json",{"inputs":checked_before,"request":request,
             "request_sha256":digest(request_raw),"preparation_library_receipt_sha256":digest(retention_raw),
             "free_output_bytes":free.f_bavail*free.f_frsize,
             "free_claim_bytes":durable_free.f_bavail*durable_free.f_frsize})
        resource.setrlimit(resource.RLIMIT_CPU,(30,31))
        resource.setrlimit(resource.RLIMIT_AS,(1<<30,1<<30))
        resource.setrlimit(resource.RLIMIT_FSIZE,(32<<20,32<<20))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        stdout_fd=os.open(out/"worker.stdout",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        stderr_fd=os.open(out/"worker.stderr",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        child_argv=[p["host"]["python"],"-I","-S","-B",str(ROOT/"qualify_midpoint_aggregate.py"),
                    str(ROOT/"PROTOCOL_FROZEN.json"),protocol_sha,str(out/"worker")]
        environment={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C",
                     "PYTHONDONTWRITEBYTECODE":"1","TZ":"UTC"}
        save(out,"DISPATCH_INTENT.json",{"key":KEY,"argv":child_argv,"environment":environment,
                                        "child_cap":1,"native_count_not_inferred_from_intent":True})
        parent_pid=os.getpid()
        started=time.monotonic()
        pid=os.fork()
        if pid==0:
            try:
                os.setsid()
                os.sched_setaffinity(0,{p["cpu"]})
                os.setpriority(os.PRIO_PROCESS,0,15)
                resource.setrlimit(resource.RLIMIT_CPU,(30,31))
                resource.setrlimit(resource.RLIMIT_AS,(1<<30,1<<30))
                resource.setrlimit(resource.RLIMIT_FSIZE,(4<<20,4<<20))
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                libc=ctypes.CDLL(None)
                prctl=libc.prctl
                prctl.argtypes=[ctypes.c_int]+[ctypes.c_ulong]*4
                prctl.restype=ctypes.c_int
                if prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent_pid:
                    os._exit(125)
                signal.alarm(40)
                null_fd=os.open("/dev/null",os.O_RDONLY)
                os.dup2(null_fd,0)
                os.dup2(stdout_fd,1)
                os.dup2(stderr_fd,2)
                for fd in (null_fd,stdout_fd,stderr_fd):
                    if fd>2:os.close(fd)
                os.execve(child_argv[0],child_argv,environment)
            except BaseException:
                os._exit(126)
        os.close(stdout_fd)
        os.close(stderr_fd)
        save(out,"CHILD_STARTED.json",{"pid":pid,"worker_pgrp":pid,"child_argv":child_argv})
        last_sample=0.0
        while status is None:
            observed,st,ru=os.wait4(pid,os.WNOHANG)
            if observed==pid:
                status,child_usage=st,ru
                finished=time.monotonic()
                break
            now=time.monotonic()
            sample=sample_tree(pid,hz,identities,worker_unreaped=True)
            sample["elapsed_wall_seconds"]=now-started
            sample["parent_elapsed_CPU_seconds"]=(time.process_time_ns()-START_CPU)/1e9
            if now-last_sample>=1 or not observations:
                observations.append(sample)
                last_sample=now
            if stop_reason is None:
                if len(sample["members"])>1 or sample["observed_identity_count"]>1:
                    stop_reason="unexpected_descendant_cardinality"
                elif sample["sampled_CPU_seconds"]+sample["parent_elapsed_CPU_seconds"]>=30:
                    stop_reason="ordinary_sampled_aggregate_CPU30_limit"
                elif now-started>=45:
                    stop_reason="ordinary_wall45_limit"
                elif any((out/n).stat().st_size>131072 for n in ("worker.stdout","worker.stderr")):
                    stop_reason="ordinary_stream_byte_limit"
                if stop_reason:
                    cleanup.extend(kill_tree(pid,identities,worker_unreaped=True))
            need(now-started<50,"bounded post-timeout terminal collection")
            time.sleep(.05)
        remaining=sample_tree(pid,hz,identities,worker_unreaped=False)
        if remaining["members"]:
            stop_reason=stop_reason or "known_descendants_remaining_after_worker"
            cleanup.extend(kill_tree(pid,identities,worker_unreaped=False))
        need(all((out/n).stat().st_size<=131072 for n in ("worker.stdout","worker.stderr")),
             "final full stream byte limits")
        check_inputs(p)
        immutable_after=True
        result_path=out/"worker/RESULT.json"
        if result_path.is_file():
            worker=decode(read_file(result_path,262144,private=True))
        if status is not None and os.waitstatus_to_exitcode(status)==0 and worker and worker.get("passed"):
            acceptance=saved_check(p,out/"worker")
        else:
            acceptance={"passed":False,"skipped":"incomplete or failed numerical prefix; not replayed"}
    except BaseException as exc:
        error={"error":repr(exc),"traceback":traceback.format_exc()}
        if pid is not None and status is None:
            cleanup.extend(kill_tree(pid,identities,worker_unreaped=True))
            end=time.monotonic()+5
            while time.monotonic()<end:
                observed,st,ru=os.wait4(pid,os.WNOHANG)
                if observed==pid:
                    status,child_usage,finished=st,ru,time.monotonic()
                    break
                time.sleep(.05)
    # Preflight can fail before a claim/output exists; ordinary tool stdout remains the receipt.
    if not out.exists():
        print(json.dumps({"passed":False,"key":KEY,"preflight":error,
                          "child_created":pid is not None,"automatic_retry":False},sort_keys=True),flush=True)
        return 1
    try:
        if p is not None:
            check_inputs(p)
            immutable_after=True
        if acceptance is not None:
            save(out,"SAVED_FRAME_ACCEPTANCE.json",acceptance,1<<20)
        save(out,"PROCESS_TREE_OBSERVATIONS.json",
             {"samples":observations,"known_pid_start_ticks":sorted(identities),
              "sampling_interval_seconds":.05,"stored_interval_seconds":1,
              "cross_session_PPId_closure":True,"atomic_snapshot":False,
              "unseen_short_lived_processes_only_in_wait4":True},262144)
        collection=collect_existing(out,(32<<20)-(2<<20))
        save(out,"ACTUAL_FILE_MANIFEST.json",collection,1<<20)
    except BaseException as exc:
        error=error or {"collection_error":repr(exc),"traceback":traceback.format_exc()}
        collection={"complete_readback":False,"unknown_collection":True}
    cpu_self=(time.process_time_ns()-START_CPU)/1e9
    cpu_child=None if child_usage is None else child_usage.ru_utime+child_usage.ru_stime
    cpu_total=None if cpu_child is None else cpu_self+cpu_child
    wall=None if started is None or finished is None else finished-started
    passed=bool(error is None and stop_reason is None and status is not None and
                os.waitstatus_to_exitcode(status)==0 and worker and worker.get("passed") and
                acceptance and acceptance.get("passed") and immutable_after and
                collection.get("complete_readback") and cpu_total is not None and cpu_total<=30 and
                wall is not None and wall<=45 and not cleanup)
    result={"schema":"hepta.midpoint-aggregate.launch-result.v2","key":KEY,
            "protocol_sha256":protocol_sha,"passed":passed,"forks":int(pid is not None),
            "pid":pid,"raw_wait_status":status,
            "child_returncode":None if status is None else os.waitstatus_to_exitcode(status),
            "wait4_usage":None if child_usage is None else rusage_dict(child_usage),
            "parent_elapsed_CPU_seconds":cpu_self,"aggregate_CPU_seconds":cpu_total,
            "child_wall_seconds":wall,"launcher_wall_before_terminal_seconds":time.monotonic()-START_WALL,
            "worker_counters":None if worker is None else worker.get("counters"),
            "worker_pending":None if worker is None else worker.get("pending"),
            "immutable_after":immutable_after,"error":error,"stop_reason":stop_reason,
            "cleanup_actions":cleanup,"automatic_retry":False,
            "unknown_execution_prefix":status is None or
                (worker is None and pid is not None) or bool(worker and worker.get("pending") and
                    worker["pending"].get("native_may_have_started") and
                    not worker["pending"].get("returned")),
            "full_collection":collection.get("complete_readback",False),
            "resource_scope":{"CPU":"30 soft/31 hard per process; sampled parent+descendants<=30 and final parent+wait4<=30",
              "AS":"1GiB per process; no aggregate cgroup assertion",
              "FSIZE":"child4MiB per file, parent32MiB per file; worker total8MiB; entire retained output32MiB",
              "wall":"child ordinary40s alarm; parent45s child watchdog; outer55s timeout; after-only collection included in observed launcher wall",
              "linker":"zero new commands; one retained prior version/link record only"},
            "full_planner_qualified":False,"live_MCP_supported":False,"quality_admission":False,
            "production_admission":False}
    try:
        launch_pin=save(out,"LAUNCH_RESULT.json",result)
        mirror={"key":KEY,"passed":passed,"launch_result":launch_pin,
                "complete_raw_in_Library":False,"automatic_retry":False}
        if claim is not None and claim.is_dir():
            save(claim,"TERMINAL.json",mirror)
        completion={"key":KEY,"passed":passed,"launch_result":launch_pin,
                    "actual_files_manifest":None if not collection.get("complete_readback")
                         else {"bytes":(out/"ACTUAL_FILE_MANIFEST.json").stat().st_size,
                               "sha256":digest(read_file(out/"ACTUAL_FILE_MANIFEST.json",1<<20,private=True))},
                    "all_normal_child_calls_from_worker":True}
        save(out,"COMPLETION.json",completion)
        print(json.dumps(completion,sort_keys=True),flush=True)
        return 0 if passed else 1
    except BaseException as exc:
        print(json.dumps({"passed":False,"key":KEY,"terminal_write_error":repr(exc),
                          "child_returncode":result["child_returncode"],"automatic_retry":False},
                         sort_keys=True),flush=True)
        return 1


if __name__=="__main__":
    need(len(sys.argv)==4,"protocol path SHA output")
    raise SystemExit(main(*sys.argv[1:]))


"""Independent create-only parent for one bounded integer/rational child, no scientific imports."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
import zipfile

KEY = "wsp601614-old33-q56-exact-rounding-preimages-20261221-v1"


def need(ok,message):
    if not ok: raise ValueError(message)


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n").encode()


def raw_pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def read_pin(pin,private=True):
    path=Path(pin["path"])
    need(path.is_absolute() and path.resolve()==path,"absolute nonsymlink frozen path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"]
             and 0<before.st_size<=67108864,"bounded exact frozen file")
        if private:
            need(before.st_uid==os.getuid() and before.st_nlink==1
                 and stat.S_IMODE(before.st_mode)==0o600,"owned private single-link original")
        else:
            need(before.st_uid==pin["uid"] and before.st_nlink==pin["nlink"]
                 and stat.S_IMODE(before.st_mode)==pin["mode"],"actual frozen host file metadata")
        h=hashlib.sha256();chunks=[];left=before.st_size
        while left:
            block=os.read(fd,min(left,262144));need(block,"complete bounded original read")
            h.update(block);chunks.append(block);left-=len(block)
        need(not os.read(fd,1),"no appended original bytes")
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mode,before.st_mtime_ns,before.st_ctime_ns,before.st_nlink)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mode,after.st_mtime_ns,after.st_ctime_ns,after.st_nlink),
             "stable original file read")
        need(h.hexdigest()==pin["sha256"],"whole frozen SHA")
    finally:os.close(fd)
    return b"".join(chunks)


def put(path,value,cap):
    raw=encode(value) if type(value) is not bytes else value
    need(len(raw)<=cap,"parent fixed evidence cap")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        offset=0
        while offset<len(raw):
            n=os.write(fd,raw[offset:]);need(n>0,"positive parent evidence write");offset+=n
        os.fsync(fd)
    finally:os.close(fd)
    need(Path(path).read_bytes()==raw,"parent complete original readback")
    return raw_pin(raw)


def usage(value):
    return {"user_seconds":value.ru_utime,"system_seconds":value.ru_stime,"maxrss_KiB":value.ru_maxrss,
            "minor_faults":value.ru_minflt,"major_faults":value.ru_majflt,"input_blocks":value.ru_inblock,
            "output_blocks":value.ru_oublock,"voluntary_switches":value.ru_nvcsw,"involuntary_switches":value.ru_nivcsw}


def main():
    need(len(sys.argv)==3,"exact frozen parent argv")
    protocol_path,protocol_sha=sys.argv[1:]
    protocol_raw=Path(protocol_path).read_bytes()
    need(hashlib.sha256(protocol_raw).hexdigest()==protocol_sha,"exact new frozen protocol")
    p=json.loads(protocol_raw)
    need(p["scientific_key"]==KEY and p["status_at_freeze"]=="SOURCE_ONLY_ZERO_TARGET_EXECUTION","new independent key")
    need(str(Path(__file__).resolve())==p["launcher"]["path"] and read_pin(p["launcher"])==Path(__file__).read_bytes(),
         "executing exact independently frozen parent")
    need(resource.getrlimit(resource.RLIMIT_CPU)[1] in (-1,resource.RLIM_INFINITY)
         or resource.getrlimit(resource.RLIMIT_CPU)[1]>=46,"parent hard CPU permits child45/46")
    resource.setrlimit(resource.RLIMIT_CPU,(45,46))
    resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
    resource.setrlimit(resource.RLIMIT_FSIZE,(33554432,33554432))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    started=time.monotonic_ns();started_cpu=time.process_time_ns()
    claim=Path(p["claim_path"]);root=Path(p["execution_root"])
    need(claim.parent.is_dir() and claim.parent.resolve()==claim.parent and not claim.exists()
         and not root.exists(),"unconsumed durable claim and output identity")
    need(os.statvfs(root.parent).f_bavail*os.statvfs(root.parent).f_frsize>=134217728,
         "at least128MiB actual free output space")
    private={**{"source/"+k:v for k,v in p["sources"].items()},
             **{"inputs/"+k:v for k,v in p["inputs"].items()}}
    initial={name:read_pin(pin) for name,pin in private.items()}
    for pin in p["host_files"].values():read_pin(pin,private=False)
    need(sys.version==p["parent_profile"]["version"] and sys.byteorder=="little"
         and sys.maxsize.bit_length()+1==64 and list(os.uname())==p["parent_profile"]["uname"]
         and str(Path(sys.executable).resolve())==p["interpreter"]["path"],"same frozen local interpreter and host")
    claim_pin=put(claim,{"schema":"hepta.exact-preimages.claim.v1","scientific_key":KEY,
        "protocol_sha256":protocol_sha,"launcher_sha256":p["launcher"]["sha256"],"pid":os.getpid(),
        "created_unix_ns":time.time_ns(),"automatic_retry":False},16384)
    root.mkdir(mode=0o700);(root/"control").mkdir(mode=0o700);(root/"scientific").mkdir(mode=0o700)
    control=root/"control"
    argv=[p["interpreter"]["path"],"-I","-S","-B","-u",p["sources"]["run_preimages.py"]["path"],protocol_path,protocol_sha]
    stdout_path,stderr_path=control/"stdout.bin",control/"stderr.bin"
    outfd=os.open(stdout_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
    errfd=os.open(stderr_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
    pid=None;raw_status=None;ru=None;launch_error=None;stop_reason=None;fork_attempts=0;fork_returned=False
    first_wait_wall=None;child_started=None;worker_result=None;ending=False;collection_errors=[]
    def kill_owned():
        if pid is not None and raw_status is None:
            try:os.killpg(pid,signal.SIGKILL)
            except ProcessLookupError:
                try:os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:pass
    def alarm(_signum,_frame):
        raise TimeoutError("parent active80-second wall alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(80)
    try:
        put(control/"FORK_INTENT.json",{"scientific_key":KEY,"argv":argv,"maximum_child_forks":1,
             "child_cpu_limits":[45,46],"child_wall_seconds":60,"claim":claim_pin},65536)
        fork_attempts=1;child_started=time.monotonic_ns()
        pid=os.fork()
        if pid==0:
            try:
                os.setsid()
                os.dup2(outfd,1);os.dup2(errfd,2)
                os.close(outfd);os.close(errfd)
                resource.setrlimit(resource.RLIMIT_CPU,(45,46))
                resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
                resource.setrlimit(resource.RLIMIT_FSIZE,(4194304,4194304))
                resource.setrlimit(resource.RLIMIT_NPROC,(0,0))
                resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
                os.sched_setaffinity(0,set(p["expected_child_profile"]["affinity"]))
                current=os.nice(0);need(current<=15,"can establish nice15 without privilege")
                if current<15:os.nice(15-current)
                signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(60)
                env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
                     "PYTHONDONTWRITEBYTECODE":"1","PYTHONHASHSEED":"0",
                     "OMP_NUM_THREADS":"1","OPENBLAS_NUM_THREADS":"1","MKL_NUM_THREADS":"1",
                     "NUMEXPR_NUM_THREADS":"1","VECLIB_MAXIMUM_THREADS":"1"}
                os.chdir("/")
                os.execve(argv[0],argv,env)
            except BaseException as exc:
                os.write(2,("child preexec/exec failed: "+type(exc).__name__+": "+str(exc)[:2048]+"\n").encode())
                os._exit(125)
        fork_returned=True
        os.close(outfd);os.close(errfd);outfd=errfd=None
        put(control/"CHILD_STARTED.json",{"scientific_key":KEY,"pid":pid,"fork_returned":True,
            "protocol_sha256":protocol_sha,"argv":argv,"child_launches":1},65536)
        while raw_status is None:
            got,status,current_ru=os.wait4(pid,os.WNOHANG)
            if got==pid:
                raw_status=status;ru=current_ru;first_wait_wall=time.monotonic_ns()-child_started;break
            if time.monotonic_ns()-child_started>61000000000:
                stop_reason="independent parent61-second child wall boundary";kill_owned()
            if stdout_path.stat().st_size>65536 or stderr_path.stat().st_size>65536:
                stop_reason="bounded child log exceeded64KiB";kill_owned()
            if stop_reason is not None:
                got,status,current_ru=os.wait4(pid,0)
                need(got==pid,"waited only original owned child")
                raw_status=status;ru=current_ru;first_wait_wall=time.monotonic_ns()-child_started;break
            time.sleep(0.02)
    except BaseException as exc:
        launch_error={"type":type(exc).__name__,"message":str(exc)[:4096]}
        kill_owned()
        if pid is not None and raw_status is None:
            try:
                got,raw_status,ru=os.wait4(pid,0)
                need(got==pid,"one original wait4 after parent failure")
                first_wait_wall=time.monotonic_ns()-child_started
            except BaseException as wait_exc:
                collection_errors.append("original child terminal unknown: "+type(wait_exc).__name__+": "+str(wait_exc)[:1024])
    finally:
        signal.alarm(0)
        for fd in (outfd,errfd):
            if fd is not None:
                try:os.close(fd)
                except OSError:pass
    # Bounded-byte collection is separate from active child supervision; its wall is observed below.
    collection_started=time.monotonic_ns()
    scientific=[];total=0
    try:
        for path in sorted((root/"scientific").iterdir()):
            need(path.name in p["file_limits"] and path.is_file() and not path.is_symlink(),"only declared scientific files")
            s=path.stat();need(s.st_nlink==1 and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600,
                              "private actual output")
            need(s.st_size<=p["file_limits"][path.name],"actual per-file output limit")
            b=path.read_bytes();total+=len(b);need(total<=p["limits"]["worker_output_bytes"],"whole worker output limit")
            scientific.append({"path":"scientific/"+path.name,**raw_pin(b)})
        actual={r["path"][11:]:r for r in scientific}
        if "RESULT.json" in actual:
            worker_result=json.loads((root/"scientific"/"RESULT.json").read_bytes())
        if "OUTPUT_MANIFEST.json" in actual:
            manifest=json.loads((root/"scientific"/"OUTPUT_MANIFEST.json").read_bytes())
            names=[]
            for record in manifest["complete_files"]:
                name=record["path"];names.append(name)
                need(name in actual and record["bytes"]==actual[name]["bytes"]
                     and record["sha256"]==actual[name]["sha256"],"complete child manifest byte identity")
            need(len(names)==len(set(names)),"no duplicate declared complete outputs")
        for name,pin in private.items():need(read_pin(pin)==initial[name],"all original ending inputs/source bytes")
        for pin in p["host_files"].values():read_pin(pin,private=False)
        need(Path(protocol_path).read_bytes()==protocol_raw and read_pin(p["launcher"])==Path(__file__).read_bytes(),
             "parent/protocol ending original bytes")
        ending=True
    except BaseException as exc:
        collection_errors.append(type(exc).__name__+": "+str(exc)[:4096])
    required=set(p["file_limits"])
    present={r["path"][11:] for r in scientific}
    missing=sorted(required-present)
    code=None if raw_status is None else os.waitstatus_to_exitcode(raw_status)
    passed=(code==0 and launch_error is None and stop_reason is None and ending and not collection_errors
            and not missing and worker_result is not None and worker_result.get("worker_passed") is True
            and worker_result.get("entry_ending_guards_passed") is True
            and worker_result.get("compile_all_intents")==worker_result.get("compile_all_completed")==2)
    receipt={"schema":"hepta.exact-preimages.process.v1","scientific_key":KEY,"protocol_sha256":protocol_sha,
       "claim":claim_pin,"child_fork_attempts":fork_attempts,"fork_returned":fork_returned,"child_pid":pid,
       "child_raw_wait_status":raw_status,"child_exit_code":code,"child_wait4":None if ru is None else usage(ru),
       "child_elapsed_wall_ns":first_wait_wall,"launch_error":launch_error,"stop_reason":stop_reason,
       "unknown_child_terminal":raw_status is None,"ending_original_bytes_verified":ending,
       "collection_errors":collection_errors,"missing_declared_scientific_files":missing,
       "all_declared_scientific_files_present":not missing,"scientific_files":scientific,
       "scientific_actual_bytes":total,"passed_before_archive":passed,
       "worker_status":None if worker_result is None else worker_result.get("status"),
       "parent_process_cpu_ns":time.process_time_ns()-started_cpu,"parent_elapsed_wall_ns":time.monotonic_ns()-started,
       "active_child_supervision_alarm_seconds":80,"post_terminal_collection_has_only_observed_wall_not_new_hardwall_claim":True,
       "collection_elapsed_wall_ns":time.monotonic_ns()-collection_started,
       "automatic_retry":False,"scientific_native_or_model_calls_in_parent":0,
       "resource_rusage_floats_are_measurements_not_scientific_numeric_inputs":True}
    put(control/"PROCESS_RECEIPT.json",receipt,524288)
    put(control/"ACTUAL_SCIENTIFIC_MANIFEST.json",{"files":scientific,"missing":missing,"prefix_only":not passed},262144)
    archive=None;archive_error=None
    try:
        members={"PROTOCOL_FROZEN.json":protocol_raw,"launch_once.py":read_pin(p["launcher"]),
                 "CLAIM.json":claim.read_bytes(),**initial}
        for path in sorted(control.iterdir()):
            if path.is_file():
                need(path.stat().st_size<=524288,"bounded actual control original")
                members["control/"+path.name]=path.read_bytes()
        for path in sorted((root/"scientific").iterdir()):
            if path.is_file():members["scientific/"+path.name]=path.read_bytes()
        need(len(members)<=128 and sum(map(len,members.values()))<=33292288,"raw original archive capacity without compression assumption")
        listing=[{"path":name,**raw_pin(data)} for name,data in sorted(members.items())]
        members["ARCHIVE_MANIFEST.json"]=encode({"files":listing,"self_excluded":True,"original_prefix_retained_if_failed":not passed})
        archive_path=root/"OUTPUTS.zip"
        fd=os.open(archive_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,"wb") as carrier:
            with zipfile.ZipFile(carrier,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
                for name,data in sorted(members.items()):
                    zi=zipfile.ZipInfo(name,date_time=(2026,12,21,0,0,0));zi.external_attr=(0o100600<<16)
                    z.writestr(zi,data)
            carrier.flush();os.fsync(carrier.fileno())
        b=archive_path.read_bytes();need(len(b)<=33554432,"actual32MiB archive including ZIP overhead")
        with zipfile.ZipFile(archive_path) as z:
            need(z.namelist()==sorted(members),"complete actual archive namespace")
            for name,data in members.items():need(z.read(name)==data,"whole original archive readback")
        archive={"path":str(archive_path),**raw_pin(b),"members":len(members),"uncompressed_payload_bytes":sum(map(len,members.values()))}
    except BaseException as exc:
        archive_error={"type":type(exc).__name__,"message":str(exc)[:4096]}
    completion={"scientific_key":KEY,"passed":passed and archive is not None and archive_error is None,
       "process_receipt":raw_pin((control/"PROCESS_RECEIPT.json").read_bytes()),"archive":archive,"archive_error":archive_error,
       "child_exit_code":code,"unknown_child_terminal":raw_status is None,"new_scientific_child_launches":fork_attempts,
       "automatic_retry":False,"elapsed_wall_ns_total":time.monotonic_ns()-started,
       "parent_cpu_ns_total":time.process_time_ns()-started_cpu,"parent_final_rusage":usage(resource.getrusage(resource.RUSAGE_SELF))}
    put(root/"COMPLETION.json",completion,131072)
    print(json.dumps({"scientific_key":KEY,"passed":completion["passed"],"child_exit_code":code,
                      "completion":str(root/"COMPLETION.json"),"archive":archive,"automatic_retry":False}),flush=True)
    return 0 if completion["passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())

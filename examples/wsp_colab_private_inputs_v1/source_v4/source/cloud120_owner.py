# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Single-child owner for the fixed66 script inside the provider process group.

The science interval is measured from before Popen through actual wait/reap.
TERM begins at112s, KILL no later than114s, acceptance/reap boundary120s.
No new session is made. The frozen child source must not fork descendants;
the outer provider retains its independent process-group cleanup.
"""
import hashlib, json, os, resource, signal, stat, subprocess, time
from pathlib import Path

class OwnerError(Exception):
    pass

def need(ok, code):
    if not ok:
        raise OwnerError(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def emit_new(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    need(len(raw) <= 65536, "OWNER_RECEIPT_LIMIT")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as out:
            out.write(raw); out.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(d)
    finally:
        os.close(d)

def check_file(path, rec, cap):
    p = Path(path)
    need(p.is_absolute() and p.resolve() == p, "OWNER_PATH_UNSAFE")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= cap, "OWNER_FILE_UNSAFE")
        h, size = hashlib.sha256(), 0
        with os.fdopen(os.dup(fd), "rb") as f:
            while True:
                raw = f.read(1048576)
                if not raw:
                    break
                h.update(raw); size += len(raw)
        sid = lambda x: (x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(sid(a) == sid(os.fstat(fd)) == sid(p.lstat()), "OWNER_FILE_CHANGED")
        need(size == rec["bytes"] and h.hexdigest() == rec["sha256"],
             "OWNER_FILE_IDENTITY")
    finally:
        os.close(fd)

def child_limits(cpu_id):
    os.sched_setaffinity(0, {cpu_id})
    resource.setrlimit(resource.RLIMIT_AS, (1073741824,1073741824))
    resource.setrlimit(resource.RLIMIT_CPU, (60,60))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16777216,16777216))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))

def supervise(proc, started, out_files, clock=time.monotonic, sleep=time.sleep):
    """Returns actual direct-child wait/reap evidence, never a group assertion."""
    reason, reaped, term, killed = None, False, False, False
    while proc.poll() is None:
        elapsed = clock() - started
        if sum(os.fstat(f.fileno()).st_size for f in out_files) > 1048576:
            reason = "log_acceptance_limit"
            break
        if elapsed >= 112:
            reason = "owner_stop_threshold"
            break
        sleep(min(0.05, 112-elapsed))
    if proc.poll() is None:
        proc.terminate(); term = True
        try:
            proc.wait(timeout=max(0.0,min(2.0,114-(clock()-started))))
            reaped = True
        except subprocess.TimeoutExpired:
            pass
    if proc.poll() is None:
        proc.kill(); killed = True
    if not reaped:
        try:
            proc.wait(timeout=max(0.0,120-(clock()-started)))
            reaped = True
        except subprocess.TimeoutExpired:
            reason = "child_reap_unconfirmed"
    elapsed = clock() - started
    if elapsed > 120:
        reason = "owner_120s_boundary_exceeded"
    log_bytes = sum(os.fstat(f.fileno()).st_size for f in out_files)
    if log_bytes > 1048576:
        reason = "log_acceptance_limit"
    return {"child_reaped":reaped,"child_exit_code":proc.returncode,
            "child_interval_seconds":elapsed,"termination_requested":term,
            "kill_requested":killed,"reason":reason,"log_bytes":log_bytes,
            "accepted":reaped and proc.returncode==0 and elapsed<=120 and reason is None,
            "descendant_quiescence_inferred":False}

def run(config, popen=subprocess.Popen, clock=time.monotonic, sleep=time.sleep):
    """The caller provides frozen paths; exactly one launch attempt is possible."""
    required = {"request_id","argv","cwd","cpu_id","python","script",
                "owner_dir","source_seal_sha256","actual_binding_sha256"}
    need(isinstance(config,dict) and set(config)==required, "OWNER_CONFIG_SCHEMA")
    argv = config["argv"]
    need(isinstance(argv,list) and 4<=len(argv)<=64
         and all(isinstance(a,str) and "\x00" not in a for a in argv)
         and sum(len(a.encode()) for a in argv)<=32768
         and argv[1:3]==["-I","-B"], "OWNER_ARGV")
    cwd = Path(config["cwd"])
    owner = Path(config["owner_dir"])
    need(cwd.is_absolute() and cwd.resolve()==cwd and cwd.is_dir()
         and owner.is_absolute() and owner.resolve()==owner
         and owner.parent==cwd, "OWNER_PATHS")
    cpu = config["cpu_id"]
    need(type(cpu) is int and cpu in os.sched_getaffinity(0), "OWNER_CPU")
    os.sched_setaffinity(0,{cpu})
    owner.mkdir(mode=0o700,exist_ok=False)
    directory = os.open(owner.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    emit_new(owner/"CLAIM.json",{"schema":"hepta-colab-single-child-owner-v1",
        "request_id":config["request_id"],"config_sha256":sha(
            json.dumps(config,sort_keys=True,separators=(",",":")).encode()),
        "maximum_launch_attempts":1,"new_session":False})
    result = {"schema":"hepta-colab-single-child-receipt-v1",
        "request_id":config["request_id"],"launch_attempted":False,
        "child_started":False,"child_reaped":False,"child_exit_code":None,"accepted":False,
        "status":"PREPARATION_FAILED","source_seal_sha256":config["source_seal_sha256"],
        "actual_binding_sha256":config["actual_binding_sha256"],
        "scope":"one direct child; frozen child does not fork; outer provider owns group",
        "no_new_session":True,"native_count_inferred":False}
    proc = None
    files = []
    started = None
    try:
        need(argv[0]==config["python"]["path"]
             and argv[3]==config["script"]["path"], "OWNER_FIXED_ARGV_PATH")
        check_file(argv[0],config["python"],64*1024*1024)
        check_file(argv[3],config["script"],1024*1024)
        env = {k:v for k,v in os.environ.items()
               if not k.startswith(("PYTHON","DYLD_"))
               and k not in {"LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"}}
        files = [(owner/"child.stdout").open("xb",buffering=0),
                 (owner/"child.stderr").open("xb",buffering=0)]
        result["launch_attempted"] = True
        emit_new(owner/"LAUNCH_INTENT.json",{
            "argv":argv,"cwd":str(cwd),"cpu_id":cpu,
            "AS_bytes":1073741824,"CPU_seconds":60,"stop_at_seconds":112,
            "kill_at_seconds":114,"reap_acceptance_seconds":120,
            "stdin":"DEVNULL","start_new_session":False})
        started = clock()
        proc = popen(argv,cwd=str(cwd),env=env,stdin=subprocess.DEVNULL,
            stdout=files[0],stderr=files[1],close_fds=True,start_new_session=False,
            preexec_fn=lambda: child_limits(cpu))
        result.update(child_started=True,child_pid=proc.pid,
                      provider_process_group=os.getpgrp())
        outcome = supervise(proc,started,files,clock,sleep)
        result.update(outcome)
        result["status"] = ("CHILD_EXIT_ZERO_WITHIN_OWNER_BOUNDARY" if outcome["accepted"]
            else "CHILD_FAILED" if outcome["child_reaped"] else "CHILD_STOP_UNKNOWN")
    except BaseException as exc:
        result["error_type"] = type(exc).__name__
        if proc is not None:
            # Exception recovery is restricted to this still-owned Popen PID.
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=max(0.0,120-(clock()-started)))
                result["child_reaped"] = True
                result["child_exit_code"] = proc.returncode
            except BaseException:
                result["child_reaped"] = False
            result["status"] = "CHILD_FAILED" if result["child_reaped"] else "CHILD_STOP_UNKNOWN"
    finally:
        for f in files:
            f.flush(); os.fsync(f.fileno()); f.close()
    result.setdefault("child_interval_seconds", None if started is None else clock()-started)
    result["owner_post_log_fsync_seconds"] = None if started is None else clock()-started
    if result["child_interval_seconds"] is not None and result["child_interval_seconds"]>120:
        result["status"] = "OWNER_BOUNDARY_EXCEEDED"
        result["accepted"] = False
    result["original_logs"] = []
    for name in ("child.stdout","child.stderr"):
        p = owner/name
        if p.exists() and (result["child_reaped"] or not result["child_started"]):
            raw = p.read_bytes()
            result["original_logs"].append({"path":name,"bytes":len(raw),"sha256":sha(raw)})
        elif p.exists():
            result["original_logs"].append({"path":name,"final_bytes_unconfirmed":True})
    result["logs_final"] = result["child_reaped"] or not result["child_started"]
    result["receipt_durability_by_120s_claimed"] = False
    emit_new(owner/"OWNER_RECEIPT.json",result)
    return result


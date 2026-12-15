# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One direct child, one exclusive attempt, bounded kill/reap, no automatic retry."""
import argparse
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
from axis1_io import MiB,need,parse,canonical,identity,checked_read,write_new,new_directory,read_current

def process_identity(pid):
    raw = Path(f"/proc/{pid}/stat").read_text()
    fields = raw[raw.rfind(")")+2:].split()
    return {"pid":pid,"start_ticks":int(fields[19]),
            "pid_namespace":os.readlink(f"/proc/{pid}/ns/pid")}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--publication-commit",required=True)
    args=p.parse_args()
    need(len(args.publication_commit)==40 and all(c in "0123456789abcdef" for c in args.publication_commit),
         "exact external root publication identity")
    source=Path(__file__).resolve().parent
    seal_raw=(source/"SOURCE_SEAL.json").read_bytes()
    seal=parse(seal_raw)
    for name,pin in seal["files"].items():
        checked_read(source/name,pin,1024*1024)
    binding_raw=(source/"INPUT_BINDING.json").read_bytes()
    binding=parse(binding_raw)
    need(source==Path(binding["root"])/"source_v1","fixed owner source path")
    checked_read(binding["python"]["path"],binding["python"],32*MiB)
    need(os.path.realpath(sys.executable)==binding["python"]["path"]
         and list(sys.version_info[:3])==[3,12,16],"exact existing qualified Python")
    os.sched_setaffinity(0,{0})
    need(sorted(os.sched_getaffinity(0))==[0],"single fixed CPU")
    resource.setrlimit(resource.RLIMIT_AS,(512*MiB,512*MiB))
    resource.setrlimit(resource.RLIMIT_CPU,(35,35))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*MiB,32*MiB))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    attempt=Path(binding["root"])/"attempt_v1"
    new_directory(attempt)
    started=time.monotonic()
    proc=None
    launch_attempted=child_started=reaped=timed_out=False
    error=None
    audit_result=None
    def alarm(_sig,_frame):
        raise TimeoutError("80-second owner alarm")
    signal.signal(signal.SIGALRM,alarm)
    signal.setitimer(signal.ITIMER_REAL,80)
    intent={"schema":"axis1-native-one-child-owner-intent-v1",
        "owner":process_identity(os.getpid()),"source_seal":identity(seal_raw),
        "binding":identity(binding_raw),"publication_commit":args.publication_commit,
        "child_limit":1,"retry":False,"child_wall_guard_seconds":60,
        "parent_wait_seconds":65,"kill_reap_seconds":5,
        "CPU_seconds_child":30,"AS_bytes_each":512*MiB,
        "native_caps":{"controller":11,"patch":2},
        "original_parent_may_not_be_written":True}
    write_new(attempt/"OWNER_INTENT.json",canonical(intent))
    try:
        command=[sys.executable,"-I","-B","-c",
            "import sys;sys.path.insert(0,sys.argv[1]);sys.argv=['run_transaction','--publication-commit',sys.argv[2]];from run_transaction import main;main()",
            str(source),args.publication_commit]
        with (attempt/"child.stdout").open("xb") as stdout, (attempt/"child.stderr").open("xb") as stderr:
            write_new(attempt/"CHILD_LAUNCH_INTENT.json",canonical({"command":command,"attempt_upper_bound":1}))
            launch_attempted=True
            proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                cwd=str(attempt),env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
                close_fds=True)
            child_started=True
            write_new(attempt/"CHILD_STARTED.json",canonical(process_identity(proc.pid)))
            try:
                proc.wait(timeout=65)
                reaped=True
            except subprocess.TimeoutExpired:
                timed_out=True
                proc.kill()
                proc.wait(timeout=5)
                reaped=True
            stdout.flush();os.fsync(stdout.fileno())
            stderr.flush();os.fsync(stderr.fileno())
        need(not timed_out and proc.returncode==0,"single native child must exit0 inside bound")
        from axis1_terminal_audit import audit
        audit_result=audit(attempt/"evidence",binding)
        write_new(attempt/"TERMINAL_AUDIT.json",canonical(audit_result))

    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)[:2048]}
    finally:
        if proc is not None and not reaped:
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)
                reaped=True
            except BaseException as exc:
                error={"type":type(exc).__name__,"message":str(exc)[:2048],
                       "reason":"owned direct child cleanup was not confirmed"}
        status="SUCCEEDED_AND_REAPED" if error is None and audit_result is not None and reaped else "FAILED_RETAIN_ALL_NO_RETRY"
        record={"schema":"axis1-native-single-owner-result-v1","status":status,
            "publication_commit":args.publication_commit,"source_seal":identity(seal_raw),
            "binding":identity(binding_raw),"launch_attempted":launch_attempted,
            "child_started":child_started,"child_pid":proc.pid if proc else None,
            "exit_code":proc.returncode if proc else None,"reaped":reaped,"timed_out":timed_out,
            "error":error,"terminal_audit":identity(canonical(audit_result)) if audit_result else None,
            "owner_elapsed_seconds":time.monotonic()-started,
            "child_count_upper_bound":int(launch_attempted),
            "scope":"only one direct owned child; not all-host quiescence",
            "retry_permitted":False,"production_adoption":False,
            "no_new_model_DP_riskDP_training_solver_build_calls":True}
        for stream in ("stdout","stderr"):
            path=attempt/("child."+stream)
            if path.exists():
                raw=read_current(path,32*MiB)
                need(len(raw)<=32*MiB,"bounded original child log")
                record["child_"+stream]=identity(raw)
        write_new(attempt/"OWNER_RESULT.json",canonical(record))
        signal.setitimer(signal.ITIMER_REAL,0)
        print(canonical(record).decode(),flush=True)
    if record["status"]!="SUCCEEDED_AND_REAPED":
        raise SystemExit(2)

if __name__=="__main__":
    main()

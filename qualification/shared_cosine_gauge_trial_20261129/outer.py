"""Single owned trial process group; retain full child rusage and bounded failure evidence."""
import argparse
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
from bindings import HERE, active, protocol
from contract import read, save, sha, sync_directory


def run(args):
    p = protocol()
    active(p)
    args.external_summary.mkdir(mode=0o700, parents=False, exist_ok=False)
    sync_directory(args.external_summary.parent)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu, wall = time.process_time(), time.monotonic()
    status = dict(completed=False, returncode=None, timeout=False, spawned=False,
                  kill_sent=False, waited=False, automatic_retry=False)
    command = [sys.executable, "-B", str(HERE/"run.py"),
        "--worker", str(args.worker), "--worker-sha256", args.worker_sha256,
        "--worker-source-reference", p["worker_source_reference"],
        "--execution-source-commit", args.execution_source_commit,
        "--output", str(args.output)]
    limits = p["outer_process"]
    process = None
    def bounds():
        resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_soft"], limits["cpu_hard"]))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_size_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    try:
        save(args.external_summary/"OUTER_INTENT.json", dict(
            protocol_sha256=sha(read(HERE/"PROTOCOL.json")), limits=limits,
            worker_sha256=args.worker_sha256, execution_source_commit=args.execution_source_commit,
            exact_one_trial_attempt=True, repeated_execution=False))
        env = dict(os.environ)
        for name in p["single_thread_env"]:
            env[name] = "1"
        with (args.external_summary/"trial.stdout").open("xb") as out, \
                (args.external_summary/"trial.stderr").open("xb") as err:
            process = subprocess.Popen(command, stdout=out, stderr=err, env=env,
                start_new_session=True, preexec_fn=bounds)
            status["spawned"] = True
            deadline = time.monotonic()+limits["wall"]
            while True:
                # WNOWAIT keeps the owned leader's PID reserved until group cleanup.
                observed = os.waitid(os.P_PID, process.pid,
                    os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if observed is not None:
                    status["leader_exit_observed_without_reaping"] = True
                    break
                if time.monotonic() >= deadline:
                    status["timeout"] = True
                    break
                time.sleep(.025)
            # These fixed children inherit this dedicated group and create no sessions.
            # Kill any surviving members before reaping the still-reserved leader PID.
            try:
                os.killpg(process.pid, signal.SIGKILL)
                status["kill_sent"] = True
            except ProcessLookupError:
                status["owned_group_already_absent"] = True
            status["returncode"] = process.wait(timeout=limits["cleanup_wall"])
            status["waited"] = True
            status["completed"] = status["returncode"] == 0 and not status["timeout"]
    except Exception as error:
        status.update(error_type=type(error).__name__, error_sha256=sha(str(error).encode()))
        if process is not None and not status["waited"]:
            try:
                # ECHILD is an unresolved ownership boundary; never signal a possibly reused PID.
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    status["kill_sent"] = True
                except ProcessLookupError:
                    status["owned_group_already_absent"] = True
                status["returncode"] = process.wait(timeout=limits["cleanup_wall"])
                status["waited"] = True
            except Exception as cleanup:
                status["cleanup_error_type"] = type(cleanup).__name__
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        status.update(child_user_cpu_seconds=after.ru_utime-before.ru_utime,
            child_system_cpu_seconds=after.ru_stime-before.ru_stime,
            waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            child_maxrss_kib=after.ru_maxrss, wall_seconds=time.monotonic()-wall,
            wrapper_cpu_seconds=time.process_time()-cpu,
            wrapper_process_cpu_seconds=time.process_time(),
            leader_waited_rusage_recorded=status["waited"],
            all_descendant_cpu_complete="UNVERIFIED",
            descendant_rusage_scope="Leader and descendants actually waited by it; orphaned grandchildren are not measured.",
            completed_driver_child_receipts_required=status["completed"],
            timeout_cost_policy="Unwaited descendant consumption is UNKNOWN; retain every started claim and charged bound.",
            production_promotion=False)
        for suffix in ("stdout", "stderr"):
            path = args.external_summary/("trial."+suffix)
            if path.is_file():
                status[suffix+"_bytes"] = path.stat().st_size
                if path.stat().st_size <= limits["file_size_bytes"]:
                    status[suffix+"_sha256"] = sha(read(path, limits["file_size_bytes"]))
        save(args.external_summary/"OUTER_RESULT.json", status)
        print("GAUGE_EXTERNAL_RESULT="+json.dumps(status, sort_keys=True, allow_nan=False), flush=True)
    return status["completed"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("worker", "output", "external-summary"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--worker-sha256", required=True)
    parser.add_argument("--execution-source-commit", required=True)
    raise SystemExit(0 if run(parser.parse_args()) else 1)

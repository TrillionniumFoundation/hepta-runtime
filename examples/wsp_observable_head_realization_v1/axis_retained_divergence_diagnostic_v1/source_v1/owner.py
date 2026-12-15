"""One direct child, bounded wait/kill/reap; never retries a diagnostic."""
from pathlib import Path
import argparse, json, os, subprocess, sys, time, traceback
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run_once import need, read, parse, identity, canonical, syncdir, bind_sources

def save(path, obj):
    b = canonical(obj) + b"\n"
    need(len(b) <= 1024 * 1024, "owner receipt cap")
    with path.open("xb") as f:
        f.write(b); f.flush(); os.fsync(f.fileno())
    syncdir(path.parent)
    return identity(b)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--request", required=True)
    ap.add_argument("--request-bytes", required=True, type=int)
    ap.add_argument("--request-sha256", required=True)
    a = ap.parse_args()
    pin = {"bytes": a.request_bytes, "sha256": a.request_sha256}
    r = parse(read(a.request, pin, 1024 * 1024))
    need(r["schema"] == "retained-axis-divergence-request-v1"
         and r["python"]["path"] == sys.executable, "fixed owned interpreter")
    bind_sources(HERE, r)
    os.umask(0o077)
    need({0} <= os.sched_getaffinity(0), "CPU0 available")
    os.sched_setaffinity(0, {0})
    attempt = Path(r["attempt_directory"])
    attempt.mkdir(mode=0o700, exist_ok=False, parents=False)
    syncdir(attempt.parent)
    start = time.monotonic()
    argv = [r["python"]["path"], "-I", "-B", str(HERE / "run_once.py"),
            "--request", a.request, "--request-bytes", str(a.request_bytes),
            "--request-sha256", a.request_sha256]
    save(attempt / "CLAIM.json", {"request": pin, "pid": os.getpid(), "argv": argv,
         "affinity": sorted(os.sched_getaffinity(0)), "child_dispatch_limit": 1,
         "no_retry": True, "science_state_at_claim": "NOT_STARTED"})
    child = None
    reaped = False
    killed = False
    outcome = {"status": "CHILD_NOT_STARTED", "request": pin,
               "child_evidence_directory": r["evidence_directory"], "retry_authorized": False}
    try:
        with (attempt / "stdout.log").open("xb") as out, (attempt / "stderr.log").open("xb") as err:
            child = subprocess.Popen(argv, cwd=str(HERE), stdin=subprocess.DEVNULL,
                                     stdout=out, stderr=err, env=dict(os.environ),
                                     start_new_session=False)
            save(attempt / "CHILD_STARTED.json", {"request": pin, "pid": child.pid, "argv": argv,
                 "child_dispatches": 1, "inherits_provider_process_group": True})
            try:
                code = child.wait(timeout=26)
                reaped = True
            except subprocess.TimeoutExpired:
                killed = True
                child.kill()
                try:
                    code = child.wait(timeout=2)
                    reaped = True
                except subprocess.TimeoutExpired:
                    code = None
            outcome.update(exit_code=code, child_pid=child.pid)
            if killed:
                outcome["status"] = "CHILD_TIMEOUT_REAPED" if reaped else "CHILD_TIMEOUT_UNREAPED_UNKNOWN"
            elif code == 0:
                p = Path(r["evidence_directory"]) / "COMPLETE.json"
                b = p.read_bytes()
                need(len(b) <= 65536, "bounded final marker")
                complete = parse(b)
                need(complete["status"] == "COMPLETE_RETAINED_AXIS_DIVERGENCE_DIAGNOSIS",
                     "exact completed diagnosis marker")
                outcome.update(status="CHILD_SUCCEEDED", complete=identity(b),
                               results=complete["results"], manifest=complete["manifest"])
            else:
                outcome["status"] = "CHILD_FAILED"
    except BaseException as exc:
        outcome.update(status="OWNER_ERROR_OR_UNKNOWN", error=type(exc).__name__,
                       message=str(exc), traceback=traceback.format_exc())
        if child is not None and child.poll() is None:
            killed = True
            child.kill()
            try:
                outcome["exit_code"] = child.wait(timeout=2)
                reaped = True
            except subprocess.TimeoutExpired:
                pass
        elif child is not None:
            outcome["exit_code"] = child.returncode
            reaped = True
    finally:
        outcome.update(child_dispatches=int(child is not None), reaped=reaped,
                       kill_sent=killed, wall_seconds=time.monotonic() - start)
        save(attempt / "OWNER_RESULT.json", outcome)
        print(json.dumps(outcome, sort_keys=True), flush=True)
    raise SystemExit(0 if outcome["status"] == "CHILD_SUCCEEDED" else 1)

if __name__ == "__main__":
    main()

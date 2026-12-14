"""One bounded image-recovery child; execution requires the separately pinned request."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

def sha(x): return hashlib.sha256(x).hexdigest()
def write(path, value):
    with path.open("x") as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False); f.write("\n")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--request", type=Path, required=True)
    ap.add_argument("--request-sha256", required=True)
    args = ap.parse_args()
    raw = args.request.read_bytes()
    if sha(raw) != args.request_sha256: raise ValueError("request identity")
    r = json.loads(raw)
    if r["schema"] != "wsp18-recovery-single-child-request-v1": raise ValueError("request schema")
    started = time.monotonic()
    deadline = started + 180
    output = Path(r["transport_output"])
    os.umask(0o077); output.mkdir(parents=False, exist_ok=False)
    write(output / "CLAIM.json", {"key": r["key"], "request_sha256": sha(raw), "pid": os.getpid(), "no_retry": True})
    write(output / "REQUEST.json", r)
    child = None; rc = None; timed_out = False; error = None; launched = False
    try:
        for path, pin in r["files"].items():
            p = Path(path)
            if p.is_symlink() or not p.is_file() or p.stat().st_size != pin["bytes"]:
                raise ValueError("regular bound input: " + path)
            if sha(p.read_bytes()) != pin["sha256"]: raise ValueError("bound input SHA: " + path)
        if sha(Path(__file__).read_bytes()) != r["outer_sha256"]: raise ValueError("outer identity")
        cpu = min(os.sched_getaffinity(0))
        def limits():
            os.sched_setaffinity(0, {cpu})
            resource.setrlimit(resource.RLIMIT_AS, (1073741824, 1073741824))
            resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        env = os.environ.copy()
        env.pop("PYTHONPATH", None); env.pop("PYTHONHOME", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        write(output / "BEFORE_CHILD.json", {"launch_attempted_upper_bound": 1, "cpu": cpu,
              "RLIMIT_AS": 1073741824, "RLIMIT_CPU": 120, "wall_deadline_seconds": 180})
        with (output / "stdout.log").open("xb") as out, (output / "stderr.log").open("xb") as err:
            launched = True
            child = subprocess.Popen(r["command"], cwd=r["cwd"], env=env, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, preexec_fn=limits, start_new_session=True)
            write(output / "CHILD_STARTED.json", {"pid": child.pid, "request_sha256": sha(raw)})
            try:
                rc = child.wait(timeout=max(0, deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(child.pid, signal.SIGKILL)
                rc = child.wait(timeout=10)
    except BaseException as e:
        error = {"type": type(e).__name__, "message": str(e)[:4096]}
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            rc = child.wait(timeout=10)
    finally:
        write(output / "RECEIPT.json", {"schema": "wsp18-recovery-outer-receipt-v1",
            "request_sha256": sha(raw), "launch_attempted": launched,
            "child_pid": None if child is None else child.pid, "returncode": rc,
            "timed_out": timed_out, "error": error, "elapsed_seconds": time.monotonic()-started,
            "native_calls": 0, "controller_builds": 0, "no_retry": True})
    if error is not None or timed_out or rc != 0: raise SystemExit(1)

if __name__ == "__main__": main()

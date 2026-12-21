"""Unique process controller; retain stdout, stderr, exit, CPU, wall and RSS."""
import argparse
import os
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path
from screen_io import need, pin, save

HERE = Path(__file__).resolve().parents[1]


def limits():
    # Leave one CPU second for the tiny controller; report aggregate separately.
    resource.setrlimit(resource.RLIMIT_CPU, (119, 120))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--review", required=True)
    args = parser.parse_args()
    control = HERE / "run_v1.control"
    need(not (HERE / "run_v1").exists(), "no existing scientific run")
    control.mkdir(exist_ok=False)
    cpu, wall = time.process_time(), time.monotonic()
    env = dict(os.environ)
    env.update({k: "1" for k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS",
                                "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")})
    env["PYTHONHASHSEED"] = "0"
    command = [sys.executable, str(HERE / "source/screen.py"), "--review", args.review]
    save(control / "STARTED.json", {"command": command, "CPU_limit_seconds": 120,
                                   "wall_limit_seconds": 180, "child_CPU_soft_hard": [119, 120],
                                   "automatic_retry": False})
    timed_out = False
    with (control / "stdout.txt").open("xb") as stdout, (control / "stderr.txt").open("xb") as stderr:
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr, env=env,
                                   start_new_session=True, preexec_fn=limits)
        save(control / "PROCESS.json", {"pid": process.pid, "command": command})
        while True:
            child, status, usage = os.wait4(process.pid, os.WNOHANG)
            if child:
                break
            if time.monotonic() - wall >= 180 and not timed_out:
                os.killpg(process.pid, signal.SIGKILL)
                timed_out = True
            time.sleep(0.05)
        code = os.waitstatus_to_exitcode(status)
        process.returncode = code
    elapsed = time.monotonic() - wall
    own_cpu = time.process_time() - cpu
    child_cpu = usage.ru_utime + usage.ru_stime
    result = {"returncode": code, "wall_timeout": timed_out,
              "CPU_seconds": own_cpu + child_cpu, "controller_CPU_seconds": own_cpu,
              "child_CPU_seconds": child_cpu, "wall_seconds": elapsed,
              "peak_RSS_KiB": max(usage.ru_maxrss, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
              "budget_pass": own_cpu + child_cpu <= 120 and elapsed <= 180,
              "stdout": pin((control / "stdout.txt").read_bytes()),
              "stderr": pin((control / "stderr.txt").read_bytes()),
              "all_partial_output_retained": True, "automatic_retry": False}
    save(control / "PROCESS_RESULT.json", result)
    print(result)
    return 0 if code == 0 and result["budget_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())

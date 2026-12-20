"""Create-only single-worker envelope; zero compiler/linker/other scientific children."""
from pathlib import Path
import ctypes
import json
import os
import resource
import signal
import subprocess
import sys
import time
import traceback
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "source"))
from io_support import canonical, need, parse, sha, stable_read, write_new
from data_binding import read_pin
KEY = "wsp601614-hia-common-actual50-20261220-v1"
LIMITS = {"CPU": [5, 6], "AS": [268435456, 268435456], "FSIZE": [4194304, 4194304],
          "NOFILE": [64, 64], "CORE": [0, 0]}


def save(path, value):
    raw = canonical(value) + b"\n"
    need(len(raw) < 4 << 20, "bounded result")
    write_new(path, raw)


def apply_limits():
    for name, kind in (("CPU", resource.RLIMIT_CPU), ("AS", resource.RLIMIT_AS), ("FSIZE", resource.RLIMIT_FSIZE),
                       ("NOFILE", resource.RLIMIT_NOFILE), ("CORE", resource.RLIMIT_CORE)):
        resource.setrlimit(kind, tuple(LIMITS[name]))
    os.sched_setaffinity(0, {8})
    current = os.getpriority(os.PRIO_PROCESS, 0)
    need(current <= 15, "do not raise priority")
    if current < 15:
        os.nice(15 - current)


def verify(p, raw):
    need(p["schema"] == "hepta.hia.actual50-common-interval-protocol.v1" and p["execution_key"] == KEY, "fixed key")
    need(str(ROOT) == p["preparation_root"] and p["protocol_path"] == str(ROOT / "PROTOCOL_FROZEN.json"), "fixed root")
    need(p["worker_limits"] == LIMITS and p["launcher_limits"] == LIMITS, "reviewed resource limits")
    need(p["worker_wall_seconds"] == 15 and p["outer_wall_seconds"] == 20, "reviewed wall limits")
    need(p["maximum_workers"] == p["maximum_native_calls"] == p["maximum_F32_only_reference_calls"] == 1,
         "one worker/reference/target budget")
    need(p["automatic_retry"] is False and p["new_compilation"] is False, "no retries/compilation")
    need(str(Path(sys.executable).resolve()) == p["host_files"]["python"]["path"], "pinned interpreter")
    need(sys.flags.isolated == sys.flags.no_site == 1, "isolated no-site launcher")
    need(stable_read(p["protocol_path"], 65536) == raw, "protocol unchanged")
    for group in ("inputs", "source_files", "artifacts", "fixtures", "host_files"):
        for item in p[group].values():
            read_pin(item)


def main():
    os.umask(0o077)
    started = time.monotonic()
    need(len(sys.argv) == 3, "protocol and SHA")
    raw = stable_read(sys.argv[1], 65536)
    need(sha(raw) == sys.argv[2], "approved protocol digest")
    p = parse(raw)
    apply_limits()
    verify(p, raw)
    out = Path(p["execution_root"])
    need(out.is_absolute() and out.parent.resolve() == out.parent, "canonical run parent")
    out.mkdir(mode=0o700, exist_ok=False)
    worker_out = out / "worker"
    worker_out.mkdir(mode=0o700)
    save(out / "CLAIM.json", {"execution_key": KEY, "protocol_sha256": sha(raw), "maximum_workers": 1,
         "maximum_target_calls": 1, "maximum_F32_only_reference_calls": 1, "automatic_retry": False,
         "native_dispatch_has_not_yet_occurred": True, "original_24case_run_untouched": True})
    parent_pid = os.getpid()
    libc = ctypes.CDLL(None)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int

    def child_setup():
        # Standard libc process control is counted separately from target/fenv.
        apply_limits()
        if prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent_pid:
            os._exit(126)

    command = [p["host_files"]["python"]["path"], "-I", "-S",
               p["source_files"]["qualify_actual50.py"]["path"], p["protocol_path"], sha(raw)]
    env = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "TZ": "UTC"}
    save(out / "BEFORE_WORKER.json", {"argv": command, "environment": env, "worker_limits": LIMITS,
         "process_global_handle_acquisitions_launcher": 1, "parent_death_guard_prctl_cap": 1,
         "dispatch_scope": "intent only; a successful Popen return establishes preexec guard completion"})
    process = None
    status = usage = None
    failure = None
    timed_out = False
    child_start = time.monotonic()
    try:
        with (out / "stdout.log").open("xb") as stdout, (out / "stderr.log").open("xb") as stderr:
            process = subprocess.Popen(command, cwd=worker_out, env=env, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, close_fds=True,
                                       start_new_session=True, preexec_fn=child_setup)
            save(out / "WORKER_STARTED.json", {"pid": process.pid, "parent_pid": parent_pid,
                 "parent_death_guard_prctl_returned_successfully": True, "guard_calls": 1})
            while True:
                pid, got_status, got_usage = os.wait4(process.pid, os.WNOHANG)
                if pid:
                    status, usage = got_status, got_usage
                    break
                if time.monotonic() - child_start >= 15:
                    timed_out = True
                    os.killpg(process.pid, signal.SIGKILL)
                    _, status, usage = os.wait4(process.pid, 0)
                    break
                time.sleep(0.05)
            process.returncode = os.waitstatus_to_exitcode(status)
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)}
        traceback.print_exc()
        if process is not None and status is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                _, status, usage = os.wait4(process.pid, 0)
                process.returncode = os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                pass
    child_wall = time.monotonic() - child_start
    unchanged = False
    try:
        verify(p, raw)
        unchanged = True
    except BaseException as exc:
        failure = failure or {"type": type(exc).__name__, "message": str(exc)}
    worker = None
    if (worker_out / "RESULT.json").is_file():
        try:
            worker = parse(stable_read(worker_out / "RESULT.json", 4 << 20))
        except BaseException as exc:
            failure = failure or {"type": type(exc).__name__, "message": str(exc)}
    files = []
    for path in sorted(out.rglob("*")):
        if path.is_file():
            item = stable_read(path, 4 << 20)
            files.append({"path": str(path.relative_to(out)), "bytes": len(item), "sha256": sha(item)})
    need(sum(x["bytes"] for x in files) < 1 << 20, "one MiB complete output cap")
    child_cpu = None if usage is None else usage.ru_utime + usage.ru_stime
    own = resource.getrusage(resource.RUSAGE_SELF)
    own_cpu = own.ru_utime + own.ru_stime
    passed = bool(process is not None and status is not None and process.returncode == 0 and not timed_out
                  and failure is None and unchanged and worker and worker.get("passed") is True
                  and worker["counts"]["target_calls_returned"] == 1
                  and worker["counts"]["F32_only_reference_returns"] == 1
                  and child_cpu is not None and child_cpu <= 5 and own_cpu <= 5)
    result = {"schema": "hepta.hia.actual50-common-interval-launch-result.v1", "execution_key": KEY,
              "protocol_sha256": sha(raw), "passed": passed, "failure": failure, "timed_out": timed_out,
              "worker_popen_returned": process is not None, "worker_wait4_terminal_observed": status is not None,
              "worker_returncode": None if process is None else process.returncode,
              "raw_wait_status": status, "wait4_CPU_seconds": child_cpu,
              "wait4_maxrss_KiB": None if usage is None else usage.ru_maxrss,
              "worker_wall_seconds": child_wall, "launcher_own_CPU_seconds": own_cpu,
              "launcher_own_maxrss_KiB": own.ru_maxrss, "launcher_wall_seconds": time.monotonic() - started,
              "resource_scope": "separate worker/launcher process maxima; no cgroup aggregate peak claimed",
              "inputs_unchanged_after_terminal": unchanged, "worker_counts": None if worker is None else worker["counts"],
              "process_global_handle_acquisitions_launcher": 1,
              "parent_death_guard_calls_completed": 1 if process is not None else None,
              "outputs": files, "automatic_retry": False, "NDU_quality_admission": False,
              "production_admission": False, "unknown_rule": "same-key read-only reconciliation only"}
    save(out / "LAUNCH_RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if passed else 2


if __name__ == "__main__":
    sys.exit(main())

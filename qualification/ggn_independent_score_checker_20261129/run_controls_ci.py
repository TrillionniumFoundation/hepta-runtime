#!/usr/bin/env python3
"""One source-bound eight-control child; no packet, labels, model or Cargo."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import time

FILES = json.loads("{\"check_scores.py\":{\"repository_full_name\":\"TrillionniumFoundation/hepta-private-ci\",\"blob\":\"f2745fa1ea8ea8181af7d138125542299d98c4d8\",\"bytes\":43569,\"sha256\":\"06eb2cfd88850ffd3b649e21d09d393c3268fdc97eb7584dac062da3a9637a03\"},\"pure_controls.py\":{\"repository_full_name\":\"TrillionniumFoundation/hepta-private-ci\",\"blob\":\"c1efa8ff3f6e4a05efa3b9c2ec76bea0ab6260ca\",\"bytes\":11530,\"sha256\":\"dc255535123c4665acec63b174a804a8b834879377cf50a4a4c7d401c32b2b7a\"},\"PROTOCOL_V1.json\":{\"repository_full_name\":\"TrillionniumFoundation/hepta-private-ci\",\"blob\":\"68c802aa35d7df8432189ac21dbf189ef10ca991\",\"bytes\":13272,\"sha256\":\"8f343c4ec6fca1a6a3a750731d86dc3afab7d6fbba628302f94d1d4a86a8dfd9\"},\"RUNTIME_PEER_REVIEW_V1.json\":{\"bytes\":3543,\"sha256\":\"3977c799fb19120a0a3e48a7964f9485d10698cb98794a284fc8fe43a41ee8bc\",\"blob\":\"2d29fb7e0b9e66547ebf54cbf9e09ba802223a27\"}}")
BRANCH = "refs/heads/research/ggn-independent-score-checker-20261129-cd3d"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
SOURCE_DIRECTORY = "qualification/ggn_independent_score_checker_20261129"
BASE_SOURCE_COMMIT = "146fabf750bdd3594a3d632dfea4eaae98408485"
LIMITS = {"control_wall_seconds": 10, "child_cpu_seconds": 5, "child_as_bytes": 134217728,
          "parent_cpu_seconds": 10, "parent_as_bytes": 268435456,
          "log_bytes_each": 65536, "cleanup_seconds_after_failure": 2}
BEGAN = time.monotonic()
ACTIVE = None

def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def ident(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_nlink, st.st_mtime_ns, st.st_ctime_ns)

def raw_file(path, maximum, expected=None):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical input path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size <= maximum, "bounded single-link file")
        pieces, count = [], 0
        while True:
            value = os.read(fd, 262144)
            if not value:
                break
            count += len(value)
            require(count <= maximum, "input grew over bound")
            pieces.append(value)
        after = os.fstat(fd)
        require(ident(before) == ident(after)
                and ident(after) == ident(os.stat(path, follow_symlinks=False))
                and count == before.st_size, "stable complete input")
        raw = b"".join(pieces)
    finally:
        os.close(fd)
    pin = {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}
    if expected is not None:
        require(pin["bytes"] == expected["bytes"] and pin["sha256"] == expected["sha256"], "frozen source differs")
    return raw, pin

def write_new(root, name, raw):
    path = root / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        data = memoryview(raw)
        while data:
            count = os.write(fd, data)
            require(count > 0, "complete new evidence write")
            data = data[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    got, pin = raw_file(path, max(len(raw), 1))
    require(got == raw, "complete new evidence readback")
    return pin

def record(root, name, value):
    return write_new(root, name, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())

def ordinary_python():
    path = Path(sys.executable).resolve(strict=True)
    _, pin = raw_file(path, 134217728)
    mode = path.stat().st_mode
    require(not mode & 0o6000, "set-ID interpreter denied")
    try:
        capability = os.getxattr(path, "security.capability")
    except OSError as error:
        require(error.errno == errno.ENODATA, "interpreter capability state unknown")
        capability = b""
    require(not capability, "capability interpreter denied")
    pin["python_version"] = sys.version
    pin["set_id"] = False
    pin["security_capability"] = "ENODATA_OR_EMPTY"
    return pin

def admission(args):
    require(sys.platform == "linux", "Linux source-control worker")
    env = os.environ
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == REPOSITORY
            and env.get("GITHUB_EVENT_NAME") == "push" and env.get("GITHUB_REF") == BRANCH
            and env.get("GITHUB_RUN_ATTEMPT") == "1", "single first-created-push CI admission")
    commit = env.get("GITHUB_SHA", "")
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "CI source SHA")
    require(re.fullmatch(r"[1-9][0-9]*", env.get("GITHUB_RUN_ID", "")), "CI run id")
    checkout = Path(args.checkout_root).resolve(strict=True)
    require(checkout == Path(env["GITHUB_WORKSPACE"]).resolve(strict=True), "exact checked out workspace")
    head, head_pin = raw_file(checkout / ".git" / "HEAD", 128)
    require(head == (commit + "\n").encode(), "exact detached checkout HEAD")
    event_raw, event_pin = raw_file(Path(env["GITHUB_EVENT_PATH"]).resolve(strict=True), 1048576)
    event = json.loads(event_raw)
    require(event["created"] is True and event["before"] == "0" * 40
            and event["after"] == commit and event["ref"] == BRANCH
            and event["repository"]["full_name"] == REPOSITORY, "original first push event identity")
    source_root = Path(__file__).resolve(strict=True).parent
    require(source_root == checkout / SOURCE_DIRECTORY, "fixed source directory")
    own, own_pin = raw_file(Path(__file__).resolve(strict=True), 65536)
    require(digest(own) == args.self_sha256, "externally frozen supervisor SHA")
    pins = []
    for name, expected in FILES.items():
        _, pin = raw_file(source_root / name, 65536, expected)
        pins.append(pin)
    python = ordinary_python()
    output = Path(args.output)
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and output.parent == Path(env["RUNNER_TEMP"]).resolve(strict=True), "private runner-temp output parent")
    require(not output.exists() and not output.is_symlink(), "fresh evidence directory")
    output.mkdir(mode=0o700)
    receipt = {"schema": "hepta.ggn-score-checker.pure-ci-admission.v1",
        "repository": REPOSITORY, "source_commit": commit, "source_branch": BRANCH,
        "base_source_commit": BASE_SOURCE_COMMIT, "github_run_id": env["GITHUB_RUN_ID"],
        "github_run_attempt": 1, "checkout_head": head_pin, "push_event": event_pin,
        "supervisor": own_pin, "sources": pins, "python": python,
        "max_control_children": 1, "new_controls": 8, "old_controls": 0,
        "model_calls": 0, "actual_packet_reads": 0, "limits": LIMITS}
    record(output, "ADMISSION.json", receipt)
    return output, source_root, python, receipt

def child_limits(owner):
    require(os.getppid() == owner, "expected owner before parent-death setup")
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == owner,
            "parent-death signal and PID race check")
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS["child_cpu_seconds"], LIMITS["child_cpu_seconds"]))
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS["child_as_bytes"], LIMITS["child_as_bytes"]))
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMITS["log_bytes_each"], LIMITS["log_bytes_each"]))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))

def on_term(_signum, _frame):
    raise InterruptedError("original CI supervisor terminated")

def on_timeout(_signum, _frame):
    raise TimeoutError("original ten-second supervisor window")

def kill_reap(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    end = time.monotonic() + LIMITS["cleanup_seconds_after_failure"]
    while time.monotonic() < end:
        pid, status, use = os.wait4(process.pid, os.WNOHANG)
        if pid:
            process.returncode = os.waitstatus_to_exitcode(status)
            return status, use
        time.sleep(.01)
    return None, None

def main():
    global ACTIVE
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--checkout-root", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--self-sha256", required=True)
    args = parser.parse_args()
    root, sources, python, admitted = admission(args)
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS["parent_cpu_seconds"], LIMITS["parent_cpu_seconds"]))
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS["parent_as_bytes"], LIMITS["parent_as_bytes"]))
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    signal.signal(signal.SIGALRM, on_timeout)
    left = LIMITS["control_wall_seconds"] - (time.monotonic() - BEGAN)
    require(left > 0, "original window exhausted during source admission")
    signal.setitimer(signal.ITIMER_REAL, left)
    argv = [python["path"], "-I", "-S", "-B", str(sources / "pure_controls.py"),
            "--checker", str(sources / "check_scores.py"), "--checker-sha256", FILES["check_scores.py"]["sha256"]]
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
    record(root, "CLAIM.json", {"run_id": admitted["github_run_id"], "run_attempt": 1,
        "key": "ggn-independent-score-checker-eight-controls-v1-20261129-cd3d",
        "source_commit": admitted["source_commit"], "maximum_children": 1, "retry": False})
    record(root, "CONTROL_INTENT.json", {"argv": argv, "environment": environment, "limits": LIMITS,
        "count_debited_before_launch": 1, "refund": False, "scientific_inputs": 0})
    status, use, exception, timeout = None, None, None, False
    launched, child_started = False, None
    owner = os.getpid()
    with (root / "CONTROLS.stdout").open("xb") as out, (root / "CONTROLS.stderr").open("xb") as err:
        try:
            require(time.monotonic() - BEGAN < LIMITS["control_wall_seconds"], "no original window before launch")
            current_python = ordinary_python()
            require(current_python == python, "interpreter changed before the only dispatch")
            child_started = time.monotonic()
            require(child_started - BEGAN < LIMITS["control_wall_seconds"], "no remaining window at dispatch")
            ACTIVE = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                cwd=root, env=environment, start_new_session=True,
                preexec_fn=lambda: child_limits(owner))
            launched = True
            while True:
                pid, found_status, found_use = os.wait4(ACTIVE.pid, os.WNOHANG)
                if pid:
                    status, use = found_status, found_use
                    ACTIVE.returncode = os.waitstatus_to_exitcode(status)
                    break
                if time.monotonic() - BEGAN >= LIMITS["control_wall_seconds"]:
                    timeout = True
                    raise TimeoutError("original ten-second control window")
                require(out.tell() <= LIMITS["log_bytes_each"] and err.tell() <= LIMITS["log_bytes_each"],
                        "bounded complete stdout/stderr")
                time.sleep(.01)
        except BaseException as error:
            signal.setitimer(signal.ITIMER_REAL, 0)
            timeout = timeout or isinstance(error, TimeoutError)
            exception = type(error).__name__ + ": " + str(error)[:2048]
            if ACTIVE is not None and status is None:
                status, use = kill_reap(ACTIVE)
        finally:
            out.flush()
            err.flush()
            os.fsync(out.fileno())
            os.fsync(err.fileno())
    stdout, stdout_pin = raw_file(root / "CONTROLS.stdout", LIMITS["log_bytes_each"])
    stderr, stderr_pin = raw_file(root / "CONTROLS.stderr", LIMITS["log_bytes_each"])
    finished = time.monotonic()
    process = {"schema": "hepta.ggn-score-checker.pure-child-process.v1",
        "launch_attempts": 1, "child_started": launched, "pid": ACTIVE.pid if ACTIVE else None,
        "returncode": ACTIVE.returncode if ACTIVE else None, "reaped": status is not None,
        "timeout": timeout, "exception": exception,
        "child_wall_seconds": finished - child_started if child_started is not None else None,
        "total_wall_seconds_before_receipt": finished - BEGAN,
        "waited_cpu_seconds": use.ru_utime + use.ru_stime if use else None,
        "waited_peak_rss_kib": use.ru_maxrss if use else None,
        "stdout": stdout_pin, "stderr": stderr_pin,
        "parent_death_is_not_a_reaping_receipt": True}
    record(root, "PROCESS.json", process)
    decoded = stderr.decode("utf-8", errors="strict")
    ran_eight = len(re.findall(r"(?m)^Ran 8 tests in [0-9.]+s$", decoded)) == 1
    success_lines = [line for line in decoded.splitlines() if line.startswith("test_") and line.endswith(" ... ok")]
    ok = (status is not None and process["returncode"] == 0 and exception is None and not timeout
          and stdout == b"" and ran_eight and len(success_lines) == 8 and "OK" in decoded.splitlines()
          and process["total_wall_seconds_before_receipt"] <= LIMITS["control_wall_seconds"]
          and process["waited_cpu_seconds"] <= LIMITS["child_cpu_seconds"]
          and process["waited_peak_rss_kib"] * 1024 <= LIMITS["child_as_bytes"])
    unchanged = []
    post_source_error = None
    try:
        for name, expected in FILES.items():
            _, pin = raw_file(sources / name, 65536, expected)
            unchanged.append(pin)
        raw_file(Path(__file__).resolve(strict=True), 65536, admitted["supervisor"])
        require(ordinary_python() == python, "interpreter changed after controls")
    except BaseException as error:
        ok = False
        post_source_error = type(error).__name__ + ": " + str(error)[:2048]
    now = time.monotonic()
    ok = ok and now - BEGAN <= LIMITS["control_wall_seconds"]
    result = {"schema": "hepta.ggn-score-checker.eight-pure-controls.v1",
        "status": "PASS_EIGHT_NEW_PURE_CONTROLS" if ok else
            ("FAILED_ORIGINAL_ATTEMPT" if status is not None else "UNKNOWN_OR_NOT_LAUNCHED"),
        "passed": ok, "admission": admitted, "process": process, "source_after": unchanged,
        "post_source_check_error": post_source_error,
        "control_count_verified": 8 if ran_eight and len(success_lines) == 8 else None,
        "old_controls_run": 0, "actual_packet_reads": 0, "actual_phase_reads": 0,
        "new_model_calls": 0, "new_cargo_calls": 0, "wall_seconds_before_result": now - BEGAN,
        "cleanup_scope": "After failure only the owned child group may be killed/reaped for at most2s; no new control dispatch. Any pass must fit the original10s total window."}
    result_pin = record(root, "RESULT.json", result)
    for label, raw, pin in (("CONTROLS.stdout", stdout, stdout_pin), ("CONTROLS.stderr", stderr, stderr_pin)):
        print("BEGIN_ORIGINAL " + label + " " + json.dumps(pin, sort_keys=True), flush=True)
        sys.stdout.write(raw.decode("utf-8"))
        print("END_ORIGINAL " + label, flush=True)
    print("ORIGINAL_PROCESS_JSON " + json.dumps(process, sort_keys=True, allow_nan=False), flush=True)
    print("ORIGINAL_RESULT_JSON " + json.dumps(result, sort_keys=True, allow_nan=False), flush=True)
    print("RESULT_PIN " + json.dumps(result_pin, sort_keys=True), flush=True)
    signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if ok else 2

if __name__ == "__main__":
    raise SystemExit(main())

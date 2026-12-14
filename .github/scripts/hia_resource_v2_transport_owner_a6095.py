"""Disabled outer lifecycle owner for two fixed public-v2 method phases.

A distinct transport contract derives its lifecycle algorithm from product
owner 6f600ab75894859b9840c0311cc8891a67b6c53a. It never changes that owner's
180-second admission. Only this outer layer uses compile480+3 and owned120+3.
The product180/20/2/3 and method420/30 remain independent. Ordinary Linux
subreaper/ECHILD cleanup is preserved. This is not a sandbox or qualification.
"""
from __future__ import annotations
import argparse
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

SCHEMA = "hepta.audit.resource-v2-qualification-transport-owner.v1"
TRANSPORT_ENABLED = False
PHASE_SECONDS = {"compile": 480, "owned": 120}
CLEANUP_SECONDS = 3
MAX_REQUEST_BYTES = 262144
MAX_CHILDREN = 4096
MAX_EVENTS = 16384
ORIGINAL_OWNER_BLOB = "6f600ab75894859b9840c0311cc8891a67b6c53a"
ORIGINAL_OWNER_SHA256 = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
METHOD_BASENAME = "qualify_resource_v2_public_a6095.py"
METHOD_ENABLED_SHA256 = "9eb9119ba3a8177eaf843ea30919b11f61710a2672e429f97905f128d3d943a8"
ENV_KEYS = {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}

class OwnerFailure(RuntimeError):
    pass

def require(condition, message):
    if not condition:
        raise OwnerFailure(message)


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def create(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def require_linux():
    require(sys.platform == "linux" and all(hasattr(os, name) for name in (
        "waitid", "P_ALL", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT")),
        "cold process ownership requires Linux waitid(WNOWAIT); no weaker fallback")


def children():
    # The dedicated supervisor never starts a thread. Its only spawned process
    # is the transport leader; subsequent children are adopted descendants.
    tasks = list(Path("/proc/self/task").iterdir())
    require(len(tasks) == 1 and tasks[0].name == str(os.getpid()), "supervisor must remain single-threaded")
    # Some supported Linux executors omit task/<tid>/children. A bounded PPID
    # scan also discovers adopted live children in separate sessions. It is not
    # the completion proof: only waitid's final ECHILD establishes emptiness.
    entries = [p for p in Path("/proc").iterdir() if p.name.isdigit()]
    require(len(entries) <= 16384, "process metadata enumeration exceeds its bound")
    pids = []
    for entry in entries:
        try:
            item = process_identity(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            continue  # An unrelated process may exit during the metadata scan.
        if item["ppid"] == os.getpid():
            pids.append(item["pid"])
    require(len(pids) <= MAX_CHILDREN, "owned child listing exceeds its bound")
    return pids


def process_identity(pid):
    raw = Path("/proc/%d/stat" % pid).read_bytes()
    require(len(raw) <= 65536 and raw.startswith((str(pid) + " (").encode()), "invalid owned process stat")
    end = raw.rfind(b")")
    fields = raw[end + 2:].split()
    require(end >= 0 and len(fields) >= 20, "incomplete owned process stat")
    result = {"pid": pid, "ppid": int(fields[1]), "pgid": int(fields[2]),
              "sid": int(fields[3]), "start_ticks": int(fields[19])}
    return result


def identity(pid):
    result = process_identity(pid)
    require(result["ppid"] == os.getpid(), "process is not a direct owned child")
    return result


def configure_owner(parent_pid):
    require_linux()
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "supervisor requires default SIGCHLD disposition")
    require(not children(), "fresh supervisor unexpectedly owns children")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.restype = ctypes.c_int
    # These attributes belong to this disposable supervisor, never its caller.
    require(libc.prctl(36, 1, 0, 0, 0) == 0, "PR_SET_CHILD_SUBREAPER unavailable")
    observed = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(observed), 0, 0, 0) == 0 and observed.value == 1,
            "subreaper readback failed")
    require(libc.prctl(1, signal.SIGTERM, 0, 0, 0) == 0, "parent-death notification unavailable")
    require(os.getppid() == parent_pid, "supervisor parent changed before transport launch")


def observe(pid):
    info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    require(info is None or info.si_pid == pid, "wait observation names another child")
    return info


def supervise(request):
    interrupted = []
    def notice(number, _frame):
        interrupted.append(number)
    signal.signal(signal.SIGTERM, notice)
    signal.signal(signal.SIGINT, notice)
    report = {"schema": SCHEMA, "status": "OWNER_FAILED", "platform": sys.platform,
        "supervisor_pid": os.getpid(), "parent_pid": os.getppid(),
        "transport_seconds": request["transport_seconds"],
        "cleanup_seconds": request["cleanup_seconds"], "subreaper_enabled": False,
        "transport_started": False, "transport_pid": None,
        "returncode": None, "exit_observed_before_deadline": False,
        "timed_out": False, "interrupted_signals": interrupted,
        "direct_and_adopted_children": [], "events": [], "event_overflow": False,
        "child_enumeration": "bounded proc PPID scan; final kernel waitid ECHILD required",
        "historical_descendant_inventory_complete": False,
        "cleanup": {"attempted": False, "complete": False, "observed_echild": False,
                    "deadline_exceeded": False, "leader_reaped": False, "errors": []}}
    process = None
    known, signalled = {}, set()

    def event(kind, **values):
        if len(report["events"]) < MAX_EVENTS:
            report["events"].append({"kind": kind, "monotonic_ns": time.monotonic_ns(), **values})
        else:
            report["event_overflow"] = True

    def remember(pid):
        item = identity(pid)
        key = (pid, item["start_ticks"])
        if key not in known:
            known[key] = item
            report["direct_and_adopted_children"].append(item)
            event("owned_child_observed", **item)
        return key

    try:
        configure_owner(request["parent_pid"])
        report["subreaper_enabled"] = True
        require(not interrupted, "parent or operator interrupted before launch")
        now = time.monotonic_ns()
        require(request["started_ns"] <= now, "transport clock is from the future")
        if now >= request["deadline_ns"]:
            report["timed_out"] = True
        else:
            with open(request["stdout_path"], "ab", buffering=0) as stdout, \
                    open(request["stderr_path"], "ab", buffering=0) as stderr:
                process = subprocess.Popen(request["command"], cwd=request["cwd"], env=request["env"],
                    stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, close_fds=True)
            report["transport_started"] = True
            report["transport_pid"] = process.pid
            event("transport_started", pid=process.pid)
            remember(process.pid)
            while not interrupted:
                # Observe first, then enforce the deadline on that observation.
                info = observe(process.pid)
                now = time.monotonic_ns()
                if now >= request["deadline_ns"]:
                    report["timed_out"] = True
                    break
                if info is not None:
                    report["exit_observed_before_deadline"] = True
                    event("transport_exit_observed", pid=info.si_pid,
                          si_code=info.si_code, si_status=info.si_status)
                    break
                time.sleep(min(0.01, (request["deadline_ns"] - now) / 1e9))
    except BaseException as error:
        report["owner_error"] = type(error).__name__ + ": " + str(error)[:256]
    finally:
        cleanup = report["cleanup"]
        cleanup["attempted"] = True
        cleanup_started = time.monotonic_ns()
        cleanup_deadline = cleanup_started + int(request["cleanup_seconds"] * 1e9)
        cleanup["started_ns"] = cleanup_started
        # Kill only actual direct children while their unreaped identity is held.
        # Killing a parent causes its children, including another session's
        # linker, to be adopted here. Repeat until waitid confirms ECHILD.
        while report["subreaper_enabled"]:
            if time.monotonic_ns() >= cleanup_deadline:
                cleanup["deadline_exceeded"] = True
                break
            try:
                for pid in children():
                    key = remember(pid)
                    info = observe(pid)
                    if info is None and key not in signalled:
                        try:
                            os.kill(pid, signal.SIGKILL)
                            signalled.add(key)
                            event("owned_child_sigkill", pid=pid, start_ticks=key[1])
                        except ProcessLookupError:
                            require(observe(pid) is not None, "owned child disappeared without terminal wait observation")
                while True:
                    try:
                        info = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    except ChildProcessError:
                        cleanup["observed_echild"] = True
                        break
                    if info is None:
                        break
                    key = remember(info.si_pid)
                    pid, status = os.waitpid(info.si_pid, os.WNOHANG)
                    require(pid == info.si_pid, "terminal child was not reaped")
                    code = os.waitstatus_to_exitcode(status)
                    event("owned_child_reaped", pid=pid, start_ticks=key[1], returncode=code)
                    if process is not None and pid == process.pid:
                        process.returncode = code
                        report["returncode"] = code
                        cleanup["leader_reaped"] = True
                if cleanup["observed_echild"]:
                    cleanup["deadline_exceeded"] = time.monotonic_ns() >= cleanup_deadline
                    cleanup["complete"] = (not cleanup["deadline_exceeded"] and not cleanup["errors"]
                                           and not children())
                    break
            except BaseException as error:
                cleanup["errors"].append(type(error).__name__ + ": " + str(error)[:256])
                break
            time.sleep(min(0.01, max(0, cleanup_deadline - time.monotonic_ns()) / 1e9))
        cleanup["elapsed_ns"] = time.monotonic_ns() - cleanup_started
        try:
            cleanup["remaining_direct_children"] = children()
        except BaseException as error:
            cleanup["remaining_direct_children"] = None
            cleanup["errors"].append(type(error).__name__)
            cleanup["complete"] = False
        if process is None:
            cleanup["leader_reaped"] = False
        if not cleanup["complete"] or report["event_overflow"]:
            report["status"] = "CLEANUP_HOLD"
        elif "owner_error" in report:
            report["status"] = "OWNER_FAILED"
        elif interrupted:
            report["status"] = "TRANSPORT_INTERRUPTED"
        elif report["timed_out"]:
            report["status"] = "TRANSPORT_TIMEOUT"
        elif report["returncode"] == 0 and report["exit_observed_before_deadline"]:
            report["status"] = "TRANSPORT_PROCESS_COMPLETED"
        else:
            report["status"] = "TRANSPORT_FAILED"
    return report



def phase_seconds(phase):
    require(type(phase) is str and phase in PHASE_SECONDS, "only compile or owned transport is allowed")
    return PHASE_SECONDS[phase]


def validate_command(phase, command):
    phase_seconds(phase)
    expected_length = 16 if phase == "compile" else 18
    require(type(command) is list and len(command) == expected_length
            and all(type(x) is str and x and "\0" not in x for x in command),
            "closed fixed-method command required")
    for index, value in ((1, "-I"), (2, "-B"), (4, "--phase"), (5, phase),
                         (6, "--source"), (8, "--task"), (10, "--plan"),
                         (12, "--plan-sha256"), (14, "--source-map")):
        require(command[index] == value, "fixed phase command shape differs")
    for index in (0, 3, 7, 9, 11, 15):
        require(Path(command[index]).is_absolute() and str(Path(command[index])) == command[index]
                and ".." not in Path(command[index]).parts, "canonical absolute command path required")
    require(Path(command[3]).name == METHOD_BASENAME, "unreviewed method filename")
    require(re.fullmatch("[0-9a-f]{64}", command[13]) is not None, "exact plan SHA required")
    if phase == "owned":
        require(command[16] == "--compile-result-sha256"
                and re.fullmatch("[0-9a-f]{64}", command[17]) is not None,
                "owned requires the complete compile result SHA")
    return command


def validate_request(request, implementation_hash, *, execution=True):
    require(type(request) is dict and set(request) == {
        "schema", "phase", "command", "cwd", "env", "stdout_path", "stderr_path", "receipt_path",
        "parent_pid", "started_ns", "deadline_ns", "transport_seconds", "cleanup_seconds",
        "implementation_sha256", "method_sha256"}, "closed transport request required")
    require(request["schema"] == SCHEMA, "transport schema differs from the product owner")
    seconds = phase_seconds(request["phase"])
    require(type(request["transport_seconds"]) is int and request["transport_seconds"] == seconds
            and type(request["cleanup_seconds"]) is int and request["cleanup_seconds"] == CLEANUP_SECONDS,
            "fixed phase transport budget differs")
    require(type(request["parent_pid"]) is int and request["parent_pid"] > 0
            and type(request["started_ns"]) is int and request["started_ns"] > 0
            and type(request["deadline_ns"]) is int
            and request["deadline_ns"] == request["started_ns"] + seconds * 1000000000,
            "transport clock or parent identity differs")
    require(request["implementation_sha256"] == implementation_hash
            and request["method_sha256"] == METHOD_ENABLED_SHA256,
            "reviewed transport/method identity required")
    validate_command(request["phase"], request["command"])
    environment = request["env"]
    require(type(environment) is dict and set(environment) == ENV_KEYS
            and all(type(k) is str and type(v) is str and "\0" not in k + v for k, v in environment.items())
            and environment["PATH"] == "/usr/bin:/bin"
            and environment["LANG"] == environment["LC_ALL"] == "C.UTF-8"
            and environment["PYTHONDONTWRITEBYTECODE"] == "1",
            "exact clean child environment required")
    cwd = Path(request["cwd"])
    require(cwd.is_absolute() and str(cwd) == request["cwd"] and ".." not in cwd.parts,
            "absolute transport directory required")
    for field, suffix in (("stdout_path", ".stdout"), ("stderr_path", ".stderr"),
                          ("receipt_path", ".owner.json")):
        require(Path(request[field]) == cwd / (request["phase"] + suffix),
                "phase evidence escaped the fixed private directory")
    if execution:
        require(TRANSPORT_ENABLED is True, "qualification transport owner is disabled")
    return seconds


def private_directory(path):
    path = Path(path)
    info = path.stat(follow_symlinks=False)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "private transport directory differs")


def request_bytes(path, expected_hash):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "ordinary absolute request required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and not before.st_mode & 0o077
                and 0 < before.st_size <= MAX_REQUEST_BYTES, "private request custody differs")
        chunks, size = [], 0
        while True:
            part = os.read(fd, min(65536, MAX_REQUEST_BYTES + 1 - size))
            if not part:
                break
            chunks.append(part); size += len(part)
            require(size <= MAX_REQUEST_BYTES, "transport request exceeds fixed bound")
        raw = b"".join(chunks)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        snap = lambda value: tuple(getattr(value, name) for name in fields)
        require(snap(before) == snap(after) == snap(path.stat(follow_symlinks=False))
                and len(raw) == after.st_size and sha256(raw).hexdigest() == expected_hash,
                "request bytes or same-FD identity changed")
        return raw
    finally:
        os.close(fd)


def run_transport_owned(phase, command, *, cwd, env, method_sha256):
    require_linux()
    require(TRANSPORT_ENABLED is True, "qualification transport owner is disabled")
    seconds = phase_seconds(phase)
    validate_command(phase, command)
    require(command[0] == sys.executable, "transport uses the same fixed interpreter")
    folder = Path(cwd)
    private_directory(folder)
    implementation = Path(__file__).resolve()
    implementation_hash = sha256(implementation.read_bytes()).hexdigest()
    require(sha256(Path(command[3]).read_bytes()).hexdigest() == method_sha256,
            "method differs before creating a transport process")
    started = time.monotonic_ns()
    request = {"schema": SCHEMA, "phase": phase, "command": list(command), "cwd": str(folder),
        "env": dict(env), "stdout_path": str(folder / (phase + ".stdout")),
        "stderr_path": str(folder / (phase + ".stderr")),
        "receipt_path": str(folder / (phase + ".owner.json")),
        "parent_pid": os.getpid(), "started_ns": started,
        "deadline_ns": started + seconds * 1000000000,
        "transport_seconds": seconds, "cleanup_seconds": CLEANUP_SECONDS,
        "implementation_sha256": implementation_hash, "method_sha256": method_sha256}
    validate_request(request, implementation_hash)
    raw = wire(request)
    require(len(raw) <= MAX_REQUEST_BYTES, "owner request exceeds its original bound")
    request_path = Path(request["receipt_path"] + ".request.json")
    for field in ("stdout_path", "stderr_path"):
        create(request[field], b"")
    require(not Path(request["receipt_path"]).exists(), "new transport receipt required")
    create(request_path, raw)
    owner_out, owner_err = Path(request["receipt_path"] + ".stdout.log"), Path(request["receipt_path"] + ".stderr.log")
    create(owner_out, b""); create(owner_err, b"")
    with owner_out.open("ab", buffering=0) as out, owner_err.open("ab", buffering=0) as err:
        owner = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(implementation),
            "--request", str(request_path), "--request-sha256", sha256(raw).hexdigest()],
            stdin=subprocess.DEVNULL, stdout=out, stderr=err, close_fds=True, start_new_session=True)
    client_bound = seconds + CLEANUP_SECONDS + 2
    interrupted = False
    try:
        owner.wait(timeout=max(0.001, client_bound - (time.monotonic_ns() - started) / 1e9))
    except subprocess.TimeoutExpired:
        # Preserve owner notification and its adoption loop; never kill the
        # subreaper first and then claim descendants were completely reaped.
        interrupted = True
        owner.send_signal(signal.SIGTERM)
        try:
            owner.wait(timeout=CLEANUP_SECONDS)
        except subprocess.TimeoutExpired:
            return {"schema": SCHEMA, "phase": phase, "status": "TRANSPORT_OWNER_UNCONFIRMED_HOLD",
                "returncode": None, "cleanup": {"complete": False}, "supervisor_pid": owner.pid,
                "transport_seconds": seconds, "cleanup_seconds": CLEANUP_SECONDS}
    receipt_path = Path(request["receipt_path"])
    if not receipt_path.is_file():
        return {"schema": SCHEMA, "phase": phase, "status": "TRANSPORT_RECEIPT_MISSING_HOLD",
                "supervisor_returncode": owner.returncode, "returncode": None,
                "cleanup": {"complete": False}}
    receipt_raw = receipt_path.read_bytes()
    require(len(receipt_raw) <= 4 * 1024 * 1024, "transport receipt exceeds original bound")
    try:
        result = json.loads(receipt_raw)
    except (ValueError, UnicodeError):
        result = None
    if type(result) is not dict:
        return {"schema": SCHEMA, "phase": phase, "status": "TRANSPORT_RECEIPT_INVALID_HOLD",
            "supervisor_returncode": owner.returncode, "returncode": None,
            "cleanup": {"complete": False}, "receipt_bytes": len(receipt_raw),
            "receipt_sha256": sha256(receipt_raw).hexdigest()}
    require(result.get("schema") == SCHEMA and result.get("phase") == phase
            and result.get("request_sha256") == sha256(raw).hexdigest()
            and result.get("implementation_sha256") == implementation_hash
            and result.get("supervisor_pid") == owner.pid
            and sha256(implementation.read_bytes()).hexdigest() == implementation_hash,
            "transport receipt or implementation identity differs")
    result["supervisor_returncode"] = owner.returncode
    result["receipt_sha256"] = sha256(receipt_raw).hexdigest()
    result["client_interrupted"] = interrupted
    result["client_elapsed_ns"] = time.monotonic_ns() - started
    result["client_completion_late"] = result["client_elapsed_ns"] >= int(client_bound * 1e9)
    if result["status"] == "TRANSPORT_PROCESS_COMPLETED" and (
            owner.returncode != 0 or interrupted or result["client_completion_late"]):
        result["status"] = "TRANSPORT_EXIT_OR_LATE_PUBLICATION_HOLD"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", required=True, type=Path)
    parser.add_argument("--request-sha256", required=True)
    args = parser.parse_args()
    require(TRANSPORT_ENABLED is True, "qualification transport owner is disabled")
    implementation_hash = sha256(Path(__file__).resolve().read_bytes()).hexdigest()
    raw = request_bytes(args.request, args.request_sha256)
    request = json.loads(raw)
    validate_request(request, implementation_hash)
    private_directory(request["cwd"])
    require(request["command"][0] == sys.executable
            and sha256(Path(request["command"][3]).read_bytes()).hexdigest() == request["method_sha256"],
            "fixed interpreter or method differs before transport entry")
    result = supervise(request)
    result.update(phase=request["phase"], request_sha256=sha256(raw).hexdigest(),
                  implementation_sha256=implementation_hash,
                  scope="fixed-method outer lifecycle only",
                  original_product_owner_unchanged=ORIGINAL_OWNER_BLOB)
    create(request["receipt_path"], wire(result))
    return 0 if result["status"] == "TRANSPORT_PROCESS_COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())

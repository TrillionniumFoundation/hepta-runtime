"""New absolute-deadline owner for the complete scoped-v2 release-build loop."""
from pathlib import Path
import ctypes
import datetime
import hashlib
import json
import math
import os
import resource
import signal
import subprocess
import time

CLEANUP_SECONDS = 3


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    with temporary.open("xb") as stream:
        stream.write((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def memory():
    result = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemAvailable", "MemTotal", "Shmem", "SwapFree"):
            result[key] = int(value.split()[0]) * 1024
    return result


def process_table():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            raw = (path / "stat").read_text()
            tail = raw[raw.rindex(")") + 2:].split()
            result[int(path.name)] = {"ppid": int(tail[1]), "pgrp": int(tail[2]),
                "session": int(tail[3]), "birth_ticks": int(tail[19]), "state": tail[0]}
        except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
            continue
    return result


def owned_processes(known, child_pid=None):
    table = process_table()
    roots = {os.getpid()}
    if child_pid is not None:
        roots.add(child_pid)
    while True:
        added = {pid for pid, row in table.items() if row["ppid"] in roots} - roots
        if not added:
            break
        roots.update(added)
    for pid in roots - {os.getpid()}:
        if pid in table:
            known.setdefault(pid, table[pid]["birth_ticks"])
    return {pid: table[pid] for pid, birth in known.items()
            if pid in table and table[pid]["birth_ticks"] == birth}


def run(out, name, argv, deadline_monotonic, *, job_deadline_monotonic, cwd, env):
    """Retain full streams; reap the leader and all owned descendants."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if (out / (name + ".started.json")).exists() or (out / (name + ".json")).exists():
        raise RuntimeError("stage already exists; do not repeat an unknown attempt")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
    start = time.monotonic()
    if (type(deadline_monotonic) not in (int, float) or not math.isfinite(deadline_monotonic)
            or type(job_deadline_monotonic) not in (int, float) or not math.isfinite(job_deadline_monotonic)
            or not start < deadline_monotonic <= job_deadline_monotonic - CLEANUP_SECONDS
            or job_deadline_monotonic - start > 150 * 60):
        raise ValueError("invalid fixed remaining original job deadline")
    seconds = deadline_monotonic - start
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    child = None
    known, signals, reaped = {}, [], []
    timed_out = cancelled = False
    exit_observed_monotonic = None
    streams_synced_monotonic = None
    stream_sync_error = None
    error = None
    before_memory = memory()
    lowest = before_memory["MemAvailable"]
    last_sample = last_progress = start
    old_handlers = {}

    class Cancelled(Exception):
        pass

    def cancel(signum, _frame):
        raise Cancelled(signum)

    for sig in (signal.SIGTERM, signal.SIGINT):
        old_handlers[sig] = signal.signal(sig, cancel)

    def current():
        return owned_processes(known, None if child is None else child.pid)

    def send(sig):
        for pid, row in current().items():
            if row["state"] == "Z":
                continue
            try:
                os.kill(pid, sig)
                signals.append({"pid": pid, "birth_ticks": row["birth_ticks"], "signal": sig})
            except ProcessLookupError:
                pass

    with (out / (name + ".stdout")).open("xb") as stdout, (out / (name + ".stderr")).open("xb") as stderr:
        try:
            if time.monotonic() >= deadline_monotonic:
                timed_out = True
                raise TimeoutError("fixed deadline expired before child launch")
            child = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True)
            current()
            save(out / (name + ".started.json"), {"argv": argv, "cwd": str(cwd),
                "started_utc": started, "started_monotonic": start, "pid": child.pid,
                "known_birth_ticks": known, "wall_seconds": seconds,
                "cleanup_seconds": CLEANUP_SECONDS, "memory_before": before_memory,
                "scope": "complete-source-capture-original-release-build-and-evidence",
                "deadline_monotonic": deadline_monotonic, "job_deadline_monotonic": job_deadline_monotonic})
            while True:
                returncode = child.poll()
                now = time.monotonic()
                if returncode is not None:
                    exit_observed_monotonic = now
                    if now >= deadline_monotonic:
                        timed_out = True
                    break
                if now >= deadline_monotonic:
                    timed_out = True
                    break
                current()
                if now - last_sample >= 1:
                    lowest = min(lowest, memory()["MemAvailable"])
                    last_sample = now
                if now - last_progress >= 30:
                    save(out / (name + ".progress.json"), {"elapsed_seconds": now - start,
                        "known_birth_ticks": known, "memory": memory(), "terminal": False})
                    last_progress = now
                time.sleep(min(0.1, max(0, seconds - (time.monotonic() - start))))
        except Cancelled as exc:
            cancelled, error = True, repr(exc)
        except BaseException as exc:
            error = repr(exc)
        finally:
            cleanup_started = time.monotonic()
            end = min(cleanup_started + CLEANUP_SECONDS, job_deadline_monotonic)
            if child is not None:
                if child.poll() is None or any(row["state"] != "Z" for row in current().values()):
                    send(signal.SIGTERM)
                    grace_end = min(end, time.monotonic() + 0.5)
                    while time.monotonic() < grace_end and any(row["state"] != "Z" for row in current().values()):
                        time.sleep(0.01)
                if child.poll() is None or any(row["state"] != "Z" for row in current().values()):
                    send(signal.SIGKILL)
                if child.poll() is None:
                    try:
                        child.wait(timeout=max(0.001, end - time.monotonic()))
                    except subprocess.TimeoutExpired:
                        pass
                while time.monotonic() < end:
                    try:
                        pid, status = os.waitpid(-1, os.WNOHANG)
                        if pid:
                            reaped.append({"pid": pid, "status": status})
                            continue
                    except ChildProcessError:
                        break
                    if not current():
                        break
                    time.sleep(0.01)
            try:
                stdout.flush()
                stderr.flush()
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
                streams_synced_monotonic = time.monotonic()
            except BaseException as exc:
                stream_sync_error = repr(exc)
                if error is None:
                    error = "full original stream synchronization failed: " + stream_sync_error
            finally:
                for sig, handler in old_handlers.items():
                    signal.signal(sig, handler)
    remaining = current()
    try:
        os.waitpid(-1, os.WNOHANG)
        echild = False
    except ChildProcessError:
        echild = True
    group_remaining = False
    if child is not None:
        try:
            os.killpg(child.pid, 0)
            group_remaining = True
        except ProcessLookupError:
            pass
    ownership_checked_monotonic = time.monotonic()
    result = {"argv": argv, "cwd": str(cwd), "pid": None if child is None else child.pid,
        "known_birth_ticks": known, "started_utc": started,
        "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "wall_seconds": seconds, "cleanup_seconds": CLEANUP_SECONDS,
        "scope": "complete-source-capture-original-release-build-and-evidence",
        "deadline_monotonic": deadline_monotonic, "job_deadline_monotonic": job_deadline_monotonic,
        "exit_observed_monotonic": exit_observed_monotonic,
        "streams_synced_monotonic": streams_synced_monotonic,
        "stream_sync_error": stream_sync_error,
        "ownership_checked_monotonic": ownership_checked_monotonic,
        "elapsed_seconds": time.monotonic() - start,
        "cleanup_elapsed_seconds": time.monotonic() - cleanup_started,
        "timed_out": timed_out, "cancelled": cancelled, "error": error,
        "returncode": None if child is None else child.returncode,
        "leader_reaped": child is not None and child.returncode is not None,
        "echild": echild, "group_remaining": group_remaining, "remaining_owned": remaining,
        "signals": signals, "reaped_descendants": reaped, "memory_before": before_memory,
        "memory_after": memory(), "minimum_sampled_MemAvailable": lowest,
        "children_rusage_maxrss_kib_cumulative": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        "stdout": pin((out / (name + ".stdout")).read_bytes()),
        "stderr": pin((out / (name + ".stderr")).read_bytes())}
    result["finished_monotonic"] = time.monotonic()
    result["exit_observed_within_deadline"] = bool(exit_observed_monotonic is not None
        and exit_observed_monotonic < deadline_monotonic)
    result["cleanup_within_three_seconds"] = bool(ownership_checked_monotonic <= cleanup_started + CLEANUP_SECONDS)
    result["complete_within_job_deadline"] = bool(streams_synced_monotonic is not None
        and streams_synced_monotonic <= job_deadline_monotonic
        and ownership_checked_monotonic <= job_deadline_monotonic
        and result["finished_monotonic"] <= job_deadline_monotonic)
    result["passed"] = bool(child is not None and child.returncode == 0 and not timed_out
        and not cancelled and error is None and echild and not group_remaining and not remaining
        and result["exit_observed_within_deadline"] and result["cleanup_within_three_seconds"]
        and result["complete_within_job_deadline"])
    save(out / (name + ".json"), result)
    if time.monotonic() > job_deadline_monotonic:
        result["passed"] = False
        result["receipt_sync_exceeded_job_deadline"] = True
        save(out / (name + ".json"), result)
    return result

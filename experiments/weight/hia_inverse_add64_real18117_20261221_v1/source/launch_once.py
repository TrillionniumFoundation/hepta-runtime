"""Create-only ordinary local supervisor. No fault-injection cases or retries."""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import stat
import subprocess
import sys
import time
import traceback

KEY = "wsp601614-hia-inverse-add64-real18117-20261221-v1"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def exact_write(path, value, cap):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    require(len(raw) <= cap, "terminal metadata cap")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        position = 0
        while position < len(raw):
            count = os.write(fd, raw[position:])
            require(count > 0, "metadata write progress")
            position += count
        os.fsync(fd)
    finally:
        os.close(fd)
    require(Path(path).read_bytes() == raw, "terminal metadata full byte readback")
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}

def process_rows():
    rows = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text()
            tail = raw[raw.rindex(")") + 2:].split()
            rows[int(entry.name)] = {
                "pid":int(entry.name), "state":tail[0], "ppid":int(tail[1]),
                "pgrp":int(tail[2]), "session":int(tail[3]),
                "user_ticks":int(tail[11]), "system_ticks":int(tail[12]),
                "reaped_user_ticks":int(tail[13]), "reaped_system_ticks":int(tail[14]),
                "start_ticks":int(tail[19]), "rss_pages":int(tail[21])}
        except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError, IndexError):
            continue
    return rows

def descendants(rows, root_pid, tracked):
    selected = {}
    changed = True
    while changed:
        changed = False
        for pid, row in rows.items():
            identity = (pid, row["start_ticks"])
            if pid in selected:
                continue
            if pid == root_pid or identity in tracked or row["ppid"] in selected:
                selected[pid] = row
                tracked.add(identity)
                changed = True
    return selected

def observed_bytes(root):
    total = 0
    for base, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            p = Path(base) / name
            try:
                st = p.lstat()
            except FileNotFoundError:
                continue
            require(not stat.S_ISLNK(st.st_mode), "no output symlinks")
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total

def main():
    # Whole parent CPU is process_time, including interpreter/module startup.
    # Wall is measured from main entry; the external tool retains launch overhead.
    start, cpu_start = time.monotonic_ns(), 0
    require(len(sys.argv) == 3, "protocol and SHA")
    p = Path(sys.argv[1])
    raw = p.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == sys.argv[2], "exact frozen protocol")
    protocol = json.loads(raw)
    require(protocol["scientific_key"] == KEY and str(p.resolve()) == protocol["protocol_path"],
            "frozen identity/location")
    pin = protocol["drivers"]["io"]
    io_path = Path(pin["path"])
    data = io_path.read_bytes()
    require(len(data) == pin["bytes"] and hashlib.sha256(data).hexdigest() == pin["sha256"],
            "IO helper before import")
    spec = importlib.util.spec_from_file_location("inverse18117_supervisor_io", io_path)
    require(spec is not None and spec.loader is not None, "IO helper loader")
    io = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = io
    spec.loader.exec_module(io)
    protocol = io.decode(raw)
    require(protocol["execution_state"] == "FROZEN_READY_FOR_ROOT_ADMISSION",
            "source-only preparation cannot execute")
    limits = protocol["limits"]
    require(limits["cpu_soft_seconds"] == 45 and limits["cpu_hard_seconds"] == 46 and
            limits["parent_wall_seconds"] == 60 and limits["worker_alarm_seconds"] == 55 and
            limits["address_space_bytes"] == (1 << 30) and limits["file_bytes"] == (4 << 20) and
            limits["worker_output_bytes"] == (24 << 20) and limits["all_output_bytes"] == (32 << 20),
            "unchanged bounded local scientific profile")
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_soft_seconds"], limits["cpu_hard_seconds"]))
    resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits["parent_file_bytes"],) * 2)
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "no selected external compiler owners")
    require({k:os.environ[k] for k in protocol["frozen_environment_keys"] if k in os.environ}
            == protocol["frozen_environment"], "frozen loader/Python environment")
    require(Path(sys.executable).resolve() == Path(protocol["python"]["resolved"]), "frozen parent Python")
    require(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "frozen parent OS")
    for pin in protocol["all_input_pins"]:
        io.read_pin(pin)
    root, claim = Path(protocol["execution_root"]), Path(protocol["claim_path"])
    require(not root.exists() and not root.is_symlink() and
            not claim.exists() and not claim.is_symlink(), "one create-only request")
    require(os.statvfs(root.parent).f_bavail * os.statvfs(root.parent).f_frsize >=
            limits["minimum_free_bytes"], "current disk capacity")
    argv = [protocol["python"]["resolved"], "-I", "-B",
            protocol["drivers"]["worker"]["path"], str(p), sys.argv[2]]
    os.umask(0o077)
    claim_pin = exact_write(claim, {"scientific_key":KEY, "protocol_sha256":sys.argv[2],
        "argv":argv, "pid":os.getpid(), "created_unix_ns":time.time_ns(),
        "state":"intent_only", "automatic_retry":False}, 65536)
    root.mkdir(mode=0o700)
    preflight_wall_ns = time.monotonic_ns() - start
    parent_cpu_before_launch_ns = time.process_time_ns()
    proc = None
    status = usage = None
    error = None
    budget_violation = None
    tracked = set()
    peaks = {"sampled_descendant_cpu_seconds":0.0, "sampled_live_rss_bytes":0,
             "maximum_simultaneously_observed_descendants":0, "sample_count":0,
             "sampled_output_bytes":0}
    hz, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    stop_signals = []
    popen_attempts = 0
    try:
        with (root / "stdout.bin").open("xb", buffering=0) as stdout, \
                (root / "stderr.bin").open("xb", buffering=0) as stderr:
            popen_attempts += 1
            proc = subprocess.Popen(argv, cwd=protocol["preparation_root"], env=os.environ.copy(),
                                    stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    start_new_session=True)
            exact_write(root / "PROCESS_STARTED.json", {
                "pid":proc.pid, "argv":argv, "protocol_sha256":sys.argv[2],
                "unix_ns":time.time_ns()}, 65536)
            while True:
                pid, found_status, found_usage = os.wait4(proc.pid, os.WNOHANG)
                if pid:
                    status, usage = found_status, found_usage
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    break
                rows = descendants(process_rows(), proc.pid, tracked)
                ticks = sum(r["user_ticks"] + r["system_ticks"] +
                            r["reaped_user_ticks"] + r["reaped_system_ticks"] for r in rows.values())
                seconds = ticks / hz
                rss = sum(max(0,r["rss_pages"]) * page for r in rows.values())
                volume = observed_bytes(root)
                peaks["sample_count"] += 1
                peaks["sampled_descendant_cpu_seconds"] = max(peaks["sampled_descendant_cpu_seconds"], seconds)
                peaks["sampled_live_rss_bytes"] = max(peaks["sampled_live_rss_bytes"], rss)
                peaks["maximum_simultaneously_observed_descendants"] = max(
                    peaks["maximum_simultaneously_observed_descendants"], len(rows))
                peaks["sampled_output_bytes"] = max(peaks["sampled_output_bytes"], volume)
                elapsed = (time.monotonic_ns() - start) / 1e9
                cpu_parent = (time.process_time_ns() - cpu_start) / 1e9
                if elapsed > limits["parent_wall_seconds"]:
                    budget_violation = "parent wall"
                elif seconds + cpu_parent > limits["cpu_soft_seconds"]:
                    budget_violation = "sampled aggregate CPU"
                elif len(rows) > 1:
                    budget_violation = "unexpected worker descendant"
                elif rss > limits["address_space_bytes"]:
                    budget_violation = "sampled live aggregate RSS"
                elif volume > limits["all_output_bytes"]:
                    budget_violation = "aggregate output bytes"
                elif (root / "stdout.bin").stat().st_size > limits["stream_bytes"] or \
                        (root / "stderr.bin").stat().st_size > limits["stream_bytes"]:
                    budget_violation = "parent-captured stream bytes"
                if budget_violation:
                    raise TimeoutError(budget_violation)
                time.sleep(0.02)
    except BaseException as exc:
        error = {"type":type(exc).__name__, "message":str(exc)[:4000],
                 "traceback":traceback.format_exc()[-12000:]}
    finally:
        # This is ordinary budget cleanup only. No test deliberately crashes a process.
        # Identities restrict any cleanup signal to this request's observed descendants.
        if proc is not None and status is None:
            rows = descendants(process_rows(), proc.pid, tracked)
            for pid, row in sorted(rows.items(), reverse=True):
                if (pid, row["start_ticks"]) in tracked:
                    try:
                        os.kill(pid, signal.SIGKILL)
                        stop_signals.append({"pid":pid, "start_ticks":row["start_ticks"],
                                             "reason":"ordinary resource/exception cleanup"})
                    except ProcessLookupError:
                        pass
            end = time.monotonic() + 2
            while time.monotonic() < end:
                try:
                    pid, found_status, found_usage = os.wait4(proc.pid, os.WNOHANG)
                except ChildProcessError:
                    break
                if pid:
                    status, usage = found_status, found_usage
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    break
                time.sleep(0.02)

    parent_cpu = (time.process_time_ns() - cpu_start) / 1e9
    execution_wall = (time.monotonic_ns() - start) / 1e9
    child_cpu = None if usage is None else usage.ru_utime + usage.ru_stime
    live = [] if proc is None else list(descendants(process_rows(), proc.pid, tracked).values())
    collection = {"files":{}, "file_errors":{}, "all_bytes_verified":False}
    semantic = {"passed":False}
    collection_error = None
    try:
        for path in sorted(root.rglob("*")):
            if path.is_dir():
                continue
            relative = str(path.relative_to(root))
            try:
                info = path.lstat()
                require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0,
                        "owned private output, executable mode may be retained on failure")
                data = io.read_file(path, limits["file_bytes"])
                collection["files"][relative] = {"bytes":len(data), "sha256":io.digest(data),
                                                "mode":stat.S_IMODE(info.st_mode)}
            except BaseException as exc:
                collection["file_errors"][relative] = {"type":type(exc).__name__,
                                                      "message":str(exc)[:1000]}
        require(not live and not collection["file_errors"],
                "all observed descendants stopped and all original files read")
        for pin in protocol["all_input_pins"]:
            io.read_pin(pin)
        require(sum(i["bytes"] for i in collection["files"].values()) <=
                limits["all_output_bytes"] - 3*262144, "final metadata reserve")
        require(len((root / "stdout.bin").read_bytes()) <= limits["stream_bytes"] and
                len((root / "stderr.bin").read_bytes()) <= limits["stream_bytes"], "final stream limits")
        out = root / "scientific"
        checker_pin = protocol["drivers"]["saved_actual_check"]
        io.read_pin(checker_pin)
        checker_spec = importlib.util.spec_from_file_location(
            "inverse18117_saved_actual_check", checker_pin["path"])
        require(checker_spec is not None and checker_spec.loader is not None,
                "saved-byte checker loader")
        checker = importlib.util.module_from_spec(checker_spec)
        require(checker_spec.name not in sys.modules, "single saved-byte checker import")
        sys.modules[checker_spec.name] = checker
        checker_spec.loader.exec_module(checker)
        semantic = checker.check(out, protocol, io, sys.argv[2])
        semantic["result_sha256"] = collection["files"]["scientific/RESULT.json"]["sha256"]
        collection["all_bytes_verified"] = True
    except BaseException as exc:
        collection_error = {"type":type(exc).__name__, "message":str(exc)[:4000],
                            "traceback":traceback.format_exc()[-12000:]}
    parent_cpu = (time.process_time_ns() - cpu_start) / 1e9
    total_wall_before_terminal = (time.monotonic_ns() - start) / 1e9
    passed = (error is None and collection_error is None and status is not None and
              os.waitstatus_to_exitcode(status) == 0 and not live and child_cpu is not None and
              child_cpu + parent_cpu <= limits["cpu_soft_seconds"] and
              total_wall_before_terminal <= limits["parent_wall_seconds"] and semantic["passed"] and
              popen_attempts == 1 and not stop_signals and
              peaks["maximum_simultaneously_observed_descendants"] <= 1)
    launch = {"schema":"hepta.wsp.inverse18117.supervisor.v1",
        "scientific_key":KEY, "protocol_sha256":sys.argv[2], "passed":passed,
        "claim":claim_pin, "worker_started":proc is not None, "Popen_attempts":popen_attempts,
        "worker_pid":None if proc is None else proc.pid,
        "exit_code":None if status is None else os.waitstatus_to_exitcode(status),
        "raw_wait_status":status, "error":error, "collection_error":collection_error,
        "budget_violation":budget_violation, "ordinary_cleanup_signals":stop_signals,
        "observed_live_descendants_after_wait":live,
        "unknown_execution_prefix":status is None or collection_error is not None,
        "resource":{"parent_cpu_seconds":parent_cpu, "wait4_child_cpu_seconds":child_cpu,
            "parent_cpu_includes_module_startup":True,
            "parent_main_preflight_wall_ns":preflight_wall_ns,
            "parent_cpu_before_launch_ns":parent_cpu_before_launch_ns,
            "wall_starts_at_main_entry_external_tool_retains_launch_overhead":True,
            "post_wait_collection_wall_is_observed_not_a_new_hard_wall_alarm":True,
            "aggregate_cpu_seconds":None if child_cpu is None else parent_cpu+child_cpu,
            "execution_wall_seconds":execution_wall,
            "collection_wall_seconds":total_wall_before_terminal-execution_wall,
            "total_wall_before_terminal_seconds":total_wall_before_terminal,
            "wait4_maxrss_kib":None if usage is None else usage.ru_maxrss,
            "sampling":peaks, "sampling_is_not_continuous_hardware_accounting":True,
            "collection_uses_remaining_parent_limits_not_new_child_budget":True},
        "saved_actual_byte_review":semantic, "automatic_retry":False,
        "new_target_native_calls_in_parent":0, "new_projection_or_inverse_calls_in_parent":0,
        "parent_individual_file_cap_bytes":limits["parent_file_bytes"],
        "child_individual_file_cap_bytes":limits["file_bytes"],
        "no_archive_created_by_this_supervisor":True,
        "new_compiler_or_linker_calls":0,
        "original_cloud_unknown_is_not_reclassified":True,
        "deliberate_crash_or_fault_injection":False}
    try:
        manifest_pin = exact_write(root / "OUTPUT_MANIFEST.json", collection, 262144)
        launch_pin = exact_write(root / "LAUNCH_RESULT.json", launch, 262144)
        completion = {"scientific_key":KEY, "passed":passed, "launch_result":launch_pin,
                      "output_manifest":manifest_pin, "actual_files":len(collection["files"]),
                      "actual_bytes":sum(x["bytes"] for x in collection["files"].values()),
                      "collection_complete":collection["all_bytes_verified"]}
        completion_pin = exact_write(root / "COMPLETION.json", completion, 262144)
        require(observed_bytes(root) <= limits["all_output_bytes"], "whole final output cap")
        print(json.dumps({"passed":passed, "completion":completion_pin,
                          "root":str(root)}, sort_keys=True))
    except BaseException as exc:
        passed = False
        sys.stderr.write("parent terminal evidence failure: " + type(exc).__name__ + "\n")
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())

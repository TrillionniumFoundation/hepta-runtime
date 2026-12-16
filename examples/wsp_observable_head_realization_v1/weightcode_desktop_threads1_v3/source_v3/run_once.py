# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One explicit thread-one SCAN adaptation; original numerical program and deadline remain fixed."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import HERE, ROOT, fsync_dir, manifest_directory, pin, python_identity, read_json
from common import require, save_new, verify_asset_receipt, verify_package
from environment_binding import closure
from result_audit import audit
from pidfd_libc import PidfdBridge
from prepare_output import OUTPUT, prepare_output, verify_timeout_history

STOP = None
PIDFD = None
ATTEMPT = ROOT / "attempt_threads1_v3"


def interrupted(signum, frame):
    global STOP
    STOP = signum


def direct_children():
    path = Path("/proc") / str(os.getpid()) / "task" / str(os.getpid()) / "children"
    values = [int(x) for x in path.read_text().split()]
    require(len(values) <= 64, "unexpected number of owned children")
    return values


def child_identity(pid):
    text = (Path("/proc") / str(pid) / "stat").read_text()
    fields = text[text.rindex(")") + 2:].split()
    return int(fields[1]), fields[19]  # ppid, start ticks (stat fields 4 and 22)


def reap_remaining(seconds=10):
    end = time.monotonic() + seconds
    killed, reaped, errors = [], [], []
    while time.monotonic() < end:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                pid = 0
            if pid == 0:
                break
            reaped.append({"pid": pid, "wait_status": status})
        children = direct_children()
        if not children:
            return {"all_children_reaped": True, "signals": killed, "reaped": reaped, "errors": errors}
        for pid in children:
            fd = None
            try:
                fd = PIDFD.open_process(pid)
                ppid, ticks = child_identity(pid)
                require(ppid == os.getpid(), "pid is no longer owned by this subreaper")
                PIDFD.kill_owned(fd)
                killed.append({"pid": pid, "start_ticks": ticks, "signal": "SIGKILL"})
            except ProcessLookupError:
                pass
            except FileNotFoundError:
                pass
            except BaseException as error:
                errors.append({"type": type(error).__name__, "message": str(error)[:400]})
            finally:
                if fd is not None:
                    os.close(fd)
        time.sleep(0.02)
    return {"all_children_reaped": not direct_children(), "signals": killed, "reaped": reaped, "errors": errors}


def child_limits():
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (8 << 30, 8 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (350, 351))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 << 20, 256 << 20))


def main():
    global PIDFD
    owner_started = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--environment-sha256", required=True)
    args = parser.parse_args()
    require(len(args.environment_sha256) == 64 and all(x in "0123456789abcdef" for x in args.environment_sha256),
            "exact root-reviewed environment SHA is required")
    source_seal = verify_package()
    image = python_identity()
    require(sys.platform == "linux", "Linux pidfd/subreaper interfaces are required")
    PIDFD = PidfdBridge()
    pidfd_capability = PIDFD.self_check()
    require(0 in os.sched_getaffinity(0), "frozen CPU 0 unavailable")
    os.sched_setaffinity(0, {0})
    for kind, needed in ((resource.RLIMIT_AS, 8 << 30), (resource.RLIMIT_FSIZE, 256 << 20),
                         (resource.RLIMIT_CPU, 351)):
        hard = resource.getrlimit(kind)[1]
        require(hard == resource.RLIM_INFINITY or hard >= needed, "inherited hard resource limit is insufficient")
    environment_path = ROOT / "ENVIRONMENT_BINDING.json"
    require(pin(environment_path, 8 << 20)["sha256"] == args.environment_sha256, "environment binding SHA differs")
    binding = read_json(environment_path, 8 << 20)
    require(binding["numpy_version"] == "2.5.4" and binding["status"] == "METADATA_ONLY", "runtime binding not ready")
    require(binding["environment_closure"] == closure(ROOT / "venv"), "installed runtime changed")
    assets_before = verify_asset_receipt()
    history_before = verify_timeout_history()
    require(not OUTPUT.exists() and not OUTPUT.is_symlink(), "new output namespace already exists")
    ATTEMPT.mkdir(mode=0o700, exist_ok=False)
    fsync_dir(ATTEMPT.parent)
    save_new(ATTEMPT / "PIDFD_PREFLIGHT.json", pidfd_capability)
    save_new(ATTEMPT / "HISTORICAL_FAILURE_BINDING.json", history_before)
    input_copy = prepare_output(ATTEMPT)
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(36, 1, 0, 0, 0) == 0, "PR_SET_CHILD_SUBREAPER failed")
    value = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(value), 0, 0, 0) == 0 and value.value == 1, "subreaper readback failed")
    require(not direct_children(), "unexpected pre-existing child")
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, interrupted)
    argv = [str(ROOT / "venv" / "bin" / "python"), "-I", "-B", "-u",
            str(HERE / "reproduce_threads1.py"), "--out", str(OUTPUT)]
    env = {"PATH": str(ROOT / "venv" / "bin") + ":/usr/bin:/bin",
           "LANG": "C.UTF-8", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
           "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1", "MKL_NUM_THREADS": "1",
           "HF_ENDPOINT": "https://huggingface.co"}
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    started = time.monotonic()
    receipt = {"schema": "hepta.weightcode_scan.single_replay_owner_threads1_v3", "argv": argv,
               "pidfd_capability": pidfd_capability,
               "pidfd_preflight": pin(ATTEMPT / "PIDFD_PREFLIGHT.json"),
               "historical_failed_H_job_identifier_as_reported": "1a27d6e4940-10ced-1fb3d",
               "numerical_thread_amendment": True, "exact_old_result_inheritance": False,
               "historical_failure_binding": pin(ATTEMPT / "HISTORICAL_FAILURE_BINDING.json"),
               "original_inputs_byte_copy": input_copy,
               "output_root": str(OUTPUT), "old_output_root_preserved": str(ROOT / "paper_out"),
               "source_seal": source_seal, "environment": pin(environment_path, 8 << 20),
               "assets_before": assets_before, "python": image, "affinity": [0],
               "command_wall_cap_seconds": 360, "upstream_program_wall_cap_seconds": 300,
               "original_program_threads": 4, "new_configured_program_threads": 1,
               "launch_attempted": False, "started_confirmed": False,
               "returncode": None, "interruption_signal": None, "status": "PREPARED",
               "new_llm_calls": 0, "new_optimizer_calls": 0, "new_training": 0}
    save_new(ATTEMPT / "STARTED.json", receipt)
    proc = None
    try:
        with open(ATTEMPT / "stdout.txt", "xb") as stdout, open(ATTEMPT / "stderr.txt", "xb") as stderr:
            receipt["launch_attempted"] = True
            proc = subprocess.Popen(argv, cwd=ROOT / "upstream", env=env, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, start_new_session=True, preexec_fn=child_limits)
            receipt["started_confirmed"] = True
            receipt["pid"] = proc.pid
            save_new(ATTEMPT / "LAUNCHED.json", receipt)
            while proc.poll() is None and STOP is None and time.monotonic() - started < 360:
                time.sleep(0.05)
            if proc.poll() is None:
                receipt["status"] = "INTERRUPTED" if STOP is not None else "COMMAND_TIMEOUT"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                receipt["returncode"] = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                receipt["status"] = "DIRECT_CHILD_REAP_TIMEOUT"
            stdout.flush()
            stderr.flush()
            os.fsync(stdout.fileno())
            os.fsync(stderr.fileno())
    except BaseException as error:
        receipt["status"] = "OWNER_OR_LAUNCH_ERROR"
        receipt["error"] = {"type": type(error).__name__, "message": str(error)[:4000]}
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                receipt["returncode"] = proc.wait(timeout=5)
            except BaseException as cleanup_error:
                receipt["direct_cleanup_error"] = {"type": type(cleanup_error).__name__,
                                                    "message": str(cleanup_error)[:1000]}
    finally:
        receipt["interruption_signal"] = STOP
        receipt["descendant_cleanup"] = reap_remaining(10)
        receipt["elapsed_command_and_reap_seconds"] = time.monotonic() - started
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        receipt["observed_children_cpu_seconds"] = usage.ru_utime + usage.ru_stime
    try:
        receipt["assets_after"] = verify_asset_receipt()
        receipt["assets_unchanged"] = receipt["assets_after"] == assets_before
        receipt["environment_unchanged"] = binding["environment_closure"] == closure(ROOT / "venv")
        receipt["source_seal_after"] = verify_package()
        receipt["history_after"] = verify_timeout_history()
        receipt["historical_files_unchanged"] = receipt["history_after"] == history_before
        custody = manifest_directory(OUTPUT)
        save_new(ATTEMPT / "ORIGINAL_OUTPUT_MANIFEST.json", custody)
        receipt["original_output_manifest"] = pin(ATTEMPT / "ORIGINAL_OUTPUT_MANIFEST.json")
        cleanup = receipt["descendant_cleanup"]
        if (receipt["status"] == "PREPARED" and receipt["returncode"] == 0 and STOP is None
                and cleanup["all_children_reaped"] and not cleanup["signals"] and not cleanup["errors"]
                and receipt["assets_unchanged"] and receipt["environment_unchanged"]
                and receipt["historical_files_unchanged"]):
            result = audit(OUTPUT)
            save_new(ATTEMPT / "RESULT_AUDIT.json", result)
            receipt["result_audit"] = pin(ATTEMPT / "RESULT_AUDIT.json")
            receipt["status"] = result["status"]
        elif receipt["status"] == "PREPARED":
            receipt["status"] = "FAILED_OR_UNRESOLVED"
    except BaseException as error:
        receipt["status"] = "FINALIZATION_FAILED"
        receipt["finalization_error"] = {"type": type(error).__name__, "message": str(error)[:4000]}
    receipt["elapsed_total_seconds"] = time.monotonic() - started
    receipt["elapsed_owner_including_preflight_seconds"] = time.monotonic() - owner_started
    receipt["stdout"] = pin(ATTEMPT / "stdout.txt") if (ATTEMPT / "stdout.txt").exists() else None
    receipt["stderr"] = pin(ATTEMPT / "stderr.txt") if (ATTEMPT / "stderr.txt").exists() else None
    save_new(ATTEMPT / "OWNER_RECEIPT.json", receipt)
    print(json.dumps({"status": receipt["status"], "receipt": pin(ATTEMPT / "OWNER_RECEIPT.json"),
                      "returncode": receipt["returncode"], "cleanup": receipt["descendant_cleanup"]}, sort_keys=True))
    return 0 if receipt["status"] == "PASS_PUBLISHED_PROGRAM_NUMERICAL_REPLAY" else 1


if __name__ == "__main__":
    raise SystemExit(main())

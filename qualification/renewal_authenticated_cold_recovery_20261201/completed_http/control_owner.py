# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Single create-only public lifecycle control using the unchanged qualified P_ALL owner."""
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import shutil
import sys
import time

import control_support as C
import cold_artifacts


def main():
    C.require(len(sys.argv) == 4 and sys.dont_write_bytecode, "REQUEST REQUEST_SHA PROTOCOL_SHA under -B")
    request_path, request_sha, protocol_sha = sys.argv[1:]
    source = Path(__file__).resolve().parent
    request_raw = C.read(request_path, cap=65536)
    C.require(C.digest(request_raw) == request_sha, "complete request commitment")
    request = json.loads(request_raw)
    root = C.checked_request(request, source, protocol_sha)
    protocol_raw = C.read(source / "PROTOCOL.json", cap=65536)
    C.require(C.digest(protocol_raw) == protocol_sha, "complete protocol commitment")
    protocol = json.loads(protocol_raw)
    C.require(protocol["status"] == "SEALED_FOR_ONE_PUBLIC_COMPLETED_COLD_RECONCILE", "DRAFT has no execution authority")
    for name, pin in protocol["source_files"].items():
        relative = Path(name)
        C.require(not relative.is_absolute() and ".." not in relative.parts, "bound source member")
        C.read(source / relative, pin, cap=131072)
    C.read(request["runtime"], protocol["runtime"], cap=32 << 20)
    C.require(os.access(request["runtime"], os.X_OK), "qualified root ELF executable")
    C.require(shutil.disk_usage(root.parent).free >= 128 << 20, "fixed storage admission floor")
    C.require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, "default SIGCHLD")
    # Keep the original supervisor's inherited 485-second hard ceiling available
    # to its one fork; the worker and its three servers lower their own limits.
    resource.setrlimit(resource.RLIMIT_CPU, (15, 485))
    signal.signal(signal.SIGXCPU, signal.SIG_DFL)
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    root.mkdir(mode=0o700, exist_ok=False)
    wall = time.monotonic()
    C.put(root / "REQUEST.json", request_raw)
    C.put(root / "PROTOCOL.json", protocol_raw)
    provenance = dict(request_sha256=request_sha, protocol_sha256=protocol_sha,
        schema="hepta-public-completed-cold-launch-v1", root_elf=protocol["runtime"],
        source_files=protocol["source_files"], exactly_one_worker=True,
        original_model_calls=0, permission_scope="Isolated newly generated public fixture and private operator credentials")
    C.save(root / "CLAIM_BEFORE_WORKER.json", provenance)
    spec = importlib.util.spec_from_file_location("_qualified_cold_group", source / "vendor/owned_process.py")
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    process, result, archive, error = None, None, None, None

    def completion_budget():
        own = resource.getrusage(resource.RUSAGE_SELF)
        cpu = own.ru_utime + own.ru_stime + (process or {}).get("waited_cpu_seconds", 0)
        C.require(cpu <= 90 and time.monotonic() - wall <= 210, "whole owner completion budget exceeded")

    try:
        argv = [sys.executable, "-B", str(source / "run_control.py"), request_path, request_sha, protocol_sha]
        _, process = owner.supervise(argv, root / "owner", provenance,
            environment={"PATH": os.environ.get("PATH", "/usr/bin:/bin")}, run_wall=180, cleanup_wall=15)
        C.require(process["cleanup_certain"] is True and process["process_group_terminated"] is True
                  and process["child_reaped"] is True and owner.no_children(), "unknown writer: no result/archive traversal")
        for name, pin in protocol["source_files"].items():
            C.read(source / name, pin, cap=131072)
        C.read(request["runtime"], protocol["runtime"], cap=32 << 20)
        result_path = root / "control/RESULT.json"
        if result_path.exists():
            result = json.loads(C.read(result_path, cap=65536))
            C.require(result.get("protocol_sha256") == protocol_sha, "worker result protocol")
        complete = (process["terminal"] == "SUCCEEDED" and process["child_exit_code"] == 0
                    and process["scientific_cost_complete"] is True and result is not None
                    and result.get("status") == "COMPLETE" and result.get("cleanup_certain") is True)
        C.save(root / "PREPACK.json", dict(control_complete=complete, cleanup_certain=True,
            process_receipt=C.digest(C.read(root / "owner/PROCESS_RESULT.json", cap=65536)),
            worker_result_present=result is not None, original_model_calls=0))
        completion_budget()
        archive = cold_artifacts.package(root, process, complete, completion_budget)
        completion_budget()
        C.require(complete, "owned control failed; complete original failure prefix retained")
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=C.digest(str(exc).encode()))
    usage = resource.getrusage(resource.RUSAGE_SELF)
    known = process is not None and process.get("cleanup_certain") is True and process.get("process_group_terminated") is True
    complete = error is None and known and archive is not None
    final = dict(schema="hepta-public-completed-cold-owner-v1", status="COMPLETE" if complete else "FAILED_OR_UNKNOWN",
        protocol_sha256=protocol_sha, request_sha256=request_sha, cleanup_certain=known,
        error=error, worker_process=process, worker_result_status=None if result is None else result.get("status"),
        archive=archive, no_automatic_retry=True, original_model_calls=0,
        own_cpu_cumulative=usage.ru_utime + usage.ru_stime,
        wall_before_final_receipt=time.monotonic() - wall,
        after_final_receipt_tail_measured=False,
        cost_scope="Owner self and complete worker wait4 are disjoint; worker totals include its reaped HTTP servers. External wait4, if retained, includes both and is not added.",
        interrupted_publication_qualified=False, fixed_b_cold_recovery_qualified=False,
        live_rollback_qualified=False, production_adoption=False)
    C.save(root / "OWNER_FINAL.json", final)
    raise SystemExit(0 if complete else 1)


if __name__ == "__main__":
    main()

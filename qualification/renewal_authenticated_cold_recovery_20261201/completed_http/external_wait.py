# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One external wait4 observer. The sealed P_ALL owner, not this observer, owns cleanup."""
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback

import control_support as C


def main():
    C.require(len(sys.argv) == 5 and sys.dont_write_bytecode, "REQUEST SHA PROTOCOL_SHA NEW_EXTERNAL_ROOT under -B")
    request_path, request_sha, protocol_sha, external = sys.argv[1:]
    source = Path(__file__).resolve().parent
    raw = C.read(request_path, cap=65536)
    C.require(C.digest(raw) == request_sha, "complete private request")
    request = json.loads(raw)
    C.checked_request(request, source, protocol_sha)
    proto_raw = C.read(source / "PROTOCOL.json", cap=65536)
    C.require(C.digest(proto_raw) == protocol_sha, "complete protocol")
    protocol = json.loads(proto_raw)
    C.require(protocol["status"] == "SEALED_FOR_ONE_PUBLIC_COMPLETED_COLD_RECONCILE", "DRAFT has no execution authority")
    for name, pin in protocol["source_files"].items():
        C.read(source / name, pin, cap=131072)
    out = Path(external)
    C.require(out.is_absolute() and out.parent == source.parent
              and out.name == "external_completed_http_once_v1", "unique external sibling")
    try:
        os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        pass
    else:
        raise RuntimeError("fresh external observer must have ECHILD")
    out.mkdir(mode=0o700, exist_ok=False)
    argv = [sys.executable, "-B", str(source / "control_owner.py"), request_path, request_sha, protocol_sha]
    C.save(out / "CLAIM_BEFORE_FORK.json", dict(argv=argv, request_sha256=request_sha,
        protocol_sha256=protocol_sha, one_new_public_control=True, no_automatic_retry=True))
    stdout, stderr = (out / "STDOUT.log").open("xb"), (out / "STDERR.log").open("xb")
    result = dict(schema="hepta-public-cold-external-wait-v1", reaped=False, exit_code=None,
                  waited_cpu_seconds=None, cleanup_claim_from_waiter=False, error=None)
    wall, cpu = time.monotonic(), time.process_time()
    try:
        pid = os.fork()
        if pid == 0:
            try:
                os.dup2(stdout.fileno(), 1)
                os.dup2(stderr.fileno(), 2)
                resource.setrlimit(resource.RLIMIT_CPU, (480, 485))
                os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
                os.execve(sys.executable, argv, {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "PYTHONDONTWRITEBYTECODE": "1"})
            except BaseException:
                traceback.print_exc(file=sys.stderr)
                os._exit(125)
        result["pid"] = pid
        got, status, usage = os.wait4(pid, 0)
        C.require(got == pid, "exact external waited owner")
        result.update(reaped=True, exit_code=os.waitstatus_to_exitcode(status),
                      waited_cpu_seconds=usage.ru_utime + usage.ru_stime)
    except BaseException as exc:
        result["error"] = dict(type=type(exc).__name__, message_sha256=C.digest(str(exc).encode()))
    finally:
        for stream in (stdout, stderr):
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
        result.update(wall_seconds=time.monotonic() - wall, observer_cpu_seconds=time.process_time() - cpu,
            cost_scope="Complete outer wait4 includes owner and its fully waited descendants; all nested receipts are not added again.",
            no_automatic_retry=True, source_original_models=0)
        C.save(out / "EXTERNAL_WAIT.json", result)
    raise SystemExit(0 if result["reaped"] and result["exit_code"] == 0 else 1)


if __name__ == "__main__":
    main()

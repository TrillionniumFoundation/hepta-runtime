# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One frozen synthetic readback-control qualification; no cloud calls."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import signal
import socket
import subprocess
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def put(path, raw):
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--protocol-sha256", required=True)
    args = p.parse_args()
    started = time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS, (512*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CPU, (10,10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    signal.alarm(15)
    raw = (HERE/"PROTOCOL.json").read_bytes()
    assert sha(raw) == args.protocol_sha256, "protocol identity"
    protocol = json.loads(raw)
    for name, identity in protocol["sources"].items():
        value = (HERE/name).read_bytes()
        assert len(value) == identity["bytes"] and sha(value) == identity["sha256"], name
    out = HERE.parent/"qualification_v2"
    out.mkdir(mode=0o700, exist_ok=False)
    put(out/"ATTEMPT.json", json.dumps({
        "schema": "folded-base64-control-attempt-v2",
        "protocol_sha256": args.protocol_sha256,
        "provider_or_scientific_calls": 0,
    }, sort_keys=True).encode()+b"\n")
    guards = {"socket_attempts":0, "child_attempts":0}
    def no_socket(*args, **kwargs):
        guards["socket_attempts"] += 1
        raise RuntimeError("real socket forbidden")
    def no_child(*args, **kwargs):
        guards["child_attempts"] += 1
        raise RuntimeError("real child forbidden")
    socket.socket = no_socket
    subprocess.Popen = no_child
    sys.path.insert(0, str(HERE))
    try:
        import test_readback_folding
        output = io.StringIO()
        suite = unittest.defaultTestLoader.loadTestsFromModule(test_readback_folding)
        result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
        log = output.getvalue().encode()
        put(out/"unittest.txt", log)
        receipt = {
            "schema": "folded-base64-control-qualification-v2",
            "status": "PASS" if result.wasSuccessful() and result.testsRun == 18
                      and not any(guards.values()) else "FAIL",
            "tests_run": result.testsRun, "failures": len(result.failures),
            "errors": len(result.errors), "skips": len(result.skipped),
            "protocol_sha256": args.protocol_sha256,
            "python": sys.version, "executable": sys.executable,
            "affinity": sorted(os.sched_getaffinity(0)),
            "elapsed_before_result_seconds": time.monotonic()-started,
            "log": {"bytes":len(log),"sha256":sha(log)},
            "fake_contents_calls": dict(test_readback_folding.COUNTS),
            "forbidden_attempts": guards,
            "real_provider_calls":0, "native_model_solver_DP":0,
            "scope":"Synthetic <=256-byte payloads; old 24 tests are not rerun. No live cloud inference or installation.",
        }
        put(out/"RESULT.json", json.dumps(receipt, sort_keys=True, indent=2).encode()+b"\n")
        signal.alarm(0)
        print(json.dumps(receipt,sort_keys=True))
        return 0 if receipt["status"] == "PASS" else 1
    except BaseException as exc:
        put(out/"FAILURE.json", json.dumps({
            "status":"FAIL","type":type(exc).__name__,
            "forbidden_attempts":guards,"real_provider_calls":0,
            "no_retry":True,
        },sort_keys=True).encode()+b"\n")
        raise

if __name__ == "__main__":
    raise SystemExit(main())

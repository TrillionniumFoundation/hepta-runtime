#!/usr/bin/env python3
"""Bounded actual-worker isolation and source refusal probes; no real model fits."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import time


def invoke(binary, frame=None, seal=True, pipe=False, mode="--source-stdio-v1"):
    started = time.perf_counter()
    if frame is None or pipe:
        result = subprocess.run([str(binary), mode], input=frame or b"",
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=10, check=False)
    else:
        fd = os.memfd_create("wsp-public-refusal-probe", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            with os.fdopen(os.dup(fd), "wb") as writer:
                writer.write(frame)
                writer.flush()
            if seal:
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL |
                            fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_WRITE)
            os.lseek(fd, 0, os.SEEK_SET)
            readonly = os.open("/proc/self/fd/" + str(fd), os.O_RDONLY | os.O_CLOEXEC)
            try:
                result = subprocess.run([str(binary), "--source-stdio-v1"], stdin=readonly,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=10, check=False)
            finally:
                os.close(readonly)
        finally:
            os.close(fd)
    if len(result.stdout) > 192 * 1024 or len(result.stderr) > 64 * 1024:
        raise ValueError("worker probe exceeded output bounds")
    return result, time.perf_counter() - started


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    positive, seconds = invoke(binary, mode="--worker-isolation-probe-v1")
    if positive.returncode != 0:
        raise ValueError("actual worker isolation probe failed: " + positive.stderr.decode())
    record = json.loads(positive.stdout)
    for name in ("file_open_denied", "network_denied", "process_creation_denied"):
        if record.get(name) is not True:
            raise ValueError("missing actual isolation probe " + name)
    parent = bytes(3_286_207)
    basis = b"unit"
    frame = b"WSPCMP01" + struct.pack("<QQ", len(parent), len(basis)) + b"a" * 64 + parent + basis
    cases = [("pipe_is_not_sealed_descriptor", frame, True, True),
             ("unsealed_readonly_descriptor", frame, False, False),
             ("unrecognized_original", frame, True, False),
             ("bad_magic", b"X" + frame[1:], True, False),
             ("bad_attempt", frame[:24] + b"G" + frame[25:], True, False)]
    results = []
    for name, payload, seal, pipe in cases:
        result, elapsed = invoke(binary, payload, seal, pipe)
        if result.returncode == 0 or result.stdout:
            raise ValueError("worker accepted or published an invalid case: " + name)
        results.append({"case": name, "refused": True, "exit_code": result.returncode,
                        "seconds": elapsed,
                        "stderr_sha256": hashlib.sha256(result.stderr).hexdigest()})
    result = {"schema": "hepta.native-compiler.worker-probes.v1", "all_pass": True,
              "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "isolation": record, "isolation_seconds": seconds, "refusals": results,
              "worker_processes": 6, "real_parent_compilations": 0,
              "held_forwards": 0, "promotion": False}
    with args.output.open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

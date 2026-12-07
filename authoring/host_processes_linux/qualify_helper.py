#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the standalone native process owner against live Linux /proc."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def require(value, detail):
    if not value:
        raise AssertionError(detail)


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def frame(after=0, limit=64):
    return struct.pack("<4Q", int.from_bytes(b"HPNQ0001", "little"), after, limit, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "helper", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    helper = args.helper.resolve(strict=True)
    original = args.runtime.resolve(strict=True) / "src/mcp/runtime/process_ops.py"
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    before = {"executable": PIN(helper), "original": PIN(original), "observer": PIN(Path(__file__))}
    namespace = {"__name__": "unchanged_original_process_helper"}
    exec(compile(original.read_bytes(), str(original), "exec"), namespace)
    report = dict(schema="hepta.runtime.host-processes-linux.helper-execution.v1",
        status="RUNNING", inputs=before, runtime_python_required=False, runtime_rust_required=False,
        public_route_qualified=False, production_activated=False, whole_runtime_replaced=False, cases=[])

    def run(name, request, *, command=None, partial=False):
        folder = out / name
        folder.mkdir()
        (folder / "request.bin").write_bytes(request)
        argv = command or [str(helper)]
        started = int(time.time() * 1000)
        if partial:
            child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for byte in request:
                child.stdin.write(bytes([byte]))
                child.stdin.flush()
            child.stdin.close()
            child.stdin = None
            stdout, stderr = child.communicate(timeout=20)
            code = child.returncode
        else:
            child = subprocess.run(argv, input=request, capture_output=True, timeout=20)
            stdout, stderr, code = child.stdout, child.stderr, child.returncode
        ended = int(time.time() * 1000)
        (folder / "stdout.bin").write_bytes(stdout)
        (folder / "stderr.bin").write_bytes(stderr)
        result = dict(exit_code=code, started_unix_ms=started, ended_unix_ms=ended,
                      request=PIN(folder / "request.bin"), stdout=PIN(folder / "stdout.bin"),
                      stderr=PIN(folder / "stderr.bin"), partial_stdin=partial)
        save(folder / "execution.json", result)
        return code, stdout, stderr, started, ended

    def record(name, **details):
        report["cases"].append(dict(name=name, passed=True, **details))
        save(out / "report.json", report)
        print("NATIVE_HELPER_PASS", name, flush=True)

    def checked_value(result):
        code, stdout, stderr, started, ended = result
        require(code == 0 and not stderr, (code, stderr))
        value = json.loads(stdout)
        require(set(value) == {"processes", "has_more", "next_after_pid", "snapshot_atomic", "sampled_at_unix_ms"}, value)
        require(value["snapshot_atomic"] is False, value)
        require(started <= value["sampled_at_unix_ms"] <= ended, value)
        for process in value["processes"]:
            require(set(process) == {"pid", "uid", "name", "identity"}, process)
        return value

    save(out / "report.json", report)
    sentinel = subprocess.Popen(["/bin/sleep", "40"])
    try:
        pid = os.getpid()
        expected = namespace["list_processes"](dict(after_pid=pid-1, limit=1))
        require(expected["processes"][0]["pid"] == pid and expected["has_more"], expected)
        for limit in (0, 1):
            label = f"live-own-identity-limit-{limit}"
            value = checked_value(run(label, frame(pid-1, limit)))
            selected = dict(value)
            selected["sampled_at_unix_ms"] = expected["sampled_at_unix_ms"]
            require(selected == expected, (selected, expected))
            save(out / label / "original.json", expected)
            record(label, identity=value["processes"][0]["identity"])
        for limit in (0, 1, 7, 64, 128, 65535):
            label = f"live-empty-after-max-limit-{limit}"
            value = checked_value(run(label, frame(0xFFFFFFFF, limit)))
            expected = namespace["list_processes"](dict(after_pid=0xFFFFFFFF, limit=limit))
            expected["sampled_at_unix_ms"] = value["sampled_at_unix_ms"]
            require(value == expected, (value, expected))
            record(label)
        value = checked_value(run("partial-stdin", frame(pid-1, 1), partial=True))
        require(value["processes"][0]["pid"] == pid, value)
        record("partial-stdin")
        malformed = [(f"short-{size}", frame()[:size]) for size in (0, 1, 8, 16, 24, 31)]
        malformed += [("trailing", frame()+b"x"), ("magic", b"x"+frame()[1:]),
                      ("after-overflow", frame(1 << 32)),
                      ("reserved", frame()[:-8]+struct.pack("<Q", 1))]
        for label, request in malformed:
            code, stdout, stderr, _, _ = run(label, request)
            require(code == 64 and not stdout and not stderr, (label, code, stdout, stderr))
            record(label)
        code, stdout, stderr, _, _ = run("extra-argument", frame(), command=[str(helper), "unused"])
        require(code == 64 and not stdout and not stderr, (code, stdout, stderr))
        record("extra-argument")
        tracer = shutil.which("strace")
        require(tracer is not None, "actual syscall observer is required")
        trace = out / "native-helper.strace"
        value = checked_value(run("syscall-observed", frame(pid-1, 1), command=[tracer, "-qq", "-f",
            "-s", "512", "-e", "trace=execve,clone,fork,vfork,openat,close,getdents64,fstat,clock_gettime",
            "-o", str(trace), str(helper)]))
        observed = trace.read_text()
        require(observed.count("execve(") == 1 and str(helper) in observed, observed)
        require(all(word not in observed for word in ("clone(", "fork(", "vfork(")), observed)
        require(all(word in observed for word in ("openat(", "close(", "getdents64(", "fstat(", "clock_gettime(")), observed)
        require(value["processes"][0]["pid"] == pid, value)
        record("syscall-observed", trace=PIN(trace), execve_count=1, child_creation_count=0)
        require(before == {"executable": PIN(helper), "original": PIN(original), "observer": PIN(Path(__file__))},
                "helper qualification inputs changed")
        report["status"] = "NATIVE_HELPER_PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        sentinel.terminate()
        sentinel.wait(timeout=5)
        save(out / "report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), output=str(out))))


if __name__ == "__main__":
    main()

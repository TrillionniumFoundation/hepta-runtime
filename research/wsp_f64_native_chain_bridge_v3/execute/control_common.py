# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded source/custody helpers; no model, native gate, provider or network call."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import subprocess
import time

def need(ok, label):
    if not ok:
        raise RuntimeError(label)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "DUPLICATE_JSON_KEY")
        out[key] = value
    return out

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"

def pin(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}

def signature(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)

def identity(path, cap=67108864, expected=None, data=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "REAL_ABSOLUTE_INPUT")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    h = hashlib.sha256()
    parts = [] if data else None
    count = 0
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= cap, "BOUNDED_REGULAR_INPUT")
        while True:
            raw = os.read(fd, min(1048576, cap + 1 - count))
            if not raw:
                break
            count += len(raw)
            need(count <= cap, "INPUT_CAP")
            h.update(raw)
            if data:
                parts.append(raw)
        after = os.fstat(fd)
        need(signature(before) == signature(after) and count == before.st_size, "INPUT_CHANGED")
    finally:
        os.close(fd)
    value = {"bytes": count, "sha256": h.hexdigest()}
    if expected is not None:
        need(value["sha256"] == expected["sha256"] and
             ("bytes" not in expected or value["bytes"] == expected["bytes"]), "INPUT_PIN:" + str(path))
    return (value, b"".join(parts)) if data else value

def bounded_json(role, cap=4194304):
    _, raw = identity(role["path"], cap, role, True)
    return parse(raw)

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def safe_relative(value):
    path = Path(value)
    need(value and not path.is_absolute() and ".." not in path.parts and "." not in path.parts, "RELATIVE_PATH")
    return path

def save(root, relative, raw):
    path = root / safe_relative(relative)
    need(type(raw) is bytes and len(raw) <= 16777216, "SMALL_CONTROL_FILE")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    need(path.parent.resolve() == path.parent, "REAL_DESTINATION_PARENT")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, "COMPLETE_WRITE")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    syncdir(path.parent)
    identity(path, len(raw), pin(raw))
    return {"path": str(path), **pin(raw)}

def copy_exact(source, destination, expected):
    need(not destination.exists() and not destination.is_symlink(), "CREATE_ONLY_DESTINATION")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    need(destination.parent.resolve() == destination.parent, "REAL_DESTINATION_PARENT")
    src = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    dst = None
    try:
        before = os.fstat(src)
        need(stat.S_ISREG(before.st_mode) and before.st_size == expected["bytes"], "SOURCE_SIZE")
        dst = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o700 if before.st_mode & 0o111 else 0o600)
        h = hashlib.sha256()
        size = 0
        while True:
            block = os.read(src, 1048576)
            if not block:
                break
            size += len(block)
            need(size <= expected["bytes"], "COPY_CAP")
            h.update(block)
            view = memoryview(block)
            while view:
                written = os.write(dst, view)
                need(written > 0, "COPY_WRITE")
                view = view[written:]
        need(signature(before) == signature(os.fstat(src)), "SOURCE_CHANGED")
        need(size == expected["bytes"] and h.hexdigest() == expected["sha256"], "SOURCE_COMPLETE_PIN")
        os.fsync(dst)
    finally:
        os.close(src)
        if dst is not None:
            os.close(dst)
    syncdir(destination.parent)
    identity(destination, expected["bytes"], expected)

def inventory(root, expected):
    names = set()
    count = 0
    for path in root.rglob("*"):
        count += 1
        need(count <= 30000 and not path.is_symlink(), "BOUNDED_NO_SYMLINK_TREE")
        if path.is_file():
            names.add(path.relative_to(root).as_posix())
        else:
            need(path.is_dir(), "NO_SPECIAL_FILE")
    need(names == set(expected), "EXACT_SOURCE_MEMBER_SET")
    total = 0
    for name, wanted in sorted(expected.items()):
        total += identity(root / safe_relative(name), 67108864, wanted)["bytes"]
    return {"files": len(names), "bytes": total}

def memory_available():
    return next(int(x.split()[1]) * 1024 for x in Path("/proc/meminfo").read_text().splitlines()
                if x.startswith("MemAvailable:"))

def initialize_owner(cpu, soft_cpu, hard_cpu, soft_as, hard_as):
    need(cpu in os.sched_getaffinity(0), "CPU_AFFINITY")
    os.sched_setaffinity(0, {cpu})
    resource.setrlimit(resource.RLIMIT_CPU, (soft_cpu, hard_cpu))
    resource.setrlimit(resource.RLIMIT_AS, (soft_as, hard_as))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (536870912, 536870912))
    lib = ctypes.CDLL(None, use_errno=True)
    need(lib.prctl(36, 1, 0, 0, 0) == 0, "CHILD_SUBREAPER")
    return lib

def children():
    found = set()
    for path in Path("/proc/self/task").glob("*/children"):
        try:
            found.update(int(x) for x in path.read_text().split())
        except FileNotFoundError:
            pass
    return found

def reap():
    rows = []
    limit = time.monotonic() + 10
    while time.monotonic() < limit:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return rows, True
            if not pid:
                break
            rows.append({"pid": pid, "status": status})
        live = children()
        if not live:
            return rows, True
        for pid in live:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.05)
    return rows, not children()

def child_setup(parent, cpu, seconds, space):
    os.setsid()
    os.sched_setaffinity(0, {cpu})
    lib = ctypes.CDLL(None, use_errno=True)
    if lib.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(124)
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    resource.setrlimit(resource.RLIMIT_AS, (space, space))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (536870912, 536870912))

def stop(process):
    if process.poll() is not None:
        return process.wait()
    for sig, seconds in ((signal.SIGTERM, 2), (signal.SIGKILL, 8)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass
        try:
            return process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            pass
    return None

class Runner:
    def __init__(self, out, cpu, deadline, env):
        self.out = out
        self.logs = out / "logs"
        self.logs.mkdir(mode=0o700)
        self.cpu, self.deadline, self.env = cpu, deadline, env
        self.rows, self.adopted = [], []
        self.reaped, self.total_log_bytes = True, 0
        self.active = None

    def run(self, label, argv, cwd, wall, cpu, memory, need_zero=False):
        need(time.monotonic() < self.deadline - 15, "OWNER_TIME_ADMISSION")
        start = time.monotonic()
        so, se = self.logs / (label + ".stdout"), self.logs / (label + ".stderr")
        rc, error = None, None
        with so.open("xb") as stdout, se.open("xb") as stderr:
            try:
                parent = os.getpid()
                self.active = subprocess.Popen(argv, cwd=cwd, env=self.env, stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr,
                    preexec_fn=lambda: child_setup(parent, self.cpu, cpu, memory))
                while self.active.poll() is None:
                    need(time.monotonic() - start <= wall and time.monotonic() < self.deadline - 15, "CHILD_WALL")
                    need(so.stat().st_size <= 33554432 and se.stat().st_size <= 16777216, "CHILD_LOG_CAP")
                    time.sleep(0.1)
                rc = self.active.wait()
            except BaseException as exc:
                error = {"type": type(exc).__name__, "message": str(exc)[:2000]}
            finally:
                if self.active is not None:
                    rc = stop(self.active)
                stdout.flush()
                stderr.flush()
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
        adopted, clean = reap()
        self.adopted.extend(adopted)
        self.reaped = self.reaped and clean and rc is not None
        row = {"label": label, "argv": argv, "returncode": rc, "error": error,
               "stdout": {"path": str(so), **identity(so, 67108864)},
               "stderr": {"path": str(se), **identity(se, 67108864)},
               "wall_seconds": time.monotonic() - start,
               "direct_child_reaped": rc is not None, "descendants_reaped": clean}
        self.rows.append(row)
        self.active = None
        save(self.out, label + ".json", canonical(row))
        self.total_log_bytes += row["stdout"]["bytes"] + row["stderr"]["bytes"]
        need(self.total_log_bytes <= 268435456 and error is None and self.reaped, "PROCESS_OR_LOG_OR_REAP_FAILURE")
        if need_zero:
            need(rc == 0, "NONZERO:" + label)
        return row

    def finish(self):
        if self.active is not None:
            stop(self.active)
        adopted, clean = reap()
        self.adopted.extend(adopted)
        self.reaped = self.reaped and clean
        return self.reaped

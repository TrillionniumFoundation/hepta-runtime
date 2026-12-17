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
import shutil
import stat
import subprocess
import time

LOGICAL_FILE_LIMIT_BYTES = 65 * 1024 * 1024 * 1024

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

def admit_sparse_file_limit():
    # Three unchanged REA tests exercise logical sparse extents above 4 GiB;
    # the largest is 64 GiB + 1. This finite logical-size limit does not reserve
    # or authorize that many physical bytes. Runner retains its 2 GiB disk floor.
    inherited = resource.getrlimit(resource.RLIMIT_FSIZE)
    need(all(value == resource.RLIM_INFINITY or value >= LOGICAL_FILE_LIMIT_BYTES
             for value in inherited), "SPARSE_TEST_INHERITED_FILE_LIMIT")
    resource.setrlimit(resource.RLIMIT_FSIZE,
                       (LOGICAL_FILE_LIMIT_BYTES, LOGICAL_FILE_LIMIT_BYTES))

def initialize_owner(cpu, soft_cpu, hard_cpu, soft_as, hard_as):
    need(cpu in os.sched_getaffinity(0), "CPU_AFFINITY")
    os.sched_setaffinity(0, {cpu})
    resource.setrlimit(resource.RLIMIT_CPU, (soft_cpu, hard_cpu))
    resource.setrlimit(resource.RLIMIT_AS, (soft_as, hard_as))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    admit_sparse_file_limit()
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
    admit_sparse_file_limit()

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
    """Record every attempted command, including launch/cleanup/close failures."""
    def __init__(self, out, cpu, deadline, env):
        self.out = out
        self.logs = out / "logs"
        self.logs.mkdir(mode=0o700)
        self.cpu, self.deadline, self.env = cpu, deadline, env
        self.rows, self.adopted = [], []
        self.reaped, self.total_log_bytes = True, 0
        self.active = None

    @staticmethod
    def error(exc):
        return {"type": type(exc).__name__, "message": str(exc)[:2000]}

    def run(self, label, argv, cwd, wall, cpu, memory, need_zero=False):
        need(time.monotonic() < self.deadline - 15, "OWNER_TIME_ADMISSION")
        need(self.active is None, "NO_UNRESOLVED_PREVIOUS_CHILD")
        start = time.monotonic()
        so, se = self.logs / (label + ".stdout"), self.logs / (label + ".stderr")
        save(self.out, label + ".STARTED.json", canonical({
            "label": label, "argv": argv, "cwd": str(cwd),
            "child_cpu_seconds": cpu, "child_as_bytes": memory,
            "child_logical_file_limit_bytes": LOGICAL_FILE_LIMIT_BYTES,
            "child_wall_seconds": wall, "new_science": 0}))
        row = {"label": label, "argv": argv, "returncode": None,
               "errors": [], "launch_returned": False, "direct_child_reaped": False,
               "descendants_reaped": False, "log_files_closed": False}
        handles = []
        try:
            stdout = so.open("xb"); handles.append(stdout)
            stderr = se.open("xb"); handles.append(stderr)
            parent = os.getpid()
            self.active = subprocess.Popen(
                argv, cwd=cwd, env=self.env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr,
                preexec_fn=lambda: child_setup(parent, self.cpu, cpu, memory))
            row["launch_returned"] = True
            row["pid"] = self.active.pid
            while self.active.poll() is None:
                need(time.monotonic() - start <= wall and
                     time.monotonic() < self.deadline - 15, "CHILD_WALL")
                need(so.stat().st_size <= 33554432 and
                     se.stat().st_size <= 16777216, "CHILD_LOG_CAP")
                need(shutil.disk_usage(self.out).free >= 2147483648,
                     "OWNED_CI_CHILD_2GIB_FREE_DISK_FLOOR")
                time.sleep(0.1)
            row["returncode"] = self.active.wait()
        except BaseException as exc:
            row["errors"].append({"phase": "run", **self.error(exc)})
        finally:
            if self.active is not None:
                try:
                    row["returncode"] = stop(self.active)
                    row["direct_child_reaped"] = row["returncode"] is not None
                except BaseException as exc:
                    row["errors"].append({"phase": "stop_original_child", **self.error(exc)})
            for handle in handles:
                for operation in ("flush", "fsync", "close"):
                    try:
                        if operation == "fsync":
                            os.fsync(handle.fileno())
                        else:
                            getattr(handle, operation)()
                    except BaseException as exc:
                        row["errors"].append({"phase": "log_" + operation, **self.error(exc)})
            row["log_files_closed"] = all(h.closed for h in handles) and len(handles) == 2
            try:
                adopted, clean = reap()
                self.adopted.extend(adopted)
                row["descendants_reaped"] = clean
            except BaseException as exc:
                row["errors"].append({"phase": "reap_original_descendants", **self.error(exc)})
            for label_stream, path in (("stdout", so), ("stderr", se)):
                try:
                    row[label_stream] = {"path": str(path), **identity(path, 536870912)}
                    self.total_log_bytes += row[label_stream]["bytes"]
                except BaseException as exc:
                    row[label_stream] = {"path": str(path), "identity": "NOT_CONFIRMED"}
                    row["errors"].append({"phase": "pin_" + label_stream, **self.error(exc)})
            row["wall_seconds"] = time.monotonic() - start
            self.reaped = self.reaped and row["direct_child_reaped"] and row["descendants_reaped"]
            self.rows.append(row)
            if row["direct_child_reaped"]:
                self.active = None
            save(self.out, label + ".json", canonical(row))
        need(self.total_log_bytes <= 268435456 and not row["errors"] and
             row["log_files_closed"] and self.reaped, "PROCESS_OR_LOG_OR_REAP_FAILURE")
        need(row["stdout"]["bytes"] <= 33554432 and
             row["stderr"]["bytes"] <= 16777216, "FINAL_CHILD_LOG_CAP")
        if need_zero:
            need(row["returncode"] == 0, "NONZERO:" + label)
        return row

    def finish(self):
        errors = []
        if self.active is not None:
            try:
                rc = stop(self.active)
                self.reaped = self.reaped and rc is not None
                if rc is not None:
                    self.active = None
            except BaseException as exc:
                self.reaped = False
                errors.append({"phase": "finish_original_child", **self.error(exc)})
        try:
            adopted, clean = reap()
            self.adopted.extend(adopted)
            self.reaped = self.reaped and clean
        except BaseException as exc:
            self.reaped = False
            errors.append({"phase": "finish_original_descendants", **self.error(exc)})
        self.finish_errors = errors
        return self.reaped


def sealed_here(here, name, expected, cap=16777216):
    _, raw = identity(here / safe_relative(name), cap, expected, True)
    return raw


def source_table(snapshot):
    need(type(snapshot) is dict and set(snapshot) == {"files"} and
         type(snapshot["files"]) is list, "SNAPSHOT_SCHEMA")
    expected = {}
    for row in snapshot["files"]:
        need(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
             "SNAPSHOT_ROW_SCHEMA")
        name = row["path"]
        safe_relative(name)
        need(name not in expected and type(row["bytes"]) is int and
             0 <= row["bytes"] <= 67108864 and
             type(row["sha256"]) is str and len(row["sha256"]) == 64 and
             all(c in "0123456789abcdef" for c in row["sha256"]), "SNAPSHOT_ROW_VALUE")
        expected[name] = row
    need(list(expected) == sorted(expected), "SORTED_SNAPSHOT")
    return expected


def expected_snapshot(expected):
    return canonical({"files": [{"path": name, "bytes": row["bytes"], "sha256": row["sha256"]}
                                for name, row in sorted(expected.items())]})


def protected_originals(cfg):
    return [cfg[name] for name in (
        "old_snapshot", "old_stage", "previous_new25_result", "previous_new25_binary",
        "previous_operator_binary", "matched_clippy_result", "matched_clippy_stderr",
        "tool_metadata")]


def source_environment(cfg, temp_root, target_root):
    env = dict(os.environ)
    for name in list(env):
        if name.startswith(("RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_WRAPPER",
                            "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS",
                            "CARGO_BUILD_RUSTC", "CARGO_TARGET_")):
            env.pop(name, None)
    tool = cfg["tools"]
    env.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0",
               CARGO_TARGET_DIR=str(target_root), CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0", RUSTC=tool["rustc"]["path"],
               CARGO=tool["cargo"]["path"], RUSTFMT=tool["rustfmt"]["path"],
               RUSTUP_SKIP_UPDATE_CHECK="1", RUST_BACKTRACE="0", NO_COLOR="1",
               PATH=str(Path(tool["rustc"]["path"]).parent) + ":/usr/bin:/bin",
               TMPDIR=str(temp_root), TMP=str(temp_root), TEMP=str(temp_root))
    return env

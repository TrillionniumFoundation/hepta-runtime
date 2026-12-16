# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Darwin byte-custody and bounded subprocess helpers. No Runtime/provider calls."""
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import signal
import stat
import subprocess
import time

def need(ok, name):
    if not ok:
        raise RuntimeError(name)

def unique(items):
    result = {}
    for key, value in items:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def signature(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
            value.st_ctime_ns, value.st_nlink, value.st_mode, value.st_uid)

def identity(path, cap, wanted=None, return_bytes=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "REAL_ABSOLUTE_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    digest = hashlib.sha256()
    parts = [] if return_bytes else None
    count = 0
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= cap, "BOUNDED_REGULAR_FILE")
        while True:
            raw = os.read(fd, min(1048576, cap + 1 - count))
            if not raw:
                break
            count += len(raw)
            need(count <= cap, "FILE_BYTE_LIMIT")
            digest.update(raw)
            if return_bytes:
                parts.append(raw)
        need(signature(before) == signature(os.fstat(fd)) and count == before.st_size,
             "FILE_CHANGED_DURING_READ")
    finally:
        os.close(fd)
    need(signature(before) == signature(os.lstat(path)), "FILE_PATH_CHANGED")
    result = {"bytes": count, "sha256": digest.hexdigest()}
    if wanted is not None:
        need(result["sha256"] == wanted["sha256"] and
             ("bytes" not in wanted or result["bytes"] == wanted["bytes"]),
             "FILE_PIN:" + str(path))
    return (result, b"".join(parts)) if return_bytes else result

def json_file(path, cap, wanted=None):
    _, raw = identity(path, cap, wanted, True)
    return parse(raw)

def safe_relative(text):
    need(type(text) is str and text and "\x00" not in text and "\\" not in text,
         "RELATIVE_PATH_TEXT")
    path = Path(text)
    need(not path.is_absolute() and all(x not in ("", ".", "..") for x in text.split("/")),
         "RELATIVE_PATH_COMPONENT")
    return path

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def mkdir(path):
    path = Path(path)
    need(path.parent.resolve(strict=True) == path.parent, "REAL_DIRECTORY_PARENT")
    path.mkdir(mode=0o700)
    syncdir(path.parent)
    need(path.resolve(strict=True) == path and os.lstat(path).st_uid == os.geteuid(),
         "OWNED_REAL_DIRECTORY")

def write_new(path, raw, cap=16777216, mode=0o600):
    path = Path(path)
    need(type(raw) is bytes and len(raw) <= cap and path.is_absolute(), "BOUNDED_WRITE")
    need(path.parent.resolve(strict=True) == path.parent, "REAL_WRITE_PARENT")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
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
    actual = identity(path, cap, pin(raw))
    return {"path": str(path), **actual}

def inventory(root, expected):
    root = Path(root)
    need(root.resolve(strict=True) == root, "REAL_SOURCE_ROOT")
    names = set()
    count = 0
    for path in root.rglob("*"):
        count += 1
        need(count <= 30000 and not path.is_symlink(), "SOURCE_TREE_BOUND_NO_SYMLINK")
        if path.is_file():
            names.add(path.relative_to(root).as_posix())
        else:
            need(path.is_dir(), "SOURCE_TREE_SPECIAL_FILE")
    need(names == set(expected), "EXACT_SOURCE_SET")
    total = 0
    for name in sorted(expected):
        total += identity(root / safe_relative(name), 67108864, expected[name])["bytes"]
    return {"files": len(names), "bytes": total}

def lower_limit(name, soft, hard):
    current_soft, current_hard = resource.getrlimit(name)
    need(current_hard == resource.RLIM_INFINITY or current_hard >= hard, "INHERITED_HARD_LIMIT")
    resource.setrlimit(name, (soft, hard))
    need(resource.getrlimit(name) == (soft, hard), "LIMIT_NOT_APPLIED")

_MEMORY_POLICY = None

def own_limits(cpu_soft, cpu_hard, parent_rss_stop, command_rss_max, file_max):
    """Darwin AS is inherited unchanged; RSS thresholds are sampled, not hard."""
    global _MEMORY_POLICY
    inherited_as = resource.getrlimit(resource.RLIMIT_AS)
    lower_limit(resource.RLIMIT_CPU, cpu_soft, cpu_hard)
    lower_limit(resource.RLIMIT_FSIZE, file_max, file_max)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(resource.getrlimit(resource.RLIMIT_AS) == inherited_as, "INHERITED_AS_CHANGED")
    _MEMORY_POLICY = {"inherited_address_space": [str(x) for x in inherited_as],
        "address_space_action": "PRESERVED_UNCHANGED",
        "parent_rss_stop_bytes": parent_rss_stop, "command_rss_stop_max": command_rss_max,
        "rss_sampling_seconds": 1.0, "sample_wall_max_seconds": 2.0,
        "hard_memory_limit_applied": False, "aggregate_MemoryMax_claimed": False,
        "sampling_scope": "Parent and current command process group while commands are active; no continuous memory or escaped-session bound.",
        "cpu": list(resource.getrlimit(resource.RLIMIT_CPU)),
        "file_size": list(resource.getrlimit(resource.RLIMIT_FSIZE))}
    return dict(_MEMORY_POLICY)

def parse_rss_sample(raw, owner_pid, group_id):
    need(type(raw) is bytes and len(raw) <= 32768, "RSS_SAMPLE_CAP")
    rows = []
    seen = set()
    for line in raw.decode("ascii").splitlines():
        parts = line.split()
        need(len(parts) == 3 and all(x.isdecimal() for x in parts), "RSS_SAMPLE_FORMAT")
        pid, pgid, kib = map(int, parts)
        need(pid > 0 and pgid > 0 and pid not in seen and
             (pid == owner_pid or pgid == group_id), "RSS_SELECTED_IDENTITIES")
        seen.add(pid)
        rows.append((pid, pgid, kib * 1024))
        need(len(rows) <= 256, "RSS_PROCESS_COUNT_CAP")
    parent = [x for x in rows if x[0] == owner_pid]
    need(len(parent) == 1, "RSS_OWNER_PRESENT")
    return {"parent_bytes": parent[0][2],
        "group_bytes": sum(x[2] for x in rows if x[1] == group_id),
        "group_processes": sum(x[1] == group_id for x in rows),
        "selected_processes": len(rows)}

def read_rss_sample(group_id, env):
    """Read only ps fields for this owner OR the single current process group."""
    query_env = dict(env)
    query_env.update(COMMAND_MODE="unix2003", LC_ALL="C")
    argv = ["/bin/ps", "-o", "pid=,pgid=,rss=", "-p", str(os.getpid()), "-g", str(group_id)]
    selector = selectors.DefaultSelector()
    process = None
    blocks = [bytearray(), bytearray()]
    deadline = time.monotonic() + 2.0
    try:
        process = subprocess.Popen(argv, env=query_env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, close_fds=True)
        selector.register(process.stdout, selectors.EVENT_READ, 0)
        selector.register(process.stderr, selectors.EVENT_READ, 1)
        while selector.get_map():
            need(time.monotonic() < deadline, "RSS_SAMPLE_TIMEOUT")
            for key, _ in selector.select(0.05):
                block = os.read(key.fileobj.fileno(), 4096)
                if not block:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                else:
                    blocks[key.data].extend(block)
                    need(len(blocks[key.data]) <= (32768 if key.data == 0 else 4096),
                         "RSS_QUERY_OUTPUT_BOUND")
        process.wait(timeout=max(0.001, deadline - time.monotonic()))
        need(process.returncode == 0 and not blocks[1], "RSS_QUERY_FAILED")
        return parse_rss_sample(bytes(blocks[0]), os.getpid(), group_id)
    finally:
        selector.close()
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait(timeout=2.0)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

def group_present(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False

class Runner:
    """One process group per command. Direct wait + group absence on Darwin."""
    def __init__(self, root, deadline, env, total_cap=268435456):
        self.root = Path(root)
        mkdir(self.root)
        self.deadline = deadline
        self.env = dict(env)
        self.total_cap = total_cap
        self.total = 0
        self.rows = []
        self.active = None
        self.cleanup_rows = []
        need(_MEMORY_POLICY is not None, "OWNER_MEMORY_POLICY")
        self.memory_policy = dict(_MEMORY_POLICY)
        self.ps_pin = identity(Path("/bin/ps").resolve(), 16777216)

    def cleanup(self, child):
        started = time.monotonic()
        sent = []
        if child.poll() is None or group_present(child.pid):
            try:
                os.killpg(child.pid, signal.SIGTERM)
                sent.append("SIGTERM")
            except ProcessLookupError:
                pass
            until = time.monotonic() + 2.0
            while time.monotonic() < until and group_present(child.pid):
                child.poll()
                time.sleep(0.02)
            if group_present(child.pid):
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                    sent.append("SIGKILL")
                except ProcessLookupError:
                    pass
        try:
            child.wait(timeout=8.0)
            reaped = True
        except subprocess.TimeoutExpired:
            reaped = False
        until = time.monotonic() + 2.0
        while time.monotonic() < until and group_present(child.pid):
            time.sleep(0.02)
        value = {"pid": child.pid, "direct_child_reaped": reaped,
                 "process_group_absence_observed": not group_present(child.pid),
                 "signals": sent, "wall_seconds": time.monotonic() - started,
                 "escaped_session_descendants": "NOT_ENUMERATED_OR_CLAIMED"}
        self.cleanup_rows.append(value)
        return value

    def run(self, label, argv, cwd, wall, cpu, rss_stop_bytes,
            require_success=False, stdout_cap=33554432, stderr_cap=16777216):
        need(self.active is None and label.isidentifier() and
             all(type(x) is str and "\x00" not in x for x in argv), "BOUNDED_COMMAND")
        need(time.monotonic() < self.deadline and Path(cwd).resolve(strict=True) == Path(cwd),
             "COMMAND_DEADLINE_OR_CWD")
        paths = [self.root / (label + ".stdout"), self.root / (label + ".stderr")]
        handles = []
        child = None
        selector = selectors.DefaultSelector()
        failure = None
        timed_out = False
        started = time.monotonic()
        cleanup = None
        counts = [0, 0]
        memory = {"samples": 0, "parent_peak_bytes": 0, "group_peak_bytes": 0,
                  "selected_processes_max": 0, "rss_stop_bytes": rss_stop_bytes,
                  "stop_threshold_exceeded": False, "hard_memory_bound": False}
        last_sample = 0.0
        need(0 < rss_stop_bytes <= self.memory_policy["command_rss_stop_max"], "RSS_THRESHOLD")
        def sample_memory(force=False):
            nonlocal last_sample
            now = time.monotonic()
            if force or now - last_sample >= 1.0:
                value = read_rss_sample(child.pid, self.env)
                need(child.poll() is not None or value["group_processes"] > 0,
                     "RSS_LIVE_COMMAND_GROUP_MISSING")
                last_sample = time.monotonic()
                memory["samples"] += 1
                memory["parent_peak_bytes"] = max(memory["parent_peak_bytes"], value["parent_bytes"])
                memory["group_peak_bytes"] = max(memory["group_peak_bytes"], value["group_bytes"])
                memory["selected_processes_max"] = max(memory["selected_processes_max"], value["selected_processes"])
                memory["stop_threshold_exceeded"] = (value["parent_bytes"] > self.memory_policy["parent_rss_stop_bytes"] or
                                                     value["group_bytes"] > rss_stop_bytes)
                need(not memory["stop_threshold_exceeded"], "SAMPLED_RSS_STOP:" + label)
        try:
            for path in paths:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                handles.append(fd)
            def prepare():
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                lower_limit(resource.RLIMIT_CPU, cpu, cpu + 1)
                need([str(x) for x in resource.getrlimit(resource.RLIMIT_AS)] ==
                     self.memory_policy["inherited_address_space"], "CHILD_INHERITED_AS_CHANGED")
                lower_limit(resource.RLIMIT_FSIZE, 536870912, 536870912)
            child = subprocess.Popen(argv, cwd=str(cwd), env=self.env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     start_new_session=True, close_fds=True, preexec_fn=prepare)
            self.active = child
            selector.register(child.stdout, selectors.EVENT_READ, 0)
            selector.register(child.stderr, selectors.EVENT_READ, 1)
            expires = min(self.deadline, started + wall)
            while selector.get_map():
                sample_memory()
                if time.monotonic() >= expires:
                    timed_out = True
                    raise TimeoutError("CHILD_WALL:" + label)
                for key, _ in selector.select(min(0.1, max(0.0, expires - time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    index = key.data
                    cap = stdout_cap if index == 0 else stderr_cap
                    need(counts[index] + len(chunk) <= cap and self.total + len(chunk) <= self.total_cap,
                         "LOG_CAP:" + label)
                    view = memoryview(chunk)
                    while view:
                        wrote = os.write(handles[index], view)
                        need(wrote > 0, "LOG_WRITE")
                        view = view[wrote:]
                    counts[index] += len(chunk)
                    self.total += len(chunk)
            while child.poll() is None:
                need(time.monotonic() < expires, "CHILD_WALL_AFTER_PIPES:" + label)
                sample_memory()
                time.sleep(0.05)
            child.wait()
        except BaseException as exc:
            failure = {"type": type(exc).__name__, "message": str(exc)[:2000]}
        finally:
            selector.close()
            if child is not None:
                cleanup = self.cleanup(child)
                for stream in (child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
            self.active = None
            close_errors = []
            for fd in handles:
                try:
                    os.fsync(fd)
                except OSError as exc:
                    close_errors.append(str(exc))
                finally:
                    try:
                        os.close(fd)
                    except OSError as exc:
                        close_errors.append(str(exc))
            syncdir(self.root)
        logs = []
        for index, path in enumerate(paths):
            cap = stdout_cap if index == 0 else stderr_cap
            logs.append({"path": str(path), **identity(path, cap)} if path.exists()
                        else {"path": str(path), "status": "ABSENT"})
        row = {"label": label, "argv": list(argv), "cwd": str(cwd),
               "returncode": child.returncode if child is not None else None,
               "wall_seconds": time.monotonic() - started, "failure": failure,
               "timed_out": timed_out, "cleanup": cleanup, "close_errors": close_errors,
               "stdout": logs[0], "stderr": logs[1], "outputs_complete": failure is None,
               "memory_policy": self.memory_policy, "sampled_rss": memory, "ps_pin": self.ps_pin}
        self.rows.append(row)
        need(failure is None and not close_errors and cleanup is not None and
             cleanup["direct_child_reaped"] and cleanup["process_group_absence_observed"],
             "COMMAND_CONTROL_FAILURE:" + label)
        if require_success:
            need(row["returncode"] == 0, "COMMAND_NONZERO:" + label)
        return row

    def finish(self):
        if self.active is not None:
            self.cleanup(self.active)
            self.active = None
        need(identity(Path("/bin/ps").resolve(), 16777216) == self.ps_pin, "PS_IMAGE_CHANGED")
        need([str(x) for x in resource.getrlimit(resource.RLIMIT_AS)] ==
             self.memory_policy["inherited_address_space"], "OWNER_INHERITED_AS_CHANGED")
        return all(x["direct_child_reaped"] and x["process_group_absence_observed"]
                   for x in self.cleanup_rows)

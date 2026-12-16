# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded control helpers; no HIA import, scientific arithmetic, or native call."""
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
import time

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def strict_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate JSON key")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def stamp(value):
    return [str(getattr(value, name)) for name in
            ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")]

def read_regular(path, limit):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= limit, "bounded regular single-link file required")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    require(len(raw) <= limit and stamp(before) == stamp(after)
            and stamp(after) == stamp(path.stat(follow_symlinks=False)),
            "source changed during read")
    return raw

def check(path, expected, limit=None):
    raw = read_regular(path, expected["bytes"] if limit is None else limit)
    require(pin(raw) == expected, "file identity differs: " + str(path))
    return raw

def directory_sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def new_directory(path):
    path = Path(path)
    path.mkdir(mode=0o700, exist_ok=False)
    directory_sync(path.parent)
    return path

def write_new(path, raw):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directory_sync(path.parent)
    return pin(raw)

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    return write_new(path, raw)

def bounded_identity(path, limit):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink >= 1
                and 0 <= before.st_size <= limit, "bounded immutable file required")
        digest = hashlib.sha256()
        total = 0
        while block := stream.read(1 << 20):
            total += len(block)
            require(total <= limit, "file exceeds bound")
            digest.update(block)
        after = os.fstat(stream.fileno())
    require(stamp(before) == stamp(after) == stamp(path.stat(follow_symlinks=False)),
            "file changed while hashed")
    return {"bytes": total, "sha256": digest.hexdigest()}

def profile(protocol):
    expected = protocol["runtime"]
    require(platform.system() == "Linux" and platform.machine() == "x86_64"
            and sys.byteorder == "little" and platform.python_version() == expected["version"],
            "frozen Linux x86-64 Python profile differs")
    actual = Path(sys.executable).resolve(strict=True)
    require(actual == Path(expected["python"]).resolve(strict=True), "fixed Python path differs")
    require(bounded_identity(actual, 32 << 20) == expected["python_image"], "Python ELF differs")
    require(sys.flags.isolated and sys.dont_write_bytecode, "-I and -B required")
    require(0 in os.sched_getaffinity(0), "CPU0 unavailable")
    os.sched_setaffinity(0, {0})
    return {"python": str(actual), "version": platform.python_version(),
            "image": expected["python_image"], "cpu_affinity": [0],
            "platform": platform.platform()}

def child_environment():
    # These are this child's selectors; no user/global runtime configuration is changed.
    env = dict(os.environ)
    for key in tuple(env):
        if key.startswith("HEPTA_") or key in ("PYTHONPATH", "PYTHONHOME"):
            env.pop(key)
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "OMP_NUM_THREADS": "1",
                "OPENBLAS_NUM_THREADS": "1", "MKL_NUM_THREADS": "1",
                "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "Never",
                "GOMEMLIMIT": "256MiB"})
    return env

def end_child(child):
    if child is None or child.poll() is not None:
        return
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=2)

def run_git(executable, args, cwd, log_root, index, timeout, deadline):
    require(time.monotonic() < deadline, "Git admission deadline")
    out_path = log_root / ("GIT_%02d.stdout" % index)
    err_path = log_root / ("GIT_%02d.stderr" % index)
    argv = [executable, "-c", "core.hooksPath=/dev/null",
            "-c", "protocol.file.allow=never", *args]
    write_json(log_root / ("GIT_%02d.intent.json" % index),
               {"argv": argv, "cwd": str(cwd), "launch_possible_upper_bound": 1})
    child = None
    code = None
    try:
        with out_path.open("xb") as out, err_path.open("xb") as err:
            child = subprocess.Popen(argv, cwd=cwd, env=child_environment(),
                stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                start_new_session=True, close_fds=True)
            code = child.wait(timeout=max(.001, min(timeout, deadline-time.monotonic())))
            out.flush(); os.fsync(out.fileno())
            err.flush(); os.fsync(err.fileno())
    finally:
        end_child(child)
    directory_sync(log_root)
    stdout = read_regular(out_path, 4 << 20)
    stderr = read_regular(err_path, 4 << 20)
    write_json(log_root / ("GIT_%02d.result.json" % index),
               {"returncode": code, "stdout": pin(stdout), "stderr": pin(stderr),
                "direct_child_reaped": child is not None and child.poll() is not None,
                "all_descendant_quiescence_claimed": False})
    require(code == 0, "Git command nonzero; retain original logs")
    return stdout

def verify_compiler_files(root, tree):
    expected = {}
    for row in tree["rows"]:
        require(type(row) is list and len(row) == 4, "fixed tree row")
        path, mode, oid, size = row
        require(type(path) is str and path not in expected and not path.startswith("/")
                and all(part not in ("", ".", "..", ".git") for part in path.split("/"))
                and mode == "100644" and type(size) is int and 0 <= size <= (8 << 20)
                and type(oid) is str and len(oid) == 40, "fixed tree path/mode/blob")
        expected[path] = (oid, size)
    require(len(expected) == tree["files"] == 3168
            and sum(size for _, size in expected.values()) == tree["total_blob_bytes"] == 82785539,
            "complete original tree counts")
    observed = set()
    for directory, dirs, files in os.walk(root, followlinks=False):
        base = Path(directory)
        if base == root:
            dirs[:] = [name for name in dirs if name != ".git"]
        for name in dirs:
            require(not (base/name).is_symlink(), "worktree directory symlink")
        for name in files:
            path = base/name
            relative = path.relative_to(root).as_posix()
            require(relative in expected, "untracked compiler worktree member")
            oid, size = expected[relative]
            raw = read_regular(path, size)
            require(len(raw) == size and
                    hashlib.sha1(b"blob "+str(size).encode()+b"\0"+raw).hexdigest() == oid,
                    "original compiler Git blob differs: "+relative)
            require(stat.S_IMODE(path.stat(follow_symlinks=False).st_mode) & 0o111 == 0,
                    "original non-executable source mode differs")
            observed.add(relative)
    require(observed == set(expected), "compiler complete file set differs")
    return {"files": len(observed), "total_blob_bytes": tree["total_blob_bytes"],
            "all_original_git_blob_ids_verified": True, "symlinks": 0, "extra_files": 0}

def observed_usage(root):
    count = allocated = logical = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(directory)/name
            require(not path.is_symlink(), "task tree symlink")
            info = path.stat(follow_symlinks=False)
            count += 1
            allocated += info.st_blocks * 512
            logical += info.st_size if stat.S_ISREG(info.st_mode) else 0
    require(count <= 18000 and allocated <= (384 << 20), "observed task storage budget")
    return {"entries": count, "allocated_bytes": allocated, "regular_bytes": logical,
            "filesystem_quota_claimed": False}

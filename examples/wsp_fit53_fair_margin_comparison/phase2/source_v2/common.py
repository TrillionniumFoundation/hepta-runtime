"""Shared bounded IO and accounting. No model, solver, or provider import."""
from __future__ import annotations
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time

class Refusal(ValueError):
    pass

class BudgetExceeded(RuntimeError):
    pass

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")

def parse(raw, maximum=16 * 1024 * 1024):
    if len(raw) > maximum:
        raise Refusal("JSON extent")
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise Refusal("duplicate JSON key")
            out[key] = value
        return out
    def bad(value):
        raise Refusal("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)

def digest_string(value):
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise Refusal("SHA256 format")
    return value

def integer(value, lo, hi, name):
    if type(value) is not int or not lo <= value <= hi:
        raise Refusal(name)
    return value

def identity(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}

def regular_bytes(path, maximum, expected=None):
    path = Path(path)
    if not path.is_absolute():
        raise Refusal("absolute input path required")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            raise Refusal("input extent/type")
        chunks, remaining = [], maximum + 1
        while remaining:
            block = os.read(fd, min(1024 * 1024, remaining))
            if not block:
                break
            chunks.append(block); remaining -= len(block)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, k) != getattr(after, k) for k in fields):
            raise Refusal("input changed during read")
        if len(raw) > maximum or len(raw) != before.st_size:
            raise Refusal("input extent changed")
        if expected is not None and sha(raw) != digest_string(expected):
            raise Refusal("input SHA mismatch")
        return raw
    finally:
        os.close(fd)

def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def fresh_dir(path):
    path = Path(path)
    if not path.is_absolute() or path.name in ("", ".", ".."):
        raise Refusal("absolute fresh output required")
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise Refusal("stable existing parent directory required")
    os.mkdir(path, 0o700)
    fsync_dir(parent)
    return path

def write_raw(path, raw, mode=0o600):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)
    return identity(raw)

def write_json(path, value):
    return write_raw(path, json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n")

class Ledger:
    def __init__(self, path, counters):
        self.path = Path(path)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self.counters = counters
        self.sequence = 0
        fsync_dir(self.path.parent)
    def emit(self, stage, **details):
        record = {"sequence": self.sequence, "stage": stage, "counters": dict(self.counters), **details}
        raw = canonical(record) + b"\n"
        offset = 0
        while offset < len(raw):
            n = os.write(self.fd, raw[offset:])
            if n <= 0:
                raise OSError("ledger short write")
            offset += n
        os.fsync(self.fd)
        self.sequence += 1
    def close(self):
        if self.fd is not None:
            os.close(self.fd); self.fd = None

def counters():
    return {
        "snapshot_arrays_decoded": 0, "original_parent_JSON_decodes": 0,
        "prepared_parent_JSON_decodes": 0, "candidate_JSON_roundtrips": 0,
        "cached_argmax_checks": 0, "editable_rows_assembled": 0,
        "fixed_terminal_rows_checked": 0, "packet_loads": 0,
        "worker_launch_attempts": 0, "worker_processes_started": 0,
        "LP_calls_started": 0, "LP_calls_completed": 0,
        "projected_runs_started": 0, "projected_runs_completed": 0,
        "gradient_steps_started": 0, "gradient_steps_completed": 0,
        "matvecs_started": 0, "matvecs_completed": 0,
        "candidate_files_started": 0, "candidate_files_completed": 0,
        "model_forwards": 0, "H_audits": 0, "DP_calls": 0,
        "native_calls": 0, "build_calls": 0, "provider_calls": 0
    }

def pin_one_cpu():
    if not hasattr(os, "sched_getaffinity"):
        raise Refusal("Linux CPU affinity required")
    allowed = sorted(os.sched_getaffinity(0))
    if not allowed:
        raise Refusal("empty CPU affinity")
    os.sched_setaffinity(0, {allowed[0]})
    return allowed[0]

def resource_limits(cpu_seconds, memory_bytes):
    if sys.platform != "linux":
        raise Refusal("Linux resource contract required")
    for kind, requested in ((resource.RLIMIT_CPU, cpu_seconds), (resource.RLIMIT_AS, memory_bytes)):
        soft, hard = resource.getrlimit(kind)
        if hard != resource.RLIM_INFINITY and hard < requested:
            raise Refusal("inherited hard resource cap too small")
        resource.setrlimit(kind, (requested, requested))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

@contextlib.contextmanager
def wall_limit(seconds):
    if seconds <= 0:
        raise BudgetExceeded("wall budget")
    previous = signal.getsignal(signal.SIGALRM)
    old_delay, old_interval = signal.getitimer(signal.ITIMER_REAL)
    start = time.monotonic()
    def expired(signum, frame):
        raise BudgetExceeded("wall budget")
    signal.signal(signal.SIGALRM, expired)
    effective = min(seconds, old_delay) if old_delay > 0 else seconds
    signal.setitimer(signal.ITIMER_REAL, effective)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if old_delay > 0:
            left = old_delay - (time.monotonic() - start)
            if left <= 0:
                raise BudgetExceeded("enclosing wall budget")
            signal.setitimer(signal.ITIMER_REAL, left, old_interval)

def cpu_guard(start, seconds):
    if time.process_time() - start > seconds:
        raise BudgetExceeded("phase CPU budget")

def source_seal(root, expected):
    root = Path(root).absolute()
    raw = regular_bytes(root / "SOURCE_SEAL.json", 128 * 1024, expected)
    seal = parse(raw)
    if seal.get("schema") != "fair-margin-source-seal-v1":
        raise Refusal("source seal schema")
    files = seal.get("files")
    if not isinstance(files, dict) or not 1 <= len(files) <= 32:
        raise Refusal("source seal extent")
    for name, declared in files.items():
        if Path(name).name != name or name in (".", "..", "SOURCE_SEAL.json"):
            raise Refusal("source seal path")
        data = regular_bytes(root / name, 256 * 1024, declared["sha256"])
        if len(data) != declared["bytes"]:
            raise Refusal("source byte length")
    return sha(raw)

def thread_env():
    return {k: "1" for k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
                              "VECLIB_MAXIMUM_THREADS", "NUMEXPR_NUM_THREADS", "BLIS_NUM_THREADS")}

def minimal_env():
    # Only interpreter/library locating essentials, never credential or unrelated provider settings.
    keep = ("PATH", "LANG", "LC_ALL", "LD_LIBRARY_PATH", "SYSTEMROOT")
    result = {k: os.environ[k] for k in keep if k in os.environ}
    result.update(thread_env())
    result.update({"PYTHONNOUSERSITE": "1", "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"})
    return result

def file_manifest(root, omit=()):
    root = Path(root)
    output = {}
    total = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise Refusal("output symlink")
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            if relative in omit:
                continue
            raw = regular_bytes(path.absolute(), 64 * 1024 * 1024)
            total += len(raw)
            if total > 64 * 1024 * 1024:
                raise Refusal("artifact total extent")
            output[relative] = identity(raw)
    return output

def pending_quality():
    """Scalar affine success is never a full model or NDU approval."""
    return {"complete_forward":"NOT_RUN","independent_H_audit":"NOT_RUN",
            "NDU":"NOT_RUN","model_quality_acceptance":False,"production_adoption":False}

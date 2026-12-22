"""Bounded I/O for one reviewed filter qualification; no scientific reference."""
from pathlib import Path
import hashlib
import json
import os
import resource
import stat
import time

MIB = 1 << 20


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def usage(start):
    own = resource.getrusage(resource.RUSAGE_SELF)
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"wall_seconds": time.monotonic() - start,
            "own_CPU_seconds": own.ru_utime + own.ru_stime,
            "reaped_children_CPU_seconds": child.ru_utime + child.ru_stime,
            "aggregate_CPU_seconds": own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime,
            "own_peak_RSS_KiB": own.ru_maxrss,
            "reaped_children_peak_RSS_KiB_cumulative": child.ru_maxrss}


class IO:
    def __init__(self, root, start):
        self.root, self.start = Path(root), start
        self.out = self.root / "native_once"
        self.out.mkdir(mode=0o700)
        self.written = self.reserved = self.read_bytes = self.events = 0
        self.terminal_reserve = 256 << 10
        self.files, self.reads = [], []
        self.fsync()

    def check(self):
        u = usage(self.start)
        need(u["wall_seconds"] <= 60 and u["aggregate_CPU_seconds"] <= 50,
             "completed-work CPU/wall acceptance boundary")

    def read_fd(self, fd, pin, check_time=True):
        if check_time:
            self.check()
        n = pin["bytes"]
        need(type(n) is int and 0 <= n <= 4*MIB and self.read_bytes + n + 1 <= 64*MIB,
             "pinned read extent/cumulative cap")
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == n,
             "pinned regular single-link extent")
        parts, left = [], n + 1
        while left:
            if check_time:
                self.check()
            block = os.read(fd, min(left, 65536))
            self.read_bytes += len(block)
            if not block:
                break
            parts.append(block)
            left -= len(block)
        raw = b"".join(parts)
        need(identity(os.fstat(fd)) == identity(before), "stable pinned fd")
        need(len(raw) == n and sha(raw) == pin["sha256"], "complete pinned bytes/SHA")
        self.reads.append({**pin, "observed_bytes": len(raw)})
        return raw, before

    def read(self, pin, check_time=True):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.open(pin["path"], flags)
        try:
            raw, before = self.read_fd(fd, pin, check_time)
            need(identity(Path(pin["path"]).lstat()) == identity(before), "stable pinned pathname")
            return raw
        finally:
            os.close(fd)

    def put(self, name, raw, terminal=False):
        if not terminal:
            self.check()
        need(type(raw) is bytes and name not in ("", ".", "..") and "/" not in name,
             "flat immutable output")
        keep = 0 if terminal else self.terminal_reserve
        need(len(raw) <= 4*MIB and self.written + self.reserved + len(raw) + keep <= 16*MIB,
             "prewrite individual/aggregate output cap")
        fd = os.open(self.out/name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.written += len(raw)  # Reserve before any write, including failed writes.
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        pin = {"name": name, "bytes": len(raw), "sha256": sha(raw)}
        got = self.read({"path": str(self.out/name), "bytes": len(raw), "sha256": pin["sha256"]},
                        check_time=not terminal)
        need(got == raw, "full output readback")
        self.files.append(pin)
        return pin

    def event(self, phase, **fields):
        row = {"sequence": self.events, "phase": phase, "monotonic_ns": time.monotonic_ns(), **fields}
        self.put("EVENT_%03d.json" % self.events, encode(row))
        self.events += 1

    def reserve_linkage(self):
        need(self.reserved == 0 and self.written + 12*MIB + self.terminal_reserve <= 16*MIB,
             "linkage write reservation")
        # Two bounded temporary files plus the publication pathname, each <=4 MiB.
        # The publication is a hard link, but all three logical names are reserved.
        self.reserved = 12*MIB

    def finish_linkage(self, name, pin):
        need(self.reserved == 12*MIB, "single linkage reservation")
        need(not any(p.name.startswith(".hia-direct-") for p in self.out.iterdir()),
             "compiler temporary directory has been closed")
        raw = self.read({"path": str(self.out/name), **pin})
        self.reserved = 0
        self.written += len(raw)
        self.files.append({"name": name, **pin})
        return {"path": str(self.out/name), **pin}

    def fsync(self):
        for path in (self.out, self.root, self.root.parent):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

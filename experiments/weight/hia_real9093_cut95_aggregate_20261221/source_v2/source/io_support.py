"""Bounded create-only evidence and pinned ordinary-file reads; no target imports."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import stat
import time

def need(ok, message):
    if not ok:
        raise ValueError(message)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out

def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_float=str,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")

def read_file(path, cap, *, private=False, expected=None):
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "single-link ordinary input")
    if private:
        need(before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600,
             "owned private input")
    need(0 <= before.st_size <= cap, "bounded input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        first = os.fstat(fd)
        signature = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                               s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(signature(first) == signature(before), "input identity before read")
        data = bytearray()
        while len(data) <= before.st_size:
            part = os.read(fd, min(65536, before.st_size + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        need(len(data) == before.st_size and signature(os.fstat(fd)) == signature(before),
             "complete stable input")
    finally:
        os.close(fd)
    need(signature(path.lstat()) == signature(before), "input path after read")
    data = bytes(data)
    if expected is not None:
        need(len(data) == expected["bytes"] and digest(data) == expected["sha256"],
             "complete input length/SHA")
    return data

def read_pin(pin):
    path = Path(pin["path"])
    need(path.is_absolute() and str(path.resolve(strict=True)) == pin["resolved"],
         "exact declared input resolution")
    data = read_file(pin["resolved"], pin["bytes"], private=pin.get("private", False),
                     expected=pin)
    if "metadata" in pin:
        current = Path(pin["resolved"]).stat()
        need({"uid":current.st_uid, "gid":current.st_gid,
              "mode":stat.S_IMODE(current.st_mode), "nlink":current.st_nlink} ==
             pin["metadata"], "frozen platform/owned metadata without assuming euid ownership")
    return data

class Evidence:
    def __init__(self, root, total_cap, limits):
        self.root = Path(root)
        self.root.mkdir(mode=0o700)
        self.total_cap = total_cap
        self.limits = dict(limits)
        self.written = 0
        self.objects = {}
        self.poisoned = set()
        self.event_rows = 0

    def _write(self, name, data, append=False):
        need(type(data) is bytes and name in self.limits and "/" not in name,
             "fixed evidence name and bytes")
        need(name not in self.poisoned, "poisoned output must not be retried")
        old = self.objects.get(name)
        need(append or old is None, "create-only evidence")
        previous = 0 if old is None else old["bytes"]
        need(previous + len(data) <= self.limits[name] and
             self.written + len(data) <= self.total_cap, "evidence byte quota")
        flags = os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        flags |= os.O_APPEND if append and old is not None else os.O_CREAT | os.O_EXCL
        fd = os.open(self.root / name, flags, 0o600)
        completed = 0
        try:
            while completed < len(data):
                count = os.write(fd, data[completed:])
                need(count > 0, "nonempty output progress")
                completed += count
                self.written += count
            os.fsync(fd)
        except BaseException:
            self.poisoned.add(name)
            raise
        finally:
            os.close(fd)
        try:
            raw = read_file(self.root / name, self.limits[name], private=True)
            need(len(raw) == previous + len(data), "output complete readback length")
        except BaseException:
            self.poisoned.add(name)
            raise
        self.objects[name] = {"bytes":len(raw), "sha256":digest(raw)}
        return self.objects[name]

    def put(self, name, data):
        return self._write(name, data)

    def json(self, name, value):
        return self.put(name, encoded(value))

    def event(self, value):
        row = dict(value, event_ordinal=self.event_rows, monotonic_ns=time.monotonic_ns())
        raw = (json.dumps(row, sort_keys=True, allow_nan=False) + "\n").encode()
        result = self._write("EVENTS.jsonl", raw, append=True)
        self.event_rows += 1
        return result

    def lines(self, name, value):
        raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
        return self._write(name, raw, append=True)

    def adopt(self, name):
        need(name in self.limits and name not in self.objects and name not in self.poisoned,
             "new externally published artifact")
        raw = read_file(self.root / name, self.limits[name], private=True)
        need(self.written + len(raw) <= self.total_cap, "adopted artifact quota")
        self.written += len(raw)
        self.objects[name] = {"bytes":len(raw), "sha256":digest(raw)}
        return raw

    def recheck(self):
        for name, pin in self.objects.items():
            read_file(self.root / name, self.limits[name], private=True, expected=pin)
        return {"objects":dict(self.objects), "total_actual_written":self.written,
                "poisoned":sorted(self.poisoned), "event_rows":self.event_rows}

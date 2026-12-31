# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed bounded source and process evidence capture; no launch authority."""
from __future__ import annotations
import hashlib,json,os,stat,time
from pathlib import Path

def require(condition, message):
    if not condition:
        raise ValueError("native Read live inputs: " + message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def wire(value, newline=True):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    return raw + (b"\n" if newline else b"")


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("non-finite JSON field")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def absolute(path):
    require(type(path) is str and path.startswith("/") and path != "/"
            and len(os.fsencode(path)) <= 4095 and "\0" not in path
            and all(part not in ("", ".", "..") for part in path.split("/")[1:]),
            "canonical absolute path required")
    return path


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def open_path(path, *, directory=False):
    parts = absolute(str(path)).split("/")[1:]
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in parts[:-1]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                            | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        return os.open(parts[-1], flags, dir_fd=fd)
    finally:
        os.close(fd)


class Capture:
    def __init__(self, path, expected, deadline, *, maximum=1 << 20, mode=None):
        self.path, self.expected, self.deadline = absolute(str(path)), expected, deadline
        self.maximum, self.mode = maximum, mode
        self.fd = open_path(self.path)
        try:
            self.identity = stamp(os.fstat(self.fd))
            self.raw = self._read(self.fd)
            require(pin(self.raw) == expected, "complete pin differs: " + self.path)
            self.check()
        except BaseException:
            self.close()
            raise

    def _read(self, fd):
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022
                and 0 <= info.st_size <= self.maximum,
                "owned bounded ordinary input required: " + self.path)
        if self.mode is not None:
            require(stat.S_IMODE(info.st_mode) == self.mode, "original mode differs")
        result = bytearray()
        while len(result) < info.st_size:
            require(time.monotonic() < self.deadline, "original input capture deadline")
            block = os.pread(fd, min(65536, info.st_size - len(result)), len(result))
            require(bool(block), "input truncated during capture")
            result.extend(block)
        require(not os.pread(fd, 1, len(result)) and stamp(os.fstat(fd)) == stamp(info),
                "input changed during bounded capture")
        return bytes(result)

    def check(self):
        require(self.fd is not None and time.monotonic() < self.deadline,
                "input owner closed or original deadline expired")
        require(stamp(os.fstat(self.fd)) == self.identity and self._read(self.fd) == self.raw,
                "held input changed")
        fresh = open_path(self.path)
        try:
            require(stamp(os.fstat(fresh)) == self.identity and self._read(fresh) == self.raw,
                    "original locator changed")
        finally:
            os.close(fresh)

    def row(self):
        return {"path": self.path, **pin(self.raw), "mode": stat.S_IMODE(self.identity[4])}

    def close(self):
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)

    def __enter__(self):
        return self

    def __exit__(self, _kind, primary, _traceback):
        try:
            self.close()
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("original input close: " + repr(error))


def write_new(path, raw, mode=0o400):
    path = Path(absolute(str(path)))
    require(path.parent.is_dir() and not path.parent.is_symlink(), "private output parent absent")
    parent = open_path(path.parent, directory=True)
    try:
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "private output directory required")
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | os.O_CLOEXEC, mode, dir_fd=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(parent)
    finally:
        os.close(parent)
    return {"path": str(path), **pin(raw), "mode": mode}


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def git_tree(rows):
    tree = {}
    for row in rows:
        parts = row["path"].split("/")
        node = tree
        for name in parts[:-1]:
            node = node.setdefault(name, {})
        require(parts[-1] not in node, "duplicate source path")
        node[parts[-1]] = (row["mode"], row["blob"])
    def build(node):
        data = bytearray()
        for name, value in sorted(node.items(), key=lambda pair:
                                  (pair[0] + ("/" if isinstance(pair[1], dict) else "")).encode()):
            mode, blob = ("40000", build(value)) if isinstance(value, dict) else value
            data += mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(blob)
        return hashlib.sha1(b"tree " + str(len(data)).encode() + b"\0" + data).hexdigest()
    return build(tree)


def source_snapshot(root, rows, expected_tree, deadline):
    root = Path(absolute(str(root)))
    require(type(rows) is list and rows == sorted(rows, key=lambda row: row["path"]),
            "exact sorted source rows required")
    for row in rows:
        require(type(row) is dict and set(row) == {"path", "mode", "blob", "bytes"}
                and type(row["path"]) is str and "\0" not in row["path"]
                and all(part not in ("", ".", "..") for part in row["path"].split("/"))
                and row["mode"] in ("100644", "100755")
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= 64 << 20
                and type(row["blob"]) is str and len(row["blob"]) == 40
                and all(char in "0123456789abcdef" for char in row["blob"]),
                "closed regular source row required")
    require(git_tree(rows) == expected_tree, "source row Git tree differs")
    expected = {row["path"] for row in rows}
    require(len(expected) == len(rows), "duplicate source file")
    actual = set()
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            require(not (Path(folder)/name).is_symlink(), "source directory symlink")
        for name in files:
            actual.add(str((Path(folder)/name).relative_to(root)))
    require(actual == expected, "complete source file inventory differs")
    result = []
    for row in rows:
        path = root/row["path"]
        fd = open_path(path)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size == row["bytes"] and before.st_uid in (0, os.geteuid())
                    and not before.st_mode & 0o022, "source object differs: " + row["path"])
            raw = bytearray()
            while len(raw) < before.st_size:
                require(time.monotonic() < deadline, "complete source snapshot deadline")
                block = os.read(fd, min(65536, before.st_size-len(raw)))
                require(bool(block), "source truncated")
                raw.extend(block)
            require(not os.read(fd, 1) and stamp(before) == stamp(os.fstat(fd)), "source changed")
            mode = "100755" if before.st_mode & 0o111 else "100644"
            require(mode == row["mode"] and git_blob(raw) == row["blob"], "source Git blob/mode differs")
            fresh = open_path(path)
            try:
                require(stamp(os.fstat(fresh)) == stamp(before), "source name was replaced during capture")
            finally:
                os.close(fresh)
            result.append({"path": row["path"], "mode": mode, "blob": row["blob"], **pin(raw)})
        finally:
            os.close(fd)
    return result



def completed_owner(result, seconds):
    cleanup = result.get("cleanup", {})
    require(result.get("status") == "OWNED_PROCESS_COMPLETED"
        and result.get("returncode") == result.get("supervisor_returncode") == 0
        and result.get("qualification_seconds") == seconds and result.get("cleanup_seconds") == 3
        and result.get("subreaper_enabled") is True and result.get("qualification_started") is True
        and result.get("exit_observed_before_deadline") is True and result.get("timed_out") is False
        and result.get("interrupted_signals") == [] and result.get("event_overflow") is False
        and all(cleanup.get(name) is True for name in ("complete", "observed_echild", "leader_reaped"))
        and cleanup.get("deadline_exceeded") is False and cleanup.get("errors") == []
        and cleanup.get("remaining_direct_children") == [],
        "original bounded owner did not complete and reap all adopted children")



def retained_file(folder, name, maximum):
    import stat
    path = folder/name
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022 and 0 <= info.st_size <= maximum,
                "bounded owner output required")
        identity = stamp(info)
        require(stamp(path.lstat()) == identity, "original owner output locator differs")
        raw = os.pread(fd,info.st_size+1,0)
        require(len(raw)==info.st_size and stamp(os.fstat(fd)) == identity
                and stamp(path.lstat()) == identity, "original owner output changed")
        return raw
    finally:os.close(fd)



def retain_owner(result, folder, command, seconds, implementation):
    completed_owner(result, seconds)
    def read(name, maximum):
        return retained_file(folder, name, maximum)
    receipt = read("owner.json",4<<20)
    request = read("owner.json.request.json",1<<20)
    owner, original = decode(receipt), decode(request)
    require(pin(receipt)["sha256"] == result.get("receipt_sha256")
        and owner == {key:value for key,value in result.items()
                      if key not in ("receipt_sha256","supervisor_returncode")}
        and original["command"] == command and original["cwd"] == str(folder)
        and original["env"] == ENV and original["qualification_seconds"] == seconds
        and original["cleanup_seconds"] == 3
        and original["implementation_sha256"] == owner["implementation_sha256"] == implementation
        and owner["request_sha256"] == digest(request)
        and original["deadline_ns"]-original["started_ns"] == int(seconds*1e9),
        "original owner request, implementation, or full receipt differs")
    for name in ("owner.json.stdout.log","owner.json.stderr.log"):
        require(read(name,1<<20)==b"","owner supervisor emitted diagnostics")
    stdout, stderr = read("stdout.bin",8<<20),read("stderr.bin",1<<20)
    return {"receipt":pin(receipt),"request":pin(request),"stdout":pin(stdout),"stderr":pin(stderr)},stdout,stderr


ENV = {"PATH":"", "LANG":"C", "LC_ALL":"C", "TZ":"UTC"}

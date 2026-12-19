#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind a private startup receipt to one live Mac process with read-only probes.

MCP readiness, source/build provenance, service selection and maintenance
admission remain separate. Existing files and services are never modified.
"""
import argparse
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import re
import selectors
import stat
import subprocess
import sys
import time

HASH = re.compile(r"[0-9a-f]{64}")
INSTANCE = re.compile(r"[0-9a-f]{32}")
LOCKS = {"controller_owner_file": "controller.owner.lock",
         "controller_legacy_owner_file": "controller.lock"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("non-finite JSON number")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    require(type(value) is dict, "JSON object required")
    return value


def integer(value, minimum=0, maximum=(1 << 64) - 1):
    return type(value) is int and minimum <= value <= maximum


def absolute(path):
    value = os.fspath(path)
    require(value.startswith("/") and not any(c in value for c in "\0\n\r")
            and value != "/" and all(p not in ("", ".", "..") for p in value.split("/")[1:]),
            "absolute path without aliases or control characters required")
    return pathlib.Path(value)


def metadata(info):
    return {"device": info.st_dev, "inode": info.st_ino, "bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
            "uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode), "links": info.st_nlink}


@contextlib.contextmanager
def open_parent(path):
    path = absolute(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:-1]:
            following = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = following
        yield fd, path.name
    finally:
        os.close(fd)


def private_directory(path):
    with open_parent(path) as (parent, name):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "private directory must be owned and mode 0700")
            require(metadata(info) == metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                    "private directory binding changed")
            return metadata(info)
        finally:
            os.close(fd)


def snapshot(path, cap, private=False, executable=False, retain_bytes=True):
    with open_parent(path) as (parent, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=parent)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_uid == os.geteuid(), "owned single-link regular file required")
            mode = stat.S_IMODE(before.st_mode)
            require(mode == 0o600 if private else not (mode & 0o6022),
                    "input permissions are outside the observation profile")
            require(not executable or bool(mode & 0o100), "loaded image is not owner executable")
            require(before.st_size <= cap, "input exceeds observation byte limit")
            chunks, length, hasher = [], 0, hashlib.sha256()
            while True:
                chunk = os.read(fd, min(1024 * 1024, cap + 1 - length))
                if not chunk:
                    break
                length += len(chunk)
                require(length <= cap, "input grew past observation byte limit")
                hasher.update(chunk)
                if retain_bytes:
                    chunks.append(chunk)
            after = os.fstat(fd)
            require(metadata(before) == metadata(after)
                    == metadata(os.stat(name, dir_fd=parent, follow_symlinks=False))
                    and length == before.st_size, "input changed during observation")
            raw = b"".join(chunks) if retain_bytes else None
            return raw, {"path": str(absolute(path)), **metadata(after), "sha256": hasher.hexdigest()}
        finally:
            os.close(fd)


def lock_conflict(path, expected):
    """A successful nonblocking acquisition is released and is a refusal."""
    with open_parent(path) as (parent, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                    and {"device": info.st_dev, "inode": info.st_ino} == expected,
                    "controller lock file differs from the original receipt")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                require(error.errno in (errno.EAGAIN, errno.EWOULDBLOCK),
                        "controller lock observation failed without a lock conflict")
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
                raise ValueError("controller lock is not held")
            require(metadata(info) == metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                    "controller lock path changed")
            return {**metadata(info), "exclusive_lock_conflict_observed": True}
        finally:
            os.close(fd)


def parse_lsof(raw, pid):
    require(len(raw) <= 65536 and raw.endswith((b"\0", b"\n")),
            "incomplete or oversized lsof observation")
    records, current, seen_pid = [], None, None
    for token in raw.split(b"\0"):
        token = token.lstrip(b"\n")
        if not token:
            continue
        key, text = chr(token[0]), token[1:].decode("utf-8", "strict")
        if key == "p":
            require(seen_pid is None and text == str(pid), "lsof process identity differs")
            seen_pid = pid
        elif key == "f":
            require(seen_pid == pid and (text == "txt" or text.isdecimal()),
                    "unexpected loaded file descriptor")
            if current is not None:
                records.append(current)
            current = {"fd": text}
        elif key in ("D", "i", "n"):
            field = {"D": "device", "i": "inode", "n": "path"}[key]
            require(current is not None and field not in current, "ambiguous lsof file identity")
            current[field] = int(text, 16) if key == "D" else int(text) if key == "i" else text
        else:
            raise ValueError("unexpected lsof field")
    if current is not None:
        records.append(current)
    require(seen_pid == pid and records
            and all(set(row) == {"fd", "device", "inode", "path"} for row in records),
            "incomplete lsof file identity")
    return records


class BsdInfo(ctypes.Structure):
    # Public Darwin PROC_PIDTBSDINFO ABI, including the microsecond start time:
    # https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h
    _fields_ = [(name, ctypes.c_uint32) for name in (
        "flags", "status", "xstatus", "pid", "ppid", "uid", "gid", "ruid",
        "rgid", "svuid", "svgid", "reserved")]
    _fields_ += [("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32)]
    _fields_ += [(name, ctypes.c_uint32) for name in (
        "nfiles", "pgid", "pjobc", "tdev", "tpgid")]
    _fields_ += [("nice", ctypes.c_int32), ("start_seconds", ctypes.c_uint64),
                 ("start_microseconds", ctypes.c_uint64)]


def bounded_output(argv, timeout=10):
    """Bound both pipes while reading, reserving the last second for cleanup."""
    require(type(timeout) in (int, float) and 1 < timeout <= 10, "invalid OS observation budget")
    deadline = time.monotonic() + timeout
    read_deadline = deadline - 1
    selector = selectors.DefaultSelector()
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, close_fds=True,
                                   env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
    except BaseException:
        selector.close()
        raise
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = read_deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("OS observation budget exhausted")
            for key, _ in selector.select(remaining):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                target = buffers[key.data]
                require(len(target) + len(chunk) <= 65536, "OS observation output exceeds byte limit")
                target.extend(chunk)
        code = process.wait(timeout=max(0, read_deadline - time.monotonic()))
        require(code == 0, "loaded image and owner file observation failed")
        return bytes(buffers["stdout"]), bytes(buffers["stderr"])
    finally:
        selector.close()
        try:
            if process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired as error:
                    raise RuntimeError("OS observation child termination remains unconfirmed") from error
        finally:
            process.stdout.close()
            process.stderr.close()


class DarwinProcess:
    native = True

    def __init__(self):
        require(sys.platform == "darwin" and os.geteuid() == os.getuid() != 0,
                "native observation requires the existing non-root Mac login")
        require(ctypes.sizeof(BsdInfo) == 136, "unsupported proc_bsdinfo ABI")
        self.lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self.lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                         ctypes.c_void_p, ctypes.c_int]
        self.lib.proc_pidinfo.restype = ctypes.c_int
        self.lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        self.lib.proc_pidpath.restype = ctypes.c_int

    def process(self, pid):
        info = BsdInfo()
        size = self.lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
        require(size == ctypes.sizeof(info) and info.pid == pid and not (info.flags & 4)
                and info.uid == info.ruid == info.svuid == os.getuid()
                and info.start_seconds > 0 and info.start_microseconds < 1000000,
                "original live process identity is unavailable")
        path = ctypes.create_string_buffer(4096)
        require(self.lib.proc_pidpath(pid, path, len(path)) > 0,
                "original loaded image path is unavailable")
        return {"pid": pid, "euid": info.uid, "ruid": info.ruid,
                "start_identity": {"kind": "darwin_proc_bsdinfo",
                    "seconds": info.start_seconds, "microseconds": info.start_microseconds},
                "loaded_path": path.value.decode("utf-8", "strict")}

    def files(self, pid, paths):
        argv = ["/usr/sbin/lsof", "-n", "-P", "-a", "-p", str(pid), "-F0pfDin", "--", *paths]
        raw, self.original_stderr = bounded_output(argv)
        return raw


def receipt_binding(raw, name, configuration, process, observed_ns):
    value = decode(raw)
    require(set(value) == {"schema", "stage", "raw_input", "installed_config_encoding",
            "installed_config_sha256", "process", *LOCKS}
            and value["schema"] == "hepta.runtime.private-config-startup.v1"
            and value["stage"] == "configuration_initialized",
            "unsupported private startup receipt")
    require(type(value["raw_input"]) is dict
            and value["raw_input"] == {"byte_len": configuration["bytes"],
                                       "sha256": configuration["sha256"]}
            and type(value["raw_input"].get("byte_len")) is int,
            "receipt does not bind the complete expected configuration bytes")
    require(value["installed_config_encoding"] == "serde_json::to_vec(RuntimeConfig)"
            and type(value["installed_config_sha256"]) is str
            and HASH.fullmatch(value["installed_config_sha256"]),
            "normalized installed configuration identity is invalid")
    instance = value["process"]
    require(type(instance) is dict and set(instance) == {
        "pid", "euid", "instance_id", "receipt_created_unix_ns"}, "invalid receipt process")
    require(integer(instance["pid"], 1) and instance["pid"] == process["pid"]
            and integer(instance["euid"]) and instance["euid"] == process["euid"]
            and type(instance["instance_id"]) is str and INSTANCE.fullmatch(instance["instance_id"])
            and name == f'config-{instance["pid"]}-{instance["instance_id"]}.json',
            "receipt instance does not bind the observed process")
    start = process["start_identity"]
    start_ns = start["seconds"] * 1000000000 + start["microseconds"] * 1000
    require(integer(instance["receipt_created_unix_ns"], 1)
            and start_ns <= instance["receipt_created_unix_ns"] <= observed_ns,
            "receipt predates this process or is in the future")
    for key in LOCKS:
        item = value[key]
        require(type(item) is dict and set(item) == {"device", "inode"}
                and integer(item["device"]) and integer(item["inode"], 1),
                "invalid original controller lock identity")
    require(value["controller_owner_file"] != value["controller_legacy_owner_file"],
            "controller locks alias one inode")
    return value


def observe(pid, binary, binary_sha256, config, config_sha256, state, receipt, backend=None):
    require(integer(pid, 1, (1 << 31) - 1) and type(binary_sha256) is str
            and HASH.fullmatch(binary_sha256) and type(config_sha256) is str
            and HASH.fullmatch(config_sha256), "explicit PID and source-qualified byte pins required")
    binary, config, state, receipt = map(absolute, (binary, config, state, receipt))
    require(receipt.parent == state / "startup-receipts", "receipt is outside this controller state")
    backend = DarwinProcess() if backend is None else backend
    before_ns = time.time_ns()
    process = backend.process(pid)
    require(process["loaded_path"] == str(binary), "loaded image path differs from the pinned image")
    directory_before = {str(p): private_directory(p) for p in (state, receipt.parent)}
    raw_config, config_meta = snapshot(config, 16 * 1024 * 1024, private=True)
    _, binary_meta = snapshot(binary, 512 * 1024 * 1024, executable=True, retain_bytes=False)
    raw_receipt, receipt_meta = snapshot(receipt, 4096, private=True)
    require(binary_meta["sha256"] == binary_sha256 and config_meta["sha256"] == config_sha256,
            "expected image or configuration bytes changed")
    require(decode(raw_config).get("state_dir") == str(state),
            "configuration does not select the exact canonical state directory")
    value = receipt_binding(raw_receipt, receipt.name, config_meta, process, before_ns)
    paths = [str(binary), *(str(state / name) for name in LOCKS.values())]
    raw_files = backend.files(pid, paths)
    rows = parse_lsof(raw_files, pid)
    observations = {}
    for key, name in LOCKS.items():
        expected = value[key]
        matches = [r for r in rows if r["path"] == str(state / name)
                   and r["fd"].isdecimal() and all(r[k] == v for k, v in expected.items())]
        require(len(matches) == 1, "the observed process does not hold the original owner file")
        observations[key] = {**lock_conflict(state / name, expected), "fd": matches[0]["fd"]}
    require(sum(r["fd"] == "txt" and r["path"] == str(binary)
                and r["device"] == binary_meta["device"] and r["inode"] == binary_meta["inode"]
                for r in rows) == 1, "loaded executable inode differs from the measured image")
    for path, cap, private, executable, original in (
            (config, 16 * 1024 * 1024, True, False, config_meta),
            (binary, 512 * 1024 * 1024, False, True, binary_meta),
            (receipt, 4096, True, False, receipt_meta)):
        require(snapshot(path, cap, private, executable, retain_bytes=not executable)[1] == original,
                "observation subject changed before completion")
    for path, original in directory_before.items():
        require(private_directory(path) == original, "controller namespace changed during observation")
    require(backend.process(pid) == process, "process exited or changed during observation")
    return {"schema": "hepta.mac.private-config-observation.v1", "status": "observed",
            "native_os_observation": backend.native, "observed_start_unix_ns": before_ns,
            "observed_end_unix_ns": time.time_ns(), "process": process,
            "loaded_image": binary_meta, "configuration": config_meta,
            "receipt_file": receipt_meta, "original_receipt": value,
            "owner_locks": observations, "lsof_original_hex": raw_files.hex(),
            "lsof_original_stderr_hex": getattr(backend, "original_stderr", b"").hex(),
            "raw_configuration_bytes_bound": True,
            "normalized_configuration_digest_independently_recomputed": False,
            "trust_model": "source-qualified producer and cooperating same-UID operator",
            "mcp_readiness_qualified": False, "service_target_qualified": False,
            "production_activation_authorized": False}


def publish_report(output, raw):
    """Use the verified private parent FD for exclusive creation and durability."""
    output = absolute(output)
    require(len(raw) <= 512 * 1024, "observation report exceeds publication byte limit")
    with open_parent(output) as (parent, name):
        before = os.fstat(parent)
        require(before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o700,
                "output parent must be owned and mode 0700")
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            published = os.fstat(stream.fileno())
        os.fsync(parent)
        after = os.fstat(parent)
        fields = ("st_dev", "st_ino", "st_uid", "st_mode")
        require(all(getattr(before, k) == getattr(after, k) for k in fields),
                "private output parent changed during publication")
        with open_parent(output) as (reopened, _):
            linked_parent = os.fstat(reopened)
            require(all(getattr(after, k) == getattr(linked_parent, k) for k in fields),
                    "output parent pathname was rebound; original report retained")
            linked_file = os.stat(name, dir_fd=reopened, follow_symlinks=False)
            require(metadata(linked_file) == metadata(published),
                    "output report pathname changed; original report retained")
    return {"output": str(output), "bytes": len(raw), "sha256": digest(raw)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    for name in ("binary", "binary-sha256", "config", "config-sha256", "state", "receipt", "output"):
        parser.add_argument("--" + name, required=True)
    args = vars(parser.parse_args())
    output = absolute(args.pop("output"))
    report = observe(**args)
    raw = (json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    print(json.dumps(publish_report(output, raw)))


if __name__ == "__main__":
    main()

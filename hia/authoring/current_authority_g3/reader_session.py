# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep independent source-bound readers alive through an unchanged replay.

Each child creates one compiler context in its own process. This avoids changing
the original compiler's module namespace or experiment-output guards. The
parent requests a complete physical recheck before and after consuming evidence.
This helper does not extend any compiler or original Rust execution deadline.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import threading
import time
import traceback

MAX_FRAME = 8 << 20
RESPONSE_SECONDS = 600
CLEANUP_SECONDS = 3


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def send(connection, raw, seconds=RESPONSE_SECONDS):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME, "bounded complete reader frame required")
    connection.settimeout(seconds)
    connection.sendall(struct.pack("!Q", len(raw)) + raw)


def receive(connection, seconds=RESPONSE_SECONDS):
    deadline = time.monotonic() + seconds
    def exact(count):
        parts = []
        while count:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "complete reader response deadline exceeded")
            connection.settimeout(remaining)
            raw = connection.recv(min(count, 65536))
            require(raw, "reader closed before the complete response")
            parts.append(raw)
            count -= len(raw)
        return b"".join(parts)
    length = struct.unpack("!Q", exact(8))[0]
    require(0 < length <= MAX_FRAME, "reader response exceeds its explicit frame bound")
    return exact(length)


def child_loop(connection, request_raw, factory):
    """The factory and every later snapshot run in this same independent child."""
    request = json.loads(request_raw)
    sequence, snapshot = 0, None
    try:
        while True:
            command_raw = receive(connection)
            command = json.loads(command_raw)
            require(command == {"request_sha256": pin(request_raw)["sha256"],
                                 "sequence": sequence, "operation": command.get("operation")}
                    and command["operation"] in ("recheck", "close"), "reader command identity differs")
            # Admit the first complete request before constructing its owner.
            # A factory failure is then a response to an actual received
            # command; it cannot close the socket before the parent sends.
            if snapshot is None:
                snapshot = factory()
            value = snapshot()
            response = {"schema": "hia.current-upstream-reader-response.v1",
                "request_sha256": pin(request_raw)["sha256"], "sequence": sequence,
                "operation": command["operation"], "pid": os.getpid(), "parent_pid": os.getppid(),
                "process_group": os.getpgrp(), "status": "PASS", "evidence": value}
            send(connection, encode(response))
            if command["operation"] == "close":
                return 0
            sequence += 1
    except BaseException:
        try:
            send(connection, encode({"schema": "hia.current-upstream-reader-response.v1",
                "request_sha256": pin(request_raw)["sha256"], "sequence": sequence,
                "pid": os.getpid(), "parent_pid": os.getppid(), "process_group": os.getpgrp(),
                "status": "FAIL", "error": traceback.format_exc()}), CLEANUP_SECONDS)
        except BaseException:
            pass
        return 1


class ReaderSession:
    def __init__(self, factory, output, request, *, other_sessions=()):
        require(threading.active_count() == 1 and threading.current_thread() is threading.main_thread(),
                "independent reader fork requires the sole parent thread")
        for existing in other_sessions:
            existing._check()
        self.parent_pid, self.thread = os.getpid(), threading.get_ident()
        self.output = Path(output).absolute()
        self.output.mkdir(mode=0o700)
        self.directory_identity = (self.output.stat().st_dev, self.output.stat().st_ino)
        self.artifacts = {}
        self.request_raw = encode(request)
        self.request = pin(self.request_raw)
        self.sequence, self.closed, self.reaped, self.returncode = 0, False, False, None
        self.calls, self.last = [], None
        self._put("request.json", self.request_raw)
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.connection = parent
        try:
            pid = os.fork()
        except BaseException:
            parent.close(); child.close()
            raise
        if pid == 0:
            parent.close()
            for existing in other_sessions:
                existing.connection.close()
            try:
                os.setsid()
                result = child_loop(child, self.request_raw, factory)
            except BaseException:
                result = 1
            finally:
                child.close()
            os._exit(result)
        self.pid = pid
        child.close()

    def _check(self):
        require(not self.closed and os.getpid() == self.parent_pid and threading.get_ident() == self.thread,
                "reader session is closed or belongs to another process/thread")

    def _put(self, name, raw):
        with (self.output / name).open("xb") as stream:
            stream.write(raw)
        path = self.output / name
        self.artifacts[name] = (raw, self._stamp(path.lstat()))

    @staticmethod
    def _stamp(info):
        return tuple(getattr(info, name) for name in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))

    def recheck_transcripts(self):
        require(self.output.resolve(strict=True) == self.output
                and (self.output.stat().st_dev, self.output.stat().st_ino) == self.directory_identity
                and {path.name for path in self.output.iterdir()} == set(self.artifacts),
                "reader transcript directory membership changed")
        for name, (expected, stamp) in self.artifacts.items():
            path = self.output / name
            require(stat.S_ISREG(path.lstat().st_mode) and path.lstat().st_nlink == 1
                    and self._stamp(path.lstat()) == stamp, "reader transcript physical identity changed")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                require(self._stamp(os.fstat(fd)) == stamp, "reader transcript changed before read")
                chunks, remaining = [], len(expected) + 1
                while remaining:
                    raw = os.read(fd, min(remaining, 65536))
                    if not raw:
                        break
                    chunks.append(raw); remaining -= len(raw)
                require(b"".join(chunks) == expected and self._stamp(os.fstat(fd)) == stamp
                        and self._stamp(path.lstat()) == stamp, "complete reader transcript changed")
            finally:
                os.close(fd)

    def recheck(self):
        return self._request("recheck")

    def _request(self, operation):
        self._check()
        self.recheck_transcripts()
        require(operation in ("recheck", "close"), "unknown reader operation")
        started = time.monotonic()
        command = encode({"request_sha256": self.request["sha256"], "sequence": self.sequence, "operation": operation})
        self._put(str(self.sequence).zfill(3) + ".request.json", command)
        send(self.connection, command)
        raw = receive(self.connection)
        self._put(str(self.sequence).zfill(3) + ".response.json", raw)
        response = json.loads(raw)
        self.calls.append({"sequence": self.sequence, "operation": operation,
            "request": pin(command), "response": pin(raw), "elapsed_seconds": time.monotonic() - started})
        require(response.get("schema") == "hia.current-upstream-reader-response.v1"
                and response.get("request_sha256") == self.request["sha256"]
                and type(response.get("pid")) is int and response["pid"] == self.pid
                and response.get("parent_pid") == self.parent_pid
                and response.get("process_group") == self.pid
                and response.get("sequence") == self.sequence, "actual reader response attribution differs")
        require(response.get("status") == "PASS", "independent complete reader failed: " + response.get("error", "missing error"))
        require(response.get("operation") == operation and type(response.get("evidence")) is dict,
                "actual complete reader operation differs")
        self.sequence += 1
        self.last = response["evidence"]
        self.recheck_transcripts()
        return self.last

    def _wait(self, seconds):
        deadline = time.monotonic() + seconds
        while True:
            waited, status = os.waitpid(self.pid, os.WNOHANG)
            if waited == self.pid:
                self.reaped, self.returncode = True, os.waitstatus_to_exitcode(status)
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)

    def finish(self):
        self._check()
        try:
            value = self._request("close")
            self.connection.close()
            require(self._wait(CLEANUP_SECONDS) and self.returncode == 0,
                    "independent reader did not complete and reap normally")
            self.closed = True
            self._put("process.json", encode(self.receipt()))
            self.recheck_transcripts()
            return value
        except BaseException:
            self.abort()
            raise

    def abort(self):
        require(os.getpid() == self.parent_pid and threading.get_ident() == self.thread,
                "only the original parent may close its reader")
        if self.closed:
            return
        self.closed = True
        self.connection.close()
        if not self.reaped:
            if not self._wait(0):
                self._signal(signal.SIGTERM)
                if not self._wait(CLEANUP_SECONDS):
                    self._signal(signal.SIGKILL)
                    require(self._wait(CLEANUP_SECONDS), "reader process was not reaped after cleanup")
        self._put("process.json", encode(self.receipt()))

    def _signal(self, value):
        # The unreaped child PID cannot be reused. Handle an early failure before
        # setsid without signaling the parent's own process group.
        try:
            if os.getpgid(self.pid) == self.pid:
                os.killpg(self.pid, value)
            else:
                os.kill(self.pid, value)
        except ProcessLookupError:
            pass

    def receipt(self):
        return {"schema": "hia.current-upstream-reader-process.v1", "pid": self.pid,
            "parent_pid": self.parent_pid, "request": self.request, "calls": self.calls,
            "response_limit_seconds": RESPONSE_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
            "child_reaped": self.reaped, "returncode": self.returncode, "closed": self.closed,
            "independent_compiler_process": True, "compiler_output_environment_rewritten": False,
            "compiler_module_namespace_cleared": False, "original_rust_deadlines_changed": False}

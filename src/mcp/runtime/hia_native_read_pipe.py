# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pump an original sealed request into a blocking FIFO without moving its deadline.

Construct before Popen, give ``read_fd`` as stdin, and call ``start`` immediately
after successful Popen. The writer thread alone owns its nonblocking write end;
cancellation only signals an event. Always cancel/join on later failures, along
with independent child/output cleanup. Input completion does not prove child
consumption or success. A cleanup deadline bounds join, never extends writing.
"""
import copy as _nrp_copy
import fcntl as _nrp_fcntl
import hashlib as _nrp_hashlib
import math as _nrp_math
import os as _nrp_os
import select as _nrp_select
import stat as _nrp_stat
import threading as _nrp_threading
import time as _nrp_time

NATIVE_READ_INPUT_MAX = 512 << 10
NATIVE_READ_PIPE_SCHEMA = "hepta.hia.native-read-input-pipe.v1"
_NRP_SEALS = (_nrp_fcntl.F_SEAL_SEAL | _nrp_fcntl.F_SEAL_SHRINK
              | _nrp_fcntl.F_SEAL_GROW | _nrp_fcntl.F_SEAL_WRITE)


class NativeReadPipeRefused(RuntimeError):
    """Original input or delivery could not be established."""


class NativeReadPipeCancelled(NativeReadPipeRefused):
    """Original pump was cancelled before completion."""


def _nrp_deadline(value):
    if type(value) not in (int, float) or not _nrp_math.isfinite(value) or value <= 0:
        raise NativeReadPipeRefused("finite absolute monotonic deadline required")
    return float(value)


def _nrp_remaining(deadline):
    left = deadline - _nrp_time.monotonic()
    if left <= 0:
        raise TimeoutError("native input used its original execution deadline")
    return left


def _nrp_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _nrp_fd_identity(fd):
    info = _nrp_os.fstat(fd)
    return (info.st_dev, info.st_ino, _nrp_stat.S_IFMT(info.st_mode),
            _nrp_fcntl.fcntl(fd, _nrp_fcntl.F_GETFL) & _nrp_os.O_ACCMODE)


def _nrp_error(error):
    return {"type": type(error).__name__, "message": str(error)[:2048],
            "errno": getattr(error, "errno", None)}


def _nrp_note(primary, failures):
    if failures and hasattr(primary, "add_note"):
        primary.add_note("native input cleanup: " + repr(failures)[:8192])


class NativeReadInputPipe:
    """Single-use pump; lifecycle calls belong to the creating thread."""

    def __init__(self, sealed_fd, *, expected_bytes, expected_sha256, deadline):
        if type(sealed_fd) is not int or sealed_fd < 0:
            raise NativeReadPipeRefused("original sealed descriptor required")
        if type(expected_bytes) is not int or not 0 <= expected_bytes <= NATIVE_READ_INPUT_MAX:
            raise NativeReadPipeRefused("original request exceeds 512 KiB")
        if (type(expected_sha256) is not str or len(expected_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_sha256)):
            raise NativeReadPipeRefused("exact lowercase request digest required")
        self._deadline = _nrp_deadline(deadline)
        _nrp_remaining(self._deadline)
        self._pid, self._owner_thread = _nrp_os.getpid(), _nrp_threading.get_ident()
        self._lock = _nrp_threading.RLock()
        self._cancel, self._done = _nrp_threading.Event(), _nrp_threading.Event()
        self._thread, self._failure, self._state, self._data = None, None, "preparing", b""
        self._pending = {"reader": None, "writer": None, "sealed_copy": None}
        self._identities = dict(self._pending)
        self._record = {
            "schema": NATIVE_READ_PIPE_SCHEMA, "request_limit_bytes": NATIVE_READ_INPUT_MAX,
            "expected_bytes": expected_bytes, "expected_sha256": expected_sha256,
            "deadline_monotonic": self._deadline, "bytes_written": 0,
            "written_sha256": _nrp_hashlib.sha256(b"").hexdigest(),
            "writer_started": False, "cancel_requested": False,
            "reader_closed": False, "writer_closed": False, "sealed_copy_closed": False,
            "input_complete": False, "child_success_proved": False,
            "failure": None, "cleanup_errors": [],
        }
        try:
            before = _nrp_os.fstat(sealed_fd)
            if not _nrp_stat.S_ISREG(before.st_mode) or before.st_size != expected_bytes:
                raise NativeReadPipeRefused("original input type or extent differs")
            duplicate = _nrp_fcntl.fcntl(sealed_fd, _nrp_fcntl.F_DUPFD_CLOEXEC, 3)
            self._pending["sealed_copy"] = duplicate
            self._identities["sealed_copy"] = _nrp_fd_identity(duplicate)
            self._source_stamp = _nrp_stamp(before)
            self._source_seals = _nrp_fcntl.fcntl(duplicate, _nrp_fcntl.F_GET_SEALS)
            if self._source_seals & _NRP_SEALS != _NRP_SEALS:
                raise NativeReadPipeRefused("original input lacks immutable seals")
            self._check_source(duplicate)
            chunks, size, digest = [], 0, _nrp_hashlib.sha256()
            while size < expected_bytes:
                _nrp_remaining(self._deadline)
                raw = _nrp_os.pread(duplicate, min(65536, expected_bytes - size), size)
                if not raw:
                    raise NativeReadPipeRefused("original input truncated during capture")
                size += len(raw)
                digest.update(raw)
                chunks.append(raw)
            if _nrp_os.pread(duplicate, 1, size) or digest.hexdigest() != expected_sha256:
                raise NativeReadPipeRefused("original input bytes differ from pin")
            self._check_source(duplicate)
            _nrp_remaining(self._deadline)
            self._data = b"".join(chunks)
            reader, writer = _nrp_os.pipe2(_nrp_os.O_CLOEXEC)
            # Bind both allocations before any later flag/identity query fails.
            self._pending["reader"], self._pending["writer"] = reader, writer
            if min(reader, writer) < 3:
                raise NativeReadPipeRefused("standard descriptors must already be owned")
            self._identities["reader"] = _nrp_fd_identity(reader)
            self._identities["writer"] = _nrp_fd_identity(writer)
            _nrp_os.set_blocking(writer, False)
            if not _nrp_os.get_blocking(reader) or _nrp_os.get_blocking(writer):
                raise NativeReadPipeRefused("FIFO modes differ")
            _nrp_remaining(self._deadline)
            self._record.update({"source_identity": list(self._source_stamp),
                                 "source_seals": self._source_seals,
                                 "prepared_monotonic": _nrp_time.monotonic()})
            self._state = "prepared"
        except BaseException as error:
            failures = []
            self._close_pending(failures)
            self._data = b""
            self._done.set()
            _nrp_note(error, failures)
            raise

    def _owner(self):
        if _nrp_os.getpid() != self._pid or _nrp_threading.get_ident() != self._owner_thread:
            raise NativeReadPipeRefused("lifecycle belongs to original owner thread")

    def _check_source(self, fd):
        if (_nrp_stamp(_nrp_os.fstat(fd)) != self._source_stamp
                or _nrp_fcntl.fcntl(fd, _nrp_fcntl.F_GET_SEALS) != self._source_seals):
            raise NativeReadPipeRefused("original sealed input identity changed")

    def _close_owned(self, label, fd, identity, failures):
        if fd is None:
            return
        try:
            # None only occurs during acquisition of a still-private new FD.
            if identity is not None and _nrp_fd_identity(fd) != identity:
                raise NativeReadPipeRefused(label + " descriptor identity changed")
            _nrp_os.close(fd)
            self._record[label + "_closed"] = True
        except BaseException as error:
            failures.append({"descriptor": label, **_nrp_error(error)})
            # Never retry close: the number may already have been recycled.

    def _close_pending(self, failures):
        for label in ("reader", "writer", "sealed_copy"):
            fd, identity = self._pending[label], self._identities[label]
            self._pending[label] = None
            self._close_owned(label, fd, identity, failures)

    @property
    def read_fd(self):
        self._owner()
        with self._lock:
            if self._state != "prepared":
                raise NativeReadPipeRefused("reader no longer available for spawn")
            fd = self._pending["reader"]
            if _nrp_fd_identity(fd) != self._identities["reader"]:
                raise NativeReadPipeRefused("input reader identity changed")
            return fd

    def start(self):
        """Close parent's reader and start once, after successful Popen."""
        self._owner()
        with self._lock:
            if self._state != "prepared":
                raise NativeReadPipeRefused("input pump can be started only once")
            try:
                _nrp_remaining(self._deadline)
                if self._cancel.is_set():
                    raise NativeReadPipeCancelled("input cancelled before start")
                for label in ("reader", "writer", "sealed_copy"):
                    if _nrp_fd_identity(self._pending[label]) != self._identities[label]:
                        raise NativeReadPipeRefused(label + " descriptor changed before start")
                if (not _nrp_os.get_blocking(self._pending["reader"])
                        or _nrp_os.get_blocking(self._pending["writer"])):
                    raise NativeReadPipeRefused("FIFO modes changed before start")
                reader, self._pending["reader"] = self._pending["reader"], None
                _nrp_os.close(reader)
                self._record["reader_closed"] = True
                self._state = "pumping"
                self._thread = _nrp_threading.Thread(target=self._run,
                                                    name="hia-native-read-input", daemon=False)
                # Worker claims FDs only after this lock is released; a start
                # exception cannot create a second owner for their numbers.
                self._thread.start()
                self._record["writer_started"] = True
            except BaseException as error:
                self._cancel.set()
                self._failure, self._state = error, "failed"
                failures = []
                self._close_pending(failures)
                self._data = b""
                self._record.update({"failure": _nrp_error(error),
                                     "cleanup_errors": failures, "cancel_requested": True})
                self._done.set()
                _nrp_note(error, failures)
                raise

    def _run(self):
        with self._lock:
            if self._state != "pumping":
                self._done.set()
                return
            writer, source = self._pending["writer"], self._pending["sealed_copy"]
            writer_id, source_id = self._identities["writer"], self._identities["sealed_copy"]
            self._pending["writer"] = self._pending["sealed_copy"] = None
            data, self._data = self._data, b""
        error, failures, sent, digest = None, [], 0, _nrp_hashlib.sha256()
        try:
            self._check_source(source)
            poll = _nrp_select.poll()
            poll.register(writer, _nrp_select.POLLOUT | _nrp_select.POLLERR | _nrp_select.POLLHUP)
            view = memoryview(data)
            while sent < len(data):
                remaining = _nrp_remaining(self._deadline)
                if self._cancel.is_set():
                    raise NativeReadPipeCancelled("original input pump cancelled")
                try:
                    count = _nrp_os.write(writer, view[sent:sent + 65536])
                except InterruptedError:
                    continue
                except BlockingIOError:
                    poll.poll(max(1, min(50, _nrp_math.ceil(remaining * 1000))))
                    continue
                if type(count) is not int or not 0 < count <= min(65536, len(data) - sent):
                    raise NativeReadPipeRefused("write did not report a bounded prefix")
                digest.update(view[sent:sent + count])
                sent += count
                with self._lock:
                    self._record.update({"bytes_written": sent,
                                         "written_sha256": digest.hexdigest()})
            _nrp_remaining(self._deadline)
            if self._cancel.is_set():
                raise NativeReadPipeCancelled("original input pump cancelled")
            self._check_source(source)
            if (sent != self._record["expected_bytes"]
                    or digest.hexdigest() != self._record["expected_sha256"]):
                raise NativeReadPipeRefused("delivered prefix differs from input")
        except BaseException as caught:
            error = caught
        finally:
            # Only this thread closes these FDs after transfer. Cancellation
            # and joining never retrieve their numeric values.
            with self._lock:
                self._close_owned("writer", writer, writer_id, failures)
                self._close_owned("sealed_copy", source, source_id, failures)
                ended = _nrp_time.monotonic()
                if error is None and ended > self._deadline:
                    error = TimeoutError("input completion exceeded original deadline")
                if error is None and failures:
                    error = NativeReadPipeRefused("original input cleanup failed")
                if error is not None:
                    _nrp_note(error, failures)
                self._failure = error
                self._state = ("completed" if error is None else "cancelled"
                               if isinstance(error, NativeReadPipeCancelled) else "failed")
                self._record.update({"input_complete": error is None,
                                     "writer_finished_monotonic": ended,
                                     "cleanup_errors": failures,
                                     "failure": _nrp_error(error) if error is not None else None})
                self._done.set()

    def cancel(self):
        """Signal only; another thread in the original process may cancel."""
        if _nrp_os.getpid() != self._pid:
            raise NativeReadPipeRefused("cancellation belongs to original process")
        self._cancel.set()
        with self._lock:
            self._record["cancel_requested"] = True

    def observation(self):
        with self._lock:
            return _nrp_copy.deepcopy({**self._record, "state": self._state,
                                      "writer_alive": self._thread is not None
                                      and self._thread.is_alive(),
                                      "writer_done": self._done.is_set()})

    def _join(self, cleanup_deadline):
        limit, thread = _nrp_deadline(cleanup_deadline), self._thread
        if thread is not None and thread.ident is not None:
            thread.join(max(0.0, limit - _nrp_time.monotonic()))
            if thread.is_alive():
                raise TimeoutError("original writer did not join within cleanup deadline")

    def finish(self, *, cleanup_deadline):
        self._owner()
        self._join(cleanup_deadline)
        with self._lock:
            if self._failure is not None:
                raise self._failure
            if (self._state != "completed" or not self._done.is_set()
                    or not all(self._record[key + "_closed"] for key in self._pending)):
                raise NativeReadPipeRefused("complete original input not observed")
            return self.observation()

    def close(self, *, cleanup_deadline):
        self._owner()
        self.cancel()
        with self._lock:
            if self._state == "prepared":
                failures = []
                self._close_pending(failures)
                self._data = b""
                self._state = "failed" if failures else "cancelled"
                self._record["cleanup_errors"] = failures
                self._done.set()
        self._join(cleanup_deadline)
        with self._lock:
            if (not self._done.is_set()
                    or not all(self._record[key + "_closed"] for key in self._pending)):
                raise NativeReadPipeRefused("original input descriptors not all closed")
            return self.observation()

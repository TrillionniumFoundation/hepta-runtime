# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit Legacy Worker connected-inode execution protocol, version 2.

The original selected-entry capture remains a sealed, independently verified
reference. This protocol executes a separate connected inode only after the
kernel EXEC stop proves its full bytes and write exclusion. No LSM, namespace,
capability, cgroup or manager policy is changed. Unsupported custody fails.
"""
import ctypes as _hc_ctypes
import errno as _hc_errno
import fcntl as _hc_fcntl
import hashlib as _hc_hashlib
import json as _hc_json
import os as _hc_os
import platform as _hc_platform
import select as _hc_select
import signal as _hc_signal
import stat as _hc_stat
import sys as _hc_sys
import threading as _hc_threading
import time as _hc_time

_HC_PROTOCOL = "hepta.hia.worker-connected-exec.selection.v2"
_HC_RECEIPT = "hepta.hia.worker-connected-exec-custody.v2"
_HC_ORIGINAL_START_SHA256 = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
_HC_ORIGINAL_ENTRY_SHA256 = "b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1"
_HC_SEIZE = 0x4206
_HC_DETACH = 17
_HC_OPTIONS = 0x10 | 0x100000  # TRACEEXEC | EXITKILL, never an optional subset.
_HC_EVENT_EXEC = 4
_HC_SOURCE_SHA256 = None  # Bound by the compiled source bundle, not the caller.
_HC_PROJECTED_START_SHA256 = None
_hc_libc = _hc_ctypes.CDLL(None, use_errno=True)
_hc_libc.ptrace.argtypes = [_hc_ctypes.c_ulong, _hc_ctypes.c_ulong,
                          _hc_ctypes.c_void_p, _hc_ctypes.c_void_p]
_hc_libc.ptrace.restype = _hc_ctypes.c_long


def _hc_require(value, message):
    if not value:
        raise ValueError("connected Worker v2: " + message)


def _hc_pin(raw):
    return {"bytes": len(raw), "sha256": _hc_hashlib.sha256(raw).hexdigest()}


def _hc_guard(deadline, cancelled):
    if cancelled():
        raise RuntimeError("connected Worker v2: original cancellation before release")
    if _hc_time.monotonic() >= deadline:
        raise TimeoutError("connected Worker v2: original execution deadline expired")


def _hc_sha(value):
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _hc_selection(request):
    expected = {
        "schema": _HC_PROTOCOL, "protocol": 2,
        "source_sha256": _HC_SOURCE_SHA256,
        "projected_start_sha256": _HC_PROJECTED_START_SHA256,
        "original_start_sha256": _HC_ORIGINAL_START_SHA256,
        "reference_capture_sha256": _HC_ORIGINAL_ENTRY_SHA256,
    }
    actual = request.get("hia_worker_exec_protocol")
    _hc_require(_hc_sha(_HC_SOURCE_SHA256) and _hc_sha(_HC_PROJECTED_START_SHA256),
                "compiled source binding is absent")
    _hc_require(type(actual) is dict and actual == expected
                and type(actual.get("protocol")) is int,
                "explicit closed execution selection differs")
    _hc_require(request.get("platform") == "linux"
                and request.get("execution_mode") == "operator",
                "execution platform or authority differs")
    return expected


def _hc_stamp(info):
    return tuple(getattr(info, key) for key in
                 ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                  "st_size", "st_mtime_ns", "st_ctime_ns"))


def _hc_identity(info):
    return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
            "gid": info.st_gid, "mode": _hc_stat.S_IMODE(info.st_mode),
            "links": info.st_nlink, "bytes": info.st_size}


def _hc_image(fd, expected_sha, deadline, cancelled, sealed=False):
    _hc_guard(deadline, cancelled)
    before = _hc_os.fstat(fd)
    _hc_require(_hc_stat.S_ISREG(before.st_mode) and before.st_uid == _hc_os.geteuid()
                and _hc_stat.S_IMODE(before.st_mode) == 0o500
                and 184 <= before.st_size <= 1 << 20,
                "complete entry extent or custody differs")
    if sealed:
        _hc_require(_hc_fcntl.fcntl(fd, _hc_fcntl.F_GET_SEALS) == 15,
                    "reference is not the complete original sealed image")
    else:
        _hc_require(before.st_nlink == 1, "connected image is not singly linked")
    raw = bytearray()
    while len(raw) < before.st_size:
        _hc_guard(deadline, cancelled)
        part = _hc_os.pread(fd, min(65536, before.st_size - len(raw)), len(raw))
        _hc_require(bool(part), "entry ended before its captured extent")
        raw.extend(part)
    _hc_require(not _hc_os.pread(fd, 1, before.st_size), "entry grew beyond its extent")
    _hc_require(_hc_hashlib.sha256(raw).hexdigest() == expected_sha
                and _hc_stamp(_hc_os.fstat(fd)) == _hc_stamp(before),
                "complete entry bytes or physical identity changed")
    _hc_guard(deadline, cancelled)
    return bytes(raw), before


def _hc_proc_text(path, limit, deadline, cancelled):
    _hc_guard(deadline, cancelled)
    fd = _hc_os.open(path, _hc_os.O_RDONLY | _hc_os.O_CLOEXEC
                     | _hc_os.O_NOFOLLOW | _hc_os.O_NONBLOCK)
    primary = None
    try:
        raw = bytearray()
        while len(raw) <= limit:
            _hc_guard(deadline, cancelled)
            part = _hc_os.read(fd, min(4096, limit + 1 - len(raw)))
            if not part:
                return bytes(raw).decode("utf-8")
            raw.extend(part)
        raise ValueError("connected Worker v2: kernel observation exceeded its bound")
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            _hc_os.close(fd)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("kernel descriptor close: " + repr(error))


def _hc_context(pid, deadline, cancelled):
    _hc_require(type(pid) is int and pid > 0, "invalid owned child identifier")
    prefix = "/proc/" + str(pid)
    status = _hc_proc_text(prefix + "/status", 16384, deadline, cancelled)
    fields = {}
    for line in status.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            _hc_require(key not in fields, "duplicate kernel status field")
            fields[key] = value.strip()
    proc_stat = _hc_proc_text(prefix + "/stat", 16384, deadline, cancelled)
    name, separator, rest = proc_stat.rpartition(") ")
    _hc_require(separator and name.split(" (", 1)[0] == str(pid),
                "kernel child identity differs")
    tail = rest.split()
    selected = ("Uid", "Gid", "NoNewPrivs", "CapInh", "CapPrm", "CapEff",
                "CapBnd", "CapAmb", "Seccomp")
    _hc_require(len(tail) > 19 and all(key in fields for key in selected),
                "kernel custody fields are incomplete")
    namespaces = {}
    for key in ("user", "mnt", "pid", "cgroup"):
        _hc_guard(deadline, cancelled)
        namespaces[key] = _hc_os.readlink(prefix + "/ns/" + key)
    return {"pid": pid, "parent_pid": int(tail[1]), "process_group": int(tail[2]),
            "session": int(tail[3]), "start_ticks": tail[19],
            "status": {key: fields[key] for key in selected},
            "profile": _hc_proc_text(prefix + "/attr/current", 4096,
                                     deadline, cancelled).strip(),
            "namespaces": namespaces,
            "cgroup": _hc_proc_text(prefix + "/cgroup", 16384, deadline, cancelled)}


def _hc_ptrace(operation, pid, options=0):
    _hc_ctypes.set_errno(0)
    result = _hc_libc.ptrace(operation, pid, None, _hc_ctypes.c_void_p(options))
    if result == -1:
        code = _hc_ctypes.get_errno()
        raise OSError(code, _hc_os.strerror(code))
    _hc_require(result == 0, "kernel ptrace returned an unexpected result")


class HiaConnectedWorkerChild:
    """Only the same direct-child fields consumed by the retained supervisor."""
    def __init__(self, stdout, stderr):
        self.pid = None
        self.stdout, self.stderr = stdout, stderr
        self.returncode = None
        self.connected_exec_receipt = None
        self._reaped = False
        self._exec_stop_owned = False


def _hc_event(child, deadline, cancelled):
    while True:
        _hc_guard(deadline, cancelled)
        pid, status = _hc_os.waitpid(child.pid, _hc_os.WNOHANG)
        if pid:
            _hc_require(pid == child.pid, "wait returned another child")
            if _hc_os.WIFEXITED(status) or _hc_os.WIFSIGNALED(status):
                child._reaped = True
                child.returncode = _hc_os.waitstatus_to_exitcode(status)
            return status
        _hc_time.sleep(min(0.002, max(0.0, deadline - _hc_time.monotonic())))


def _hc_cleanup(child, pidfd, deadline):
    if child is None or child.pid is None:
        return {"original_child_reaped": True, "child_created": False}
    if not child._reaped:
        try:
            pid, status = _hc_os.waitpid(child.pid, _hc_os.WNOHANG)
        except ChildProcessError:
            # Lost custody never permits a saved numeric PID signal.
            raise RuntimeError("connected Worker v2: original child custody is lost")
        if pid:
            _hc_require(pid == child.pid, "cleanup observed a foreign child")
            if _hc_os.WIFEXITED(status) or _hc_os.WIFSIGNALED(status):
                child._reaped = True
                child.returncode = _hc_os.waitstatus_to_exitcode(status)
    if not child._reaped:
        # Before release this trusted child cannot create business descendants.
        # If pidfd_open itself failed, an unreaped direct child still holds PID.
        if pidfd is None:
            _hc_os.kill(child.pid, _hc_signal.SIGKILL)
        else:
            _hc_signal.pidfd_send_signal(pidfd, _hc_signal.SIGKILL)
        while not child._reaped:
            status = _hc_event(child, deadline, lambda: False)
            if _hc_os.WIFSTOPPED(status):
                continue
            _hc_require(child._reaped, "cleanup did not produce a terminal wait")
    _hc_require(_hc_time.monotonic() <= deadline,
                "single original cleanup deadline expired")
    return {"original_child_reaped": True, "child_created": True,
            "returncode": child.returncode, "pid": child.pid}


def _hc_write(fd, raw, deadline, cancelled):
    pending = memoryview(raw)
    while pending:
        _hc_guard(deadline, cancelled)
        count = _hc_os.write(fd, pending)
        _hc_require(type(count) is int and 0 < count <= len(pending),
                    "write made invalid progress")
        pending = pending[count:]


def _hc_copy(reference, digest, directory, deadline, cancelled):
    raw, sealed = _hc_image(reference, digest, deadline, cancelled, sealed=True)
    before = _hc_os.fstat(directory)
    _hc_require(_hc_stat.S_ISDIR(before.st_mode) and before.st_uid == _hc_os.geteuid()
                and _hc_stat.S_IMODE(before.st_mode) == 0o700,
                "original pinned job directory is not private")
    name = "worker-connected-image.v2"
    writer = image = None
    primary = None
    try:
        writer = _hc_os.open(name, _hc_os.O_WRONLY | _hc_os.O_CREAT | _hc_os.O_EXCL
                             | _hc_os.O_NOFOLLOW | _hc_os.O_CLOEXEC,
                             0o600, dir_fd=directory)
        _hc_write(writer, raw, deadline, cancelled)
        _hc_os.fchmod(writer, 0o500)
        _hc_os.fsync(writer)
        written = _hc_os.fstat(writer)
        _hc_require(written.st_nlink == 1 and written.st_size == len(raw),
                    "new connected file differs")
        _hc_os.close(writer)
        writer = None
        _hc_os.fsync(directory)
        image = _hc_os.open(name, _hc_os.O_RDONLY | _hc_os.O_NOFOLLOW
                            | _hc_os.O_CLOEXEC | _hc_os.O_NONBLOCK,
                            dir_fd=directory)
        actual, info = _hc_image(image, digest, deadline, cancelled)
        _hc_require(_hc_stamp(info) == _hc_stamp(written) and actual == raw,
                    "new connected descriptor differs from its complete write")
        after = _hc_os.fstat(directory)
        _hc_require((before.st_dev, before.st_ino, before.st_uid, before.st_mode)
                    == (after.st_dev, after.st_ino, after.st_uid, after.st_mode),
                    "original job directory identity changed")
        selected, image = image, None
        return selected, raw, info, sealed
    except BaseException as error:
        primary = error
        raise
    finally:
        for fd in (writer, image):
            if fd is not None:
                try:
                    _hc_os.close(fd)
                except BaseException as error:
                    if primary is None:
                        raise
                    primary.add_note("connected copy close: " + repr(error))


def bind_hia_connected_exec(source_sha256, projected_start_sha256):
    global _HC_SOURCE_SHA256, _HC_PROJECTED_START_SHA256
    _hc_require(_hc_sha(source_sha256) and _hc_sha(projected_start_sha256),
                "invalid compiled source identity")
    _hc_require(_HC_SOURCE_SHA256 in (None, source_sha256)
                and _HC_PROJECTED_START_SHA256 in (None, projected_start_sha256),
                "compiled source bundle was rebound")
    _HC_SOURCE_SHA256 = source_sha256
    _HC_PROJECTED_START_SHA256 = projected_start_sha256


def _hc_child_setup(image, selected, environment, inherit_cwd, pipes, deadline):
    """The sole pre-exec child: no business image runs before its closed gate."""
    try:
        _hc_os.setsid()
        # Match the retained Popen restore_signals=True default before preexec.
        for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
            number = getattr(_hc_signal, name, None)
            if number is not None:
                _hc_signal.signal(number, _hc_signal.SIG_DFL)
        _hc_os.dup2(selected.stdin, 0, inheritable=True)
        _hc_os.dup2(pipes["stdout_write"], 1, inheritable=True)
        _hc_os.dup2(pipes["stderr_write"], 2, inheritable=True)
        inherit_cwd()
        _hc_os.set_inheritable(selected.anchor, True)
        _hc_os.set_inheritable(image, False)
        keep = {0, 1, 2, selected.anchor, image,
                pipes["ready_write"], pipes["gate_read"], pipes["error_write"]}
        # The original supervisor is single-threaded. This is a bounded capture
        # of its actual open descriptors, not a guessed close range or PID scan.
        with _hc_os.scandir("/proc/self/fd") as entries:
            opened = []
            for entry in entries:
                _hc_require(len(opened) < 4096 and entry.name.isascii()
                            and entry.name.isdigit(), "descriptor inventory differs")
                opened.append(int(entry.name))
        for fd in opened:
            if fd not in keep:
                try:
                    _hc_os.close(fd)
                except OSError as error:
                    if error.errno != _hc_errno.EBADF:
                        raise
        _hc_require(_hc_os.write(pipes["ready_write"], b"R") == 1,
                    "child readiness publication failed")
        _hc_os.close(pipes["ready_write"])
        _hc_require(_hc_os.read(pipes["gate_read"], 2) == b"G",
                    "original parent did not release the closed exec gate")
        _hc_os.close(pipes["gate_read"])
        if _hc_time.monotonic() >= deadline:
            raise TimeoutError("connected Worker v2: child original deadline expired")
        executable = "/proc/self/fd/" + str(image)
        _hc_os.execve(executable, [executable, *environment["arguments"]],
                      environment["variables"])
    except BaseException as error:
        raw = (_hc_json.dumps({"type": type(error).__name__,
                               "errno": getattr(error, "errno", None),
                               "message": str(error)}, sort_keys=True) + "\n").encode()
        try:
            _hc_os.write(pipes["error_write"], raw[:4096])
        except BaseException:
            pass
        _hc_os._exit(127)


def _hc_wait_ready(fd, deadline, cancelled):
    while True:
        _hc_guard(deadline, cancelled)
        ready, _, _ = _hc_select.select([fd], [], [],
            min(0.02, max(0.0, deadline - _hc_time.monotonic())))
        if ready:
            _hc_require(ready == [fd] and _hc_os.read(fd, 2) == b"R",
                        "owned child readiness differs")
            return


def _hc_same_context(birth, stopped):
    _hc_require(birth == stopped, "exec changed original process custody or security context")


def _hc_verify_exec(child, image, selected, original, raw, birth, deadline, cancelled):
    stopped = _hc_context(child.pid, deadline, cancelled)
    _hc_same_context(birth, stopped)
    _hc_guard(deadline, cancelled)
    mapped = _hc_os.open("/proc/" + str(child.pid) + "/exe",
                         _hc_os.O_RDONLY | _hc_os.O_CLOEXEC | _hc_os.O_NONBLOCK)
    primary = None
    try:
        observed, actual = _hc_image(mapped, selected.entry_sha256, deadline, cancelled)
        held = _hc_os.fstat(image)
        _hc_require((actual.st_dev, actual.st_ino) == (held.st_dev, held.st_ino)
                    == (original.st_dev, original.st_ino),
                    "kernel executed a different connected inode")
        _hc_require(observed == raw, "mapped entry differs from the original sealed reference")
        reference, _ = _hc_image(selected.image, selected.entry_sha256,
                                 deadline, cancelled, sealed=True)
        _hc_require(reference == raw, "original sealed reference changed")
        denied = None
        # Only our new private copy changes mode, while stopped before its
        # first instruction. This distinguishes ETXTBSY from a permission error.
        _hc_os.fchmod(image, 0o700)
        try:
            _hc_guard(deadline, cancelled)
            try:
                writer = _hc_os.open("/proc/" + str(child.pid) + "/exe",
                                     _hc_os.O_WRONLY | _hc_os.O_CLOEXEC)
            except OSError as error:
                denied = error.errno
            else:
                _hc_os.close(writer)
        finally:
            _hc_os.fchmod(image, 0o500)
        _hc_require(denied == _hc_errno.ETXTBSY,
                    "kernel has not established immutable execution bytes")
        final, info = _hc_image(mapped, selected.entry_sha256, deadline, cancelled)
        _hc_require(final == raw and _hc_identity(info) == _hc_identity(actual),
                    "mapped image changed during write-exclusion verification")
        _hc_same_context(birth, _hc_context(child.pid, deadline, cancelled))
        return {"child": stopped, "mapped_image": {**_hc_pin(final), **_hc_identity(info)},
                "kernel_write_open_errno": denied,
                "kernel_exec_stop": _HC_EVENT_EXEC,
                "first_business_instruction_released": False}
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            _hc_os.close(mapped)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("mapped image close: " + repr(error))


def prepare_hia_connected_worker(selected, request, environment, cwd_owner,
                                inherit_cwd, job_directory, publish, cancelled):
    """Return an unreaped, still-stopped child after complete EXEC-stop custody.

    The retained supervisor alone drains, signals and reaps a released Worker.
    Every failure before release closes the gate and terminates only this
    original direct child under one absolute three-second cleanup deadline.
    """
    selection = _hc_selection(request)
    _hc_require(type(selected) is HiaCapturedWorkerEntry,
                "only the original Legacy sealed capture is accepted")
    _hc_require(_hc_sys.platform == "linux" and _hc_platform.machine() == "x86_64"
                and _hc_os.getuid() == _hc_os.geteuid() > 0,
                "unsupported platform or privileged identity")
    with _hc_os.scandir("/proc/self/task") as tasks:
        actual_tasks = [entry.name for entry in tasks]
    _hc_require(actual_tasks == [str(_hc_os.getpid())],
                "kernel reports additional supervisor threads")
    _hc_require(_hc_threading.active_count() == 1
                and _hc_signal.getsignal(_hc_signal.SIGCHLD) == _hc_signal.SIG_DFL,
                "original single-threaded direct-child custody is unavailable")
    _hc_require(type(request.get("args")) is list
                and all(type(arg) is str for arg in request["args"]),
                "original argv differs")
    deadline = selected.deadline
    _hc_guard(deadline, cancelled)
    parent = _hc_context(_hc_os.getpid(), deadline, cancelled)
    _hc_require(parent["status"]["NoNewPrivs"] == "1",
                "the original manager did not establish NoNewPrivileges")
    _hc_require(bool(parent["profile"]), "original LSM context is unavailable")
    _hc_require(_hc_os.fstat(cwd_owner).st_ino > 0, "original cwd descriptor is unavailable")
    child = None
    image = pidfd = None
    pipes = {}
    transferred = False
    primary = None
    receipt = {"schema": _HC_RECEIPT, "selection": selection,
               "job_id": request["job_id"], "request_digest": request["request_digest"],
               "subject_sha256": selected.subject_sha256,
               "reference_entry_sha256": selected.entry_sha256,
               "stdin_sha256": selected.stdin_sha256,
               "original_deadline_monotonic": deadline,
               "protocol": 2, "gate_opened": False, "ptrace_seized": False,
               "first_business_instruction_released": False,
               "parent_security_context": parent}
    try:
        image, raw, original, sealed = _hc_copy(selected.image, selected.entry_sha256,
                                               job_directory, deadline, cancelled)
        receipt["sealed_reference"] = {**_hc_pin(raw), **_hc_identity(sealed), "seals": 15}
        receipt["connected_image"] = {**_hc_pin(raw), **_hc_identity(original)}
        receipt["entry_capture_schema"] = "hepta.hia.worker-release-entry-capture.v1"
        for label in ("ready", "gate", "error", "stdout", "stderr"):
            read, write = _hc_os.pipe2(_hc_os.O_CLOEXEC)
            pipes[label + "_read"], pipes[label + "_write"] = read, write
            _hc_require(read >= 3 and write >= 3, "original standard descriptors are absent")
        _hc_os.set_blocking(pipes["error_read"], False)
        stdout = _hc_os.fdopen(pipes["stdout_read"], "rb")
        pipes.pop("stdout_read")
        try:
            stderr = _hc_os.fdopen(pipes["stderr_read"], "rb")
            pipes.pop("stderr_read")
        except BaseException as error:
            try:
                stdout.close()
            except BaseException as second:
                error.add_note("stdout ownership cleanup: " + repr(second))
            raise
        child = HiaConnectedWorkerChild(stdout, stderr)
        _hc_guard(deadline, cancelled)
        pid = _hc_os.fork()
        if pid == 0:
            _hc_child_setup(image, selected,
                {"arguments": request["args"], "variables": environment},
                inherit_cwd, pipes, deadline)
            _hc_os._exit(127)
        child.pid = pid
        for key in ("ready_write", "gate_read", "error_write", "stdout_write", "stderr_write"):
            _hc_os.close(pipes.pop(key))
        pidfd = _hc_os.pidfd_open(child.pid, 0)
        _hc_wait_ready(pipes["ready_read"], deadline, cancelled)
        birth = _hc_context(child.pid, deadline, cancelled)
        _hc_require(birth["parent_pid"] == _hc_os.getpid()
                    and birth["process_group"] == child.pid and birth["session"] == child.pid,
                    "child is not the original direct session leader")
        for key in ("status", "profile", "namespaces", "cgroup"):
            _hc_require(birth[key] == parent[key], "child security context changed before exec")
        receipt["child_birth"] = birth
        receipt["pidfd_opened"] = True
        _hc_guard(deadline, cancelled)
        _hc_ptrace(_HC_SEIZE, child.pid, _HC_OPTIONS)
        receipt["ptrace_seized"] = True
        receipt["ptrace_options"] = _HC_OPTIONS
        _hc_guard(deadline, cancelled)
        _hc_require(_hc_os.write(pipes["gate_write"], b"G") == 1,
                    "owned child exec gate write failed")
        receipt["gate_opened"] = True
        _hc_os.close(pipes.pop("gate_write"))
        status = _hc_event(child, deadline, cancelled)
        receipt["initial_wait_status"] = status
        if not (_hc_os.WIFSTOPPED(status)
                and _hc_os.WSTOPSIG(status) == _hc_signal.SIGTRAP
                and status >> 16 == _HC_EVENT_EXEC):
            try:
                error_raw = _hc_os.read(pipes["error_read"], 4097)
            except BlockingIOError:
                error_raw = b""
            _hc_require(len(error_raw) <= 4096, "child error exceeds its exact bound")
            receipt["trusted_child_error"] = error_raw.decode("utf-8", errors="replace")
            raise RuntimeError("connected Worker v2: kernel EXEC stop was not obtained")
        receipt.update(_hc_verify_exec(child, image, selected, original, raw,
                                        birth, deadline, cancelled))
        receipt["capture_complete_monotonic"] = _hc_time.monotonic()
        # This durable receipt records verified STOP custody, never execution.
        # Persistence and close costs stay inside the same original deadline.
        publish("worker-connected-exec.json", receipt)
        for key in tuple(pipes):
            _hc_os.close(pipes.pop(key))
        _hc_os.close(image)
        image = None
        _hc_os.close(pidfd)
        pidfd = None
        _hc_guard(deadline, cancelled)
        # Return verified STOP custody before attempting DETACH. The retained
        # caller owns child/PGID before the first business instruction can run.
        child.connected_exec_receipt = receipt
        child._exec_stop_owned = True
        transferred = True
        return child
    except BaseException as error:
        primary = error
        receipt["error"] = {"type": type(error).__name__, "message": str(error),
                            "errno": getattr(error, "errno", None)}
        raise
    finally:
        if not transferred:
            cleanup_end = _hc_time.monotonic() + 3.0
            if "gate_write" in pipes:
                try:
                    _hc_os.close(pipes.pop("gate_write"))
                except BaseException as error:
                    if primary is not None:
                        primary.add_note("closed gate cleanup: " + repr(error))
            try:
                receipt["cleanup"] = _hc_cleanup(child, pidfd, cleanup_end)
            except BaseException as error:
                receipt["cleanup_error"] = repr(error)
                if primary is None:
                    primary = error
                else:
                    primary.add_note("owned child cleanup: " + repr(error))
            for fd in list(pipes.values()) + [image, pidfd]:
                if fd is not None:
                    try:
                        _hc_os.close(fd)
                    except BaseException as error:
                        if primary is None:
                            primary = error
                        else:
                            primary.add_note("launch descriptor close: " + repr(error))
            if child is not None:
                for stream in (child.stdout, child.stderr):
                    try:
                        stream.close()
                    except BaseException as error:
                        if primary is None:
                            primary = error
                        else:
                            primary.add_note("launch stream close: " + repr(error))
            try:
                publish("worker-connected-exec-refusal.json", receipt)
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note("refusal publication: " + repr(error))


def release_hia_connected_worker(child, deadline, cancelled):
    # The caller has already stored this original direct child. Any error here
    # uses its retained post-spawn group cleanup, never a prelaunch/no-child path.
    _hc_require(type(child) is HiaConnectedWorkerChild and child._exec_stop_owned
                and not child._reaped and type(child.pid) is int and child.pid > 0,
                "verified EXEC-stop ownership is absent or already consumed")
    _hc_guard(deadline, cancelled)
    receipt = child.connected_exec_receipt
    _hc_require(type(receipt) is dict and receipt["original_deadline_monotonic"] == deadline
                and receipt["first_business_instruction_released"] is False
                and receipt["kernel_exec_stop"] == _HC_EVENT_EXEC,
                "verified release receipt differs")
    receipt["release_submitted_monotonic"] = _hc_time.monotonic()
    child._exec_stop_owned = False
    _hc_ptrace(_HC_DETACH, child.pid)
    receipt["ptrace_detach_returned"] = True
    receipt["first_business_instruction_released"] = True
    finished = _hc_time.monotonic()
    receipt["release_returned_monotonic"] = finished
    receipt["released_after_deadline"] = finished >= deadline


_HC_START_OLD = r'''
    child = subprocess.Popen(
        [selected_worker.executable if selected_worker is not None else req["executable"], *req.get("args", [])],
        cwd=None,
        preexec_fn=inherit_workload_cwd,
        pass_fds=(cwd_owner,) + (selected_worker.inherited if selected_worker is not None else ()),
        env=env,
        stdin=selected_worker.stdin if selected_worker is not None else stdin_handle,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
'''
_HC_START_NEW = r'''
    if req.get("hia_worker_exec_protocol") is not None:
        child = prepare_hia_connected_worker(
            selected_worker, req, env, cwd_owner, inherit_workload_cwd,
            _hepta_directory_pins[-1], atomic, lambda: cancel_requested)
        release_hia_connected_worker(child, selected_worker_deadline, lambda: cancel_requested)
        atomic("worker-connected-exec-release.json", child.connected_exec_receipt)
        if child.connected_exec_receipt["released_after_deadline"]:
            raise TimeoutError("connected Worker v2 release exceeded its original deadline")
    else:
        child = subprocess.Popen(
            [selected_worker.executable if selected_worker is not None else req["executable"], *req.get("args", [])],
            cwd=None,
            preexec_fn=inherit_workload_cwd,
            pass_fds=(cwd_owner,) + (selected_worker.inherited if selected_worker is not None else ()),
            env=env,
            stdin=selected_worker.stdin if selected_worker is not None else stdin_handle,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
'''


def project_hia_connected_start(original):
    _hc_require(type(original) is str
                and _hc_hashlib.sha256(original.encode()).hexdigest() == _HC_ORIGINAL_START_SHA256,
                "complete retained launch source differs")
    old = _HC_START_OLD[1:-1]
    new = _HC_START_NEW[1:-1]
    _hc_require(original.count(old) == 1 and new not in original,
                "unique original launch boundary differs")
    projected = original.replace(old, new, 1)
    _hc_require(projected.count(new) == 1 and projected.replace(new, old, 1) == original,
                "strict Legacy projection inverse differs")
    return projected


_HC_LAUNCH_DECODER = r'''
def _hc_decode_launch_payload(encoded, expected_bytes, expected_sha256):
    import hashlib
    import zlib
    if (type(encoded) is not str or not encoded or len(encoded) > 131072
            or len(encoded) % 2 or any(c not in "0123456789abcdef" for c in encoded)):
        raise ValueError("connected launch transport: encoded source extent or format differs")
    if type(expected_bytes) is not int or not 0 < expected_bytes <= 262144:
        raise ValueError("connected launch transport: complete source extent differs")
    if (type(expected_sha256) is not str or len(expected_sha256) != 64
            or any(c not in "0123456789abcdef" for c in expected_sha256)):
        raise ValueError("connected launch transport: complete source digest differs")
    decoder = zlib.decompressobj()
    raw = decoder.decompress(bytes.fromhex(encoded), expected_bytes + 1)
    if (len(raw) != expected_bytes or not decoder.eof
            or decoder.unconsumed_tail or decoder.unused_data):
        raise ValueError("connected launch transport: complete source stream differs")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("connected launch transport: complete source bytes differ")
    raw.decode("utf-8", errors="strict")
    return raw
'''


def pack_hia_connected_launch_source(complete):
    """Encode every original launch byte; never execute an unchecked prefix."""
    import ast
    import zlib
    _hc_require(type(complete) is str, "complete launch source must be text")
    raw = complete.encode("utf-8")
    _hc_require(0 < len(raw) <= 262144, "complete launch source exceeds its fixed bound")
    ast.parse(complete)
    encoded = zlib.compress(raw, 9).hex()
    bootstrap = (_HC_LAUNCH_DECODER[1:-1] + "\nexec(compile(_hc_decode_launch_payload("
                 + _hc_json.dumps(encoded) + ", " + str(len(raw)) + ", "
                 + _hc_json.dumps(_hc_hashlib.sha256(raw).hexdigest())
                 + "), '<compiled-runtime:connected-launch-v2>', 'exec', "
                   "dont_inherit=True, optimize=0), globals())\n")
    _hc_require(len(bootstrap.encode("utf-8")) + 1 <= 131072,
                "complete connected launch exceeds the original single-argument bound")
    return bootstrap

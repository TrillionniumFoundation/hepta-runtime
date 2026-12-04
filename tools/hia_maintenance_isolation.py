#!/usr/bin/env python3
"""Linux ownership and signal mediation for the separate maintenance scope.

No namespace or privilege fallback.  Signals from candidate code are mediated
using integer syscall arguments and an owned target pidfd.  The original
syscall is never continued.  This complements Landlock; it is not a claim of
complete language safety or resistance to kernel vulnerabilities.
"""
from __future__ import annotations
import array
import ctypes
import errno
import fcntl
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import time


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(pid):
    raw = Path("/proc/%d/stat" % pid).read_text()
    fields = raw[raw.rfind(")") + 2:].split()
    return {"pid": pid, "ppid": int(fields[1]), "start_ticks": int(fields[19])}


def own_children():
    return [int(value) for value in Path("/proc/self/task/%d/children" % os.getpid()).read_text().split()]


class Subreaper:
    def __init__(self):
        require(sys.platform == "linux" and hasattr(os, "pidfd_open")
                and hasattr(signal, "pidfd_send_signal"), "actual Linux pidfd ownership required")
        require(not own_children(), "owned execution requires a dedicated child-free controller")
        self.lib = ctypes.CDLL(None, use_errno=True)
        self.previous = ctypes.c_int()
        require(self.lib.prctl(37, ctypes.byref(self.previous), 0, 0, 0) == 0,
                "cannot read child subreaper state")
        require(self.lib.prctl(36, 1, 0, 0, 0) == 0, "cannot own orphaned descendants")

    def cleanup(self, process, deadline):
        errors, killed, reaped = [], [], []
        # The unreaped direct child pins its original process group identity.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as error:
            errors.append(str(error))
        while time.monotonic_ns() < deadline:
            children = own_children()
            if not children:
                break
            for pid in children:
                try:
                    fd = os.pidfd_open(pid)
                    try:
                        observed = identity(pid)
                        require(observed["ppid"] == os.getpid(), "cleanup target is not an owned direct child")
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        killed.append(observed)
                    finally:
                        os.close(fd)
                except ProcessLookupError:
                    pass
                except OSError as error:
                    if error.errno != errno.ESRCH:
                        errors.append(str(error))
                try:
                    waited, status = os.waitpid(pid, os.WNOHANG)
                    if waited:
                        reaped.append({"pid": waited, "wait_status": status})
                        if waited == process.pid:
                            process.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    errors.append("owned child was reaped by an unexpected controller")
            if own_children():
                time.sleep(.002)
        remaining = own_children()
        if remaining:
            errors.append("owned descendants remain after the original 3-second cleanup")
        return {"complete": not remaining and process.returncode is not None and not errors,
                "killed": killed, "reaped": reaped, "remaining_pids": remaining, "errors": errors}

    def close(self):
        require(not own_children(), "cannot drop subreaper custody while descendants remain")
        require(self.lib.prctl(36, self.previous.value, 0, 0, 0) == 0,
                "cannot restore the original subreaper state")


class SignalBroker:
    """One inherited handoff socket, then one listener owned by the controller."""
    def __init__(self):
        self.parent, self.child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.parent.setblocking(False)
        self.fd = None
        self.leader = None
        self.events = []

    def launched(self, process):
        self.leader = identity(process.pid)
        self.child.close()

    def receive_listener(self):
        data, controls, flags, _address = self.parent.recvmsg(32, socket.CMSG_SPACE(4))
        handles = array.array("i")
        for level, kind, raw in controls:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                handles.frombytes(raw[:len(raw) - len(raw) % handles.itemsize])
        try:
            require(data == b"maintenance-signal-v1" and flags == 0 and len(handles) == 1,
                    "invalid signal mediator handoff")
            require(self.fd is None, "duplicate signal mediator handoff")
            self.fd = handles[0]
            os.set_inheritable(self.fd, False)
            # The kernel ABI is checked before using its exact UAPI structures.
            sizes = (ctypes.c_ushort * 3)()
            lib = ctypes.CDLL(None, use_errno=True)
            require(lib.syscall(317, 3, 0, ctypes.byref(sizes)) == 0
                    and tuple(sizes) == (80, 24, 64), "unsupported seccomp notification structure ABI")
        except BaseException:
            for fd in handles:
                os.close(fd)
            self.fd = None
            raise

    def owned(self, pid):
        # Seccomp reports the calling thread ID. Thread parent fields alone
        # do not establish the process tree; first bind its actual TGID.
        status = Path("/proc/%d/status" % pid).read_text()
        pid = int(next(line.split()[1] for line in status.splitlines() if line.startswith("Tgid:")))
        seen = set()
        while pid > 1 and pid not in seen:
            seen.add(pid)
            row = identity(pid)
            if pid == self.leader["pid"]:
                return row["start_ticks"] == self.leader["start_ticks"]
            pid = row["ppid"]
        return False

    def dispatch(self):
        raw = bytearray(80)
        try:
            fcntl.ioctl(self.fd, 0xC0502100, raw, True)
        except OSError as error:
            if error.errno in (errno.ENOENT, errno.EINTR):
                return
            raise
        ident, caller, flags, number, arch, _ip, *args = struct.unpack("=QIIiIQ6Q", raw)
        target = ctypes.c_int32(args[0] & 0xffffffff).value
        sig = ctypes.c_int32(args[1] & 0xffffffff).value
        error_number, effect = errno.EPERM, False
        target_identity = None
        fd = None
        try:
            require(number == 62 and arch == 0xC000003E and flags == 0,
                    "unregistered mediated syscall")
            require(target > 0 and sig in (0, signal.SIGTERM, signal.SIGKILL),
                    "only explicit owned process signals are admitted")
            require(self.owned(caller) and self.owned(target), "signal target is outside this owned worker tree")
            target_identity = identity(target)
            fd = os.pidfd_open(target)
            require(identity(target) == target_identity and self.owned(target), "signal target identity changed")
            fcntl.ioctl(self.fd, 0x40082102, struct.pack("=Q", ident))
            # Never CONTINUE a tracee syscall or dereference tracee pointers.
            # The pidfd pins the exact admitted process even across PID reuse.
            signal.pidfd_send_signal(fd, sig)
            error_number, effect = 0, True
        except (ValueError, OSError) as error:
            if isinstance(error, OSError) and error.errno in (errno.ESRCH, errno.ENOENT):
                error_number = errno.ESRCH
        finally:
            if fd is not None:
                os.close(fd)
        self.events.append({"notification_id": ident, "caller_pid": caller, "syscall": number,
                            "target_pid": target, "target_identity": target_identity,
                            "signal": sig, "effect": effect, "errno": error_number,
                            "continued_original_syscall": False})
        response = struct.pack("=QqiI", ident, 0, -error_number, 0)
        try:
            fcntl.ioctl(self.fd, 0xC0182101, response)
        except OSError as error:
            if error.errno != errno.ENOENT:
                raise

    def close(self):
        for sock in (self.parent, self.child):
            sock.close()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

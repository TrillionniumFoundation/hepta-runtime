# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pinned HIAJWE01 witness author used by the original job supervisor.

The existing supervisor owns exit-file durability and publication. This adapter
captures a selected worker-prepare capsule before the workload, executes its
sealed bytes, and independently checks its witness before publication.
"""
from __future__ import annotations
import atexit
import fcntl
import hashlib
import json
import os
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time

PROFILE = "worker-prepare-exit-witness-v1"
MAX_IMAGE_BYTES = 8 << 20
MAX_EXIT_BYTES = 1 << 20
MAX_OUTPUT_BYTES = 384
EXECUTION_SECONDS = 2
CLEANUP_SECONDS = 1


def require(ok, message):
    if not ok:
        raise ValueError("native exit witness: " + message)


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
            st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def open_image(path):
    require(type(path) is str and path.startswith("/") and len(path) <= 4096
            and "\0" not in path and all(p not in ("", ".", "..")
                                        for p in path.split("/")[1:]),
            "canonical operator image path required")
    parent = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        parts = path.split("/")[1:]
        for part in parts[:-1]:
            child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
                            | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                       | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)


def read_image(fd, deadline):
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid in (0, os.geteuid()) and before.st_mode & 0o022 == 0
            and before.st_mode & 0o111 != 0
            and 64 <= before.st_size <= MAX_IMAGE_BYTES,
            "bounded immutable executable image required")
    raw = bytearray()
    while len(raw) <= before.st_size:
        require(time.monotonic() < deadline, "capture deadline expired")
        part = os.pread(fd, min(65536, before.st_size + 1 - len(raw)), len(raw))
        if not part:
            break
        raw.extend(part)
    require(len(raw) == before.st_size and identity(os.fstat(fd)) == identity(before),
            "image changed during capture")
    return bytes(raw), identity(before)


def check_static_elf(raw):
    require(raw[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HHI", raw, 16) == (2, 62, 1),
            "Linux x86-64 standalone ELF required")
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    ehsize, phsize, phnum = struct.unpack_from("<HHH", raw, 52)
    require(ehsize == 64 and phsize == 56 and 1 <= phnum <= 32
            and phoff >= 64 and phoff + phsize * phnum <= len(raw),
            "complete bounded ELF program headers required")
    loads = 0
    for at in range(phoff, phoff + phsize * phnum, phsize):
        kind, flags, offset, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", raw, at)
        require(kind != 3, "a dynamic interpreter is not part of this capsule profile")
        if kind == 1:
            require(filesz <= memsz and offset <= len(raw)
                    and filesz <= len(raw) - offset, "truncated ELF load segment")
            loads += 1
    require(loads > 0, "ELF has no load segment")


class Encoder:
    def __init__(self, selection):
        self.image_fd = None
        self.captured_fd = None
        self.closed = False
        require(sys.platform == "linux" and os.uname().machine == "x86_64",
                "Linux x86-64 capsule host required")
        require(type(selection) is dict
                and set(selection) == {"profile", "executable", "sha256"}
                and selection["profile"] == PROFILE
                and type(selection["sha256"]) is str
                and re.fullmatch("[0-9a-f]{64}", selection["sha256"]) is not None
                and selection["sha256"] != "0" * 64,
                "complete closed operator selection required")
        self.selection = dict(selection)
        deadline = time.monotonic() + EXECUTION_SECONDS
        try:
            self.captured_fd = open_image(selection["executable"])
            raw, self.original_identity = read_image(self.captured_fd, deadline)
            require(hashlib.sha256(raw).hexdigest() == selection["sha256"],
                    "image differs from the original operator pin")
            check_static_elf(raw)
            self.image_fd = os.memfd_create("hia-exit-witness",
                os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            offset = 0
            while offset < len(raw):
                require(time.monotonic() < deadline, "sealed image deadline expired")
                written = os.write(self.image_fd, raw[offset:])
                require(written > 0, "sealed image write made no progress")
                offset += written
            os.fchmod(self.image_fd, 0o500)
            self.seals = (fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK
                          | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
            fcntl.fcntl(self.image_fd, fcntl.F_ADD_SEALS, self.seals)
            require(fcntl.fcntl(self.image_fd, fcntl.F_GET_SEALS) == self.seals
                    and os.pread(self.image_fd, len(raw) + 1, 0) == raw,
                    "sealed executable bytes differ")
            self.recheck(deadline)
            atexit.register(self.close)
        except BaseException:
            self.close()
            raise

    def recheck(self, deadline):
        require(not self.closed, "original image is closed")
        original, held_identity = read_image(self.captured_fd, deadline)
        require(held_identity == self.original_identity
                and hashlib.sha256(original).hexdigest() == self.selection["sha256"],
                "original executable descriptor changed")
        fresh = open_image(self.selection["executable"])
        try:
            current, current_identity = read_image(fresh, deadline)
            require(current_identity == held_identity and current == original,
                    "original image locator changed")
        finally:
            os.close(fresh)
        require(fcntl.fcntl(self.image_fd, fcntl.F_GET_SEALS) == self.seals,
                "executable seals changed")

    @staticmethod
    def reap_owned(child):
        # waitid retains the actual child, reserving its original PGID until
        # the group stop and real waitpid. ECHILD refuses without signalling.
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + CLEANUP_SECONDS
        while True:
            info = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if info is not None:
                pid, status = os.waitpid(child.pid, os.WNOHANG)
                require(pid == child.pid, "original encoder child was not reaped")
                child.returncode = os.waitstatus_to_exitcode(status)
                return child.returncode
            require(time.monotonic() < deadline, "original encoder cleanup incomplete")
            time.sleep(0.005)

    def invoke(self, frame, deadline):
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                "original child wait ownership unavailable")
        child = None
        output = bytearray()
        try:
            child = subprocess.Popen(["/proc/self/fd/%d" % self.image_fd],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, pass_fds=(self.image_fd,), start_new_session=True,
                env={"LANG": "C", "LC_ALL": "C"})
            streams = (child.stdin, child.stdout, child.stderr)
            for stream in streams:
                os.set_blocking(stream.fileno(), False)
            at = 0
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdin, selectors.EVENT_WRITE, "input")
                selector.register(child.stdout, selectors.EVENT_READ, "output")
                selector.register(child.stderr, selectors.EVENT_READ, "error")
                while True:
                    terminal = os.waitid(os.P_PID, child.pid,
                        os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if not selector.get_map() and terminal is not None:
                        break
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, "original encoder execution deadline expired")
                    for key, _ in selector.select(min(0.02, remaining)):
                        if key.data == "input":
                            try:
                                size = os.write(key.fd, frame[at:at + 65536])
                                require(size > 0, "input write made no progress")
                                at += size
                            except BrokenPipeError:
                                at = -1
                            if at == len(frame) or at == -1:
                                selector.unregister(key.fileobj)
                                key.fileobj.close()
                        else:
                            limit = MAX_OUTPUT_BYTES + 1 - len(output) if key.data == "output" else 1
                            data = os.read(key.fd, limit)
                            if not data:
                                selector.unregister(key.fileobj)
                                key.fileobj.close()
                            elif key.data == "error":
                                raise ValueError("native exit witness: unexpected encoder stderr")
                            else:
                                output.extend(data)
                                require(len(output) <= MAX_OUTPUT_BYTES, "encoder output exceeds its bound")
        finally:
            if child is not None:
                try:
                    # Exactly one cleanup attempt owns the original one-second
                    # budget, including failures in the pipe or wait loop.
                    code = self.reap_owned(child)
                finally:
                    for stream in (child.stdin, child.stdout, child.stderr):
                        if stream is not None:
                            stream.close()
        require(code == 0 and at == len(frame), "encoder did not consume and return the original frame")
        return bytes(output)

    def encode(self, job_id, nonce, persisted_exit):
        require(type(job_id) is str and type(nonce) is str
                and re.fullmatch("[0-9a-f]{32}", nonce) is not None,
                "original job and nonce required")
        job = job_id.encode("ascii", errors="strict")
        require(1 <= len(job) <= 128 and type(persisted_exit) is bytes
                and 3 <= len(persisted_exit) <= MAX_EXIT_BYTES
                and persisted_exit.startswith(b"{") and persisted_exit.endswith(b"}\n"),
                "complete original persisted exit bytes required")
        deadline = time.monotonic() + EXECUTION_SECONDS
        self.recheck(deadline)
        frame = b"HIAJWE01" + struct.pack("<Q", len(job)) + nonce.encode("ascii") + job + persisted_exit
        raw = self.invoke(frame, deadline)
        # HIA authors the bytes. This retained independent check never replaces
        # the native result that the original atomic publisher receives.
        expected = {"terminal_publication_protocol": 1, "job_id": job_id,
                    "launch_nonce": nonce, "exit_sha256": hashlib.sha256(persisted_exit).hexdigest()}
        require(raw == (json.dumps(expected, sort_keys=True) + "\n").encode("utf-8"),
                "native witness differs from the original raw-byte binding")
        self.recheck(deadline)
        return raw

    def close(self):
        if not self.closed:
            self.closed = True
            for name in ("image_fd", "captured_fd"):
                fd = getattr(self, name, None)
                if fd is not None:
                    os.close(fd)
                    setattr(self, name, None)

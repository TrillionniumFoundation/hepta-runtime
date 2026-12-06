#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Test-only scheduling barrier for this controller's exact Popen children.

SEIZE observes actual clone events. The first selected new worker threads stay
at their initial kernel ptrace stop until released. Existing instructions,
registers, memory, syscall returns, deadlines, and real signal delivery are
unchanged. The same tracer thread owns attach, wait, release, and detach.
"""
import ctypes
import os
import signal
import threading
import time
import traceback
import struct
from pathlib import Path

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
LIBC.ptrace.restype = ctypes.c_long
WALL = 0x40000000
SEIZE, INTERRUPT, GETEVENTMSG, CONT, DETACH = 0x4206, 0x4207, 0x4201, 7, 17
SYSCALL, GET_SYSCALL_INFO, PEEKDATA, TRACESYSGOOD = 24, 0x420e, 2, 1
TRACECLONE, EVENT_CLONE, EVENT_STOP = 8, 3, 128


def ptrace(request, tid, address=0, data=0):
    ctypes.set_errno(0)
    value = LIBC.ptrace(request, tid, address, data)
    error = ctypes.get_errno()
    if value == -1 and error:
        raise OSError(error, os.strerror(error), (request, tid))
    return value


class CloneBarrier:
    def __init__(self, process, count=1, file_open=None):
        assert process.poll() is None and 1 <= count <= 32
        with open('/proc/' + str(process.pid) + '/status') as stream:
            status = dict(line.rstrip().split(':', 1) for line in stream if ':' in line)
        assert int(status['PPid']) == os.getpid()
        assert int(status['Uid'].split()[0]) == os.geteuid()
        self.process, self.pid, self.count = process, process.pid, count
        self.file_open = None if file_open is None else str(Path(file_open).absolute())
        self.ready = threading.Event()
        self.release = threading.Event()
        self.stop = threading.Event()
        self.changed = threading.Condition()
        self.rows, self.errors = [], []
        self.held, self.selected = set(), set()
        self.thread = threading.Thread(target=self.run, name='core-owned-clone-barrier')

    def start(self):
        self.thread.start()
        assert self.ready.wait(10), 'owned child did not reach ptrace attach'
        self.check()
        return self

    def check(self):
        assert not self.errors, self.errors

    def wait_held(self, count=1, seconds=2):
        end = time.monotonic() + seconds
        with self.changed:
            while len(self.held) < count:
                self.check()
                remaining = end - time.monotonic()
                assert remaining > 0, ('actual worker did not reach clone barrier', count, self.rows)
                self.changed.wait(min(remaining, 0.05))
        self.check()

    def unblock(self):
        self.release.set()

    def finish(self):
        self.release.set()
        self.stop.set()
        self.thread.join(10)
        assert not self.thread.is_alive(), 'owned clone observer did not detach'
        self.check()
        assert len(self.selected) == self.count, (self.selected, self.count)
        return dict(pid=self.pid, selected_worker_tids=sorted(self.selected), events=self.rows,
                    text_data_registers_and_syscall_returns_unchanged=True,
                    absolute_deadlines_not_paused=True, detached=True, only_exact_owned_children=True,
                    held_at='initial-clone-stop' if self.file_open is None else 'actual-file-open-syscall-entry',
                    file_open=self.file_open)

    def open_path(self, tid, number, arguments):
        if number == 257:
            address, directory = arguments[1], ctypes.c_longlong(arguments[0]).value
        elif number == 2:
            address, directory = arguments[0], -100
        else:
            return None
        text = bytearray()
        base, part = None, b''
        for offset in range(4096):
            current = (address + offset) & ~7
            if current != base:
                value = ptrace(PEEKDATA, tid, current, 0)
                part = (value & ((1 << 64) - 1)).to_bytes(8, 'little')
                base = current
            byte = part[(address + offset) & 7]
            if byte == 0:
                break
            text.append(byte)
        else:
            raise AssertionError('actual open pathname exceeds original PATH bound')
        name = os.fsdecode(bytes(text))
        if not name.startswith('/'):
            base = os.readlink('/proc/' + str(tid) + ('/cwd' if directory == -100 else '/fd/' + str(directory)))
            name = os.path.join(base, name)
        return os.path.normpath(name)

    def run(self):
        traced, stopped, born, seeking = set(), set(), set(), set()
        try:
            ptrace(SEIZE, self.pid, 0, TRACECLONE | TRACESYSGOOD)
            traced.add(self.pid)
            ptrace(INTERRUPT, self.pid)
            who, status = os.waitpid(self.pid, WALL)
            assert who == self.pid and os.WIFSTOPPED(status)
            ptrace(CONT, self.pid)
            self.rows.append(dict(event='attached', tid=self.pid, status=status))
            self.ready.set()
            while not self.stop.is_set():
                progress = False
                for tid in tuple(traced):
                    if tid in stopped:
                        continue
                    who, status = os.waitpid(tid, WALL | os.WNOHANG)
                    if not who:
                        continue
                    assert who == tid
                    progress = True
                    if not os.WIFSTOPPED(status):
                        self.rows.append(dict(event='exited', tid=tid, status=status))
                        traced.remove(tid)
                        assert tid != self.pid, 'owned transport exited while tracing'
                        continue
                    stopped.add(tid)
                    sig, event = os.WSTOPSIG(status), status >> 16
                    if event == EVENT_CLONE:
                        child = ctypes.c_ulonglong()
                        ptrace(GETEVENTMSG, tid, 0, ctypes.byref(child))
                        child = child.value
                        assert child > 0 and child not in traced
                        traced.add(child)
                        born.add(child)
                        self.rows.append(dict(event='actual-clone', parent_tid=tid, child_tid=child))
                        sig = 0
                    elif event == EVENT_STOP:
                        sig = 0
                        if tid in born and len(self.selected) < self.count and not self.release.is_set():
                            if self.file_open is not None:
                                seeking.add(tid)
                                ptrace(SYSCALL, tid)
                                stopped.remove(tid)
                                continue
                            self.selected.add(tid)
                            with self.changed:
                                self.held.add(tid)
                                self.rows.append(dict(event='worker-held', tid=tid))
                                self.changed.notify_all()
                            continue
                    elif event == 0 and sig == signal.SIGTRAP | 0x80 and tid in seeking:
                        info = ctypes.create_string_buffer(128)
                        used = ptrace(GET_SYSCALL_INFO, tid, ctypes.sizeof(info), ctypes.byref(info))
                        raw = bytes(info)
                        assert 24 <= used <= len(raw) and raw[0] in (1, 2), (used, raw.hex())
                        assert struct.unpack_from('<I', raw, 4)[0] == 0xc000003e
                        number, arguments = None, None
                        if raw[0] == 1:
                            assert used >= 80
                            words = struct.unpack_from('<7Q', raw, 24)
                            number, arguments = words[0], words[1:]
                        if raw[0] == 1 and self.open_path(tid, number, arguments) == self.file_open:
                            seeking.remove(tid)
                            self.selected.add(tid)
                            with self.changed:
                                self.held.add(tid)
                                self.rows.append(dict(event='worker-held', tid=tid, syscall=number,
                                                      path=self.file_open, entered_callback=True,
                                                      kernel_syscall_info=raw[:used].hex(),
                                                      kernel_syscall_info_bytes=used, kernel_entry_op=raw[0]))
                                self.changed.notify_all()
                            continue
                        ptrace(SYSCALL, tid)
                        stopped.remove(tid)
                        continue
                    else:
                        assert event == 0, (tid, sig, event)
                        self.rows.append(dict(event='original-signal', tid=tid, signal=sig))
                    ptrace(SYSCALL if tid in seeking else CONT, tid, 0, sig)
                    stopped.remove(tid)
                if self.release.is_set():
                    for tid in tuple(self.held):
                        assert tid in stopped
                        ptrace(CONT, tid)
                        stopped.remove(tid)
                        with self.changed:
                            self.held.remove(tid)
                            self.rows.append(dict(event='worker-released', tid=tid))
                            self.changed.notify_all()
                if not progress:
                    self.stop.wait(0.0005)
        except BaseException:
            self.errors.append(traceback.format_exc())
            self.ready.set()
            with self.changed:
                self.changed.notify_all()
        finally:
            # No other thread may interrupt/detach these tracees: Linux binds
            # ptrace to the tracer TID. Keep every worker alive until detached.
            for tid in tuple(traced):
                try:
                    if tid not in stopped:
                        ptrace(INTERRUPT, tid)
                        who, status = os.waitpid(tid, WALL)
                        assert who == tid and os.WIFSTOPPED(status)
                        stopped.add(tid)
                    ptrace(DETACH, tid)
                    self.rows.append(dict(event='detached', tid=tid))
                    stopped.remove(tid)
                    traced.remove(tid)
                except BaseException:
                    self.errors.append(traceback.format_exc())


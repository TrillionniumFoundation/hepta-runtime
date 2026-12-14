#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the native HIA lock profile against real Linux OFDs and inodes.

The observer performs only the exact syscalls returned by the native HIA
state machine. Every case forks an owned child. The parent keeps its lock
descriptions and verifies they remain held after child descriptor teardown.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import select
import signal
import struct
import sys
import time

CAP = 384 << 20
MASK = (1 << 64) - 1
CASES = ('same-ofd-both', 'missing-owner', 'missing-legacy', 'unlocked-owner',
         'unlocked-legacy', 'wrong-owner-inode', 'swapped-locks', 'owner-mode',
         'legacy-mode', 'owner-symlink', 'owner-hardlink', 'directory-capability',
         'reopened-owner-description', 'duplicated-owner-capability')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def conflict(fd):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    fcntl.flock(fd, fcntl.LOCK_UN)
    return False


def native_child(image, directory, incoming, output_fd):
    for target, source in zip((196, 197), incoming, strict=True):
        if source is None:
            try:
                os.close(target)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
        else:
            os.dup2(source, target, inheritable=False)
    workspace = mmap.mmap(-1, CAP, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    view = (ctypes.c_ubyte * CAP).from_buffer(workspace)
    base = ctypes.addressof(view)
    source = ctypes.create_string_buffer(1)
    output = ctypes.create_string_buffer(64)
    put = lambda offset, value: struct.pack_into('<Q', workspace, offset, value & MASK)
    get = lambda offset: struct.unpack_from('<Q', workspace, offset)[0]
    # Original controller state inputs; no policy result is synthesized.
    root = os.fsencode(directory)
    put(24, os.geteuid())
    put(64, (3 << 20) + 8192)
    put(32976, 3 << 20)
    put(32984, len(root))
    workspace[3 << 20:(3 << 20) + len(root)] = root
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    calls = []
    accepted = False
    for _ in range(180):
        kind = image._entry(source, 0, output, 64, base, CAP)
        phase = get(0)
        if kind == 0:
            break
        if kind != 1:
            raise ValueError('unexpected native state plan before completed locks: ' + str(kind))
        fields = struct.unpack('<8Q', output.raw)
        number, *tail = fields
        arguments, pointers = tail[:6], tail[6]
        if phase == 40 and number == 258:
            accepted = get(392) >= 3 and get(400) >= 3
            if not accepted:
                raise ValueError('native state reached directories without both lock capabilities')
            for descriptor in (196, 197):
                try:
                    fcntl.fcntl(descriptor, fcntl.F_GETFD)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
                else:
                    raise ValueError('successful native profile did not consume its input capability')
            break
        physical = []
        for index, value in enumerate(arguments):
            mode = (pointers >> (2 * index)) & 3
            if mode not in (0, 3):
                raise ValueError('unexpected pointer capability kind in state plan')
            if mode == 3 and value >= CAP:
                raise ValueError('native state pointer exceeds its admitted work arena')
            physical.append(ctypes.c_ulonglong(base + value if mode == 3 else value))
        ctypes.set_errno(0)
        result = libc.syscall(ctypes.c_long(number), *physical)
        if result == -1:
            result = -ctypes.get_errno()
        calls.append({'phase': phase, 'syscall': number, 'result': result})
        put(8, result)
    else:
        raise ValueError('native state exceeded the finite original startup phases')
    value = {'accepted': accepted, 'calls': calls, 'last_phase': get(0),
             'owner_fd': get(392), 'legacy_fd': get(400), 'uid': os.getuid()}
    os.write(output_fd, json.dumps(value, sort_keys=True).encode())


def case(image, root, name):
    directory = root / name
    directory.mkdir(mode=0o700)
    paths = [directory / name for name in ('controller.owner.lock', 'controller.lock')]
    owned = []
    fds = []
    for path in paths:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        owned.append(fd)
        fds.append(fd)
    locked = [name != 'unlocked-owner', name != 'unlocked-legacy']
    for fd, held in zip(fds, locked, strict=True):
        if held:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    incoming = list(fds)
    if name == 'missing-owner':
        incoming[0] = None
    elif name == 'missing-legacy':
        incoming[1] = None
    elif name == 'wrong-owner-inode':
        alternate = os.open(directory / 'other.lock', os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600)
        owned.append(alternate)
        fcntl.flock(alternate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        incoming[0] = alternate
    elif name == 'swapped-locks':
        incoming.reverse()
    elif name in ('owner-mode', 'legacy-mode'):
        os.fchmod(fds[0 if name == 'owner-mode' else 1], 0o640)
    elif name == 'owner-symlink':
        target = directory / 'original.lock'
        paths[0].rename(target)
        paths[0].symlink_to(target.name)
    elif name == 'owner-hardlink':
        os.link(paths[0], directory / 'second-name.lock')
    elif name == 'directory-capability':
        alternate = os.open(directory, os.O_DIRECTORY | os.O_CLOEXEC)
        owned.append(alternate)
        incoming[0] = alternate
    elif name == 'reopened-owner-description':
        alternate = os.open(paths[0], os.O_RDWR | os.O_CLOEXEC)
        owned.append(alternate)
        incoming[0] = alternate
    elif name == 'duplicated-owner-capability':
        incoming[1] = incoming[0]
    read, write = os.pipe2(os.O_CLOEXEC)
    child = os.fork()
    if child == 0:
        os.close(read)
        try:
            native_child(image, directory, incoming, write)
        except BaseException as error:
            os.write(write, json.dumps({'error': type(error).__name__ + ': ' + str(error)}).encode())
            os._exit(1)
        os._exit(0)
    os.close(write)
    deadline = time.monotonic() + 15
    data = bytearray()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                os.kill(child, signal.SIGKILL)
                raise TimeoutError('owned native lock child')
            ready, _, _ = select.select([read], [], [], remaining)
            if not ready:
                continue
            part = os.read(read, 32768)
            if not part:
                break
            data.extend(part)
        pid, status = os.waitpid(child, 0)
        child = 0
        value = json.loads(data)
        if os.waitstatus_to_exitcode(status) != 0 or 'error' in value:
            raise ValueError('native state child failed: ' + str(value))
        if value['accepted'] != (name == 'same-ofd-both'):
            raise ValueError('native state policy outcome differs: ' + name + ': ' + str(value))
        retained = []
        for original, held in zip(fds, locked, strict=True):
            # /proc/self/fd opens a distinct description of this exact inode,
            # including a renamed inode in the symlink refusal control.
            probe = os.open('/proc/self/fd/' + str(original), os.O_RDWR | os.O_CLOEXEC)
            try:
                actual = conflict(probe)
            finally:
                os.close(probe)
            if actual != held:
                raise ValueError('child changed parent lock ownership: ' + name)
            retained.append(actual)
        return {'case': name, 'passed': True, 'parent_locks_unchanged': retained, **value}
    finally:
        os.close(read)
        if child:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
        for fd in owned:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'build', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.path.insert(0, str(args.source))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    raw = (args.build / 'state.flat').read_bytes()
    component = json.loads((args.build / 'component.json').read_bytes())
    if pin(raw) != component['state_image']:
        raise ValueError('complete native state image changed')
    image = NativeHiaJsonImage(raw, pin(raw)['sha256'])
    report = {'schema': 'hepta.hia.mcp.inherited-controller-real-kernel-controls.v1',
              'native_image': pin(raw), 'passed': False, 'cases': [],
              'scope': 'native original state walk and lock continuations with actual Linux syscalls'}
    try:
        for name in CASES:
            report['cases'].append(case(image, args.output, name))
            print('REAL_NATIVE_LOCK_CONTROL', name, 'PASS', flush=True)
        report['passed'] = True
    finally:
        (args.output / 'result.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

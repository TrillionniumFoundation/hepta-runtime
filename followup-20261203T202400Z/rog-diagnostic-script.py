"""Diagnose one exact retained installer/package within its original 60 seconds.

This is a new instrumented invocation, never a continuation or qualification of
the original failed default gate. Product source, images and retained output
are not modified. All original bytes and the failed task remain authoritative.
"""
from __future__ import annotations

import ctypes
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import time
import traceback
import types


BASE = Path('/var/tmp/hia-prepare-perf-a0c846c577cc')
PARENT = BASE / 'current-native-consumer-D93dc-R24dd-v1'
ORIGINAL = PARENT / 'default-distribution/omitted'
RELEASE = ORIGINAL / 'work-0/release'
OUTPUT = BASE / 'R5-D93-ordinary-install-syscall-diagnostic-v1'
RUNTIME = BASE / 'source-R24dd-native-current-v1'
HEPTA = BASE / 'source-D93dc-exact-git-v4/source'
INSTALLER = RELEASE / 'source-bootstrap/hia-release-set'
PACKAGE = RELEASE / 'release/store.hiapack'
STRACE = Path('/usr/bin/strace')
OWNER = RUNTIME / '.github/scripts/hia_native_prepare.py'
SELF = BASE / 'rog_R5_D93_ordinary_install_syscall_diagnostic_v1.py'
START = time.monotonic()
DEADLINE = START + 300
COMMAND_SECONDS = 60
TRACE_LIMIT = 32 << 20

INPUTS = {
    'original_parent': (PARENT / 'report.json', 12363,
        'b8368d150b613080eaa0d950354a3e5abf436a04e49c83752eb812ec53b314b4', 1, None),
    'original_failure': (ORIGINAL / 'ordinary-native-install.json', 515,
        '4ac6a5880e07b68b7b53262e200bb624235876012418a7b3c65da1d89f263cc0', 1, None),
    'native_distribution': (RELEASE / 'distribution.json', 76798,
        '465e0b0bf9eb3a4119964325314461077d9238ba735486c04fb30270e7f7e5bb', 1, 0o400),
    'installer': (INSTALLER, 270112,
        '8cdc2c219a5b007cb238301adb508da517da952ee8969aa20e8155499f9941ba', 1, 0o500),
    'package': (PACKAGE, 314367937,
        'c70aacf050a88149b961dfeec800a99915eb6d34ef7388ec12cf51d1e8f3fe8c', 3, 0o400),
    'strace': (STRACE, 2370264,
        'f47342683309e807bca57d6d89b82f94a9b39aa614e9c28c2b67cefbc35eee58', 1, 0o755),
    'owner': (OWNER, 67738,
        '98c03b763e8032f104ed3c4fda49daf76934558ee47663bbedc841d6fd6358ad', 1, None),
    'original_qualifier': (HEPTA / 'tools/qualify_hia_native_default_distribution.py', 21674,
        '1c860e072c6ba03a0fce000cd2d082ae96ddd486e5469e08c296bccefbe44486', 1, None),
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def remaining():
    value = DEADLINE - time.monotonic()
    need(value > 0, 'diagnostic observation exceeded its independent 300 seconds')
    return value


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def parent_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


class Held:
    """Hold every ancestor and the ordinary leaf across both complete reads."""

    def __init__(self, path, maximum, *, links=1, mode=None, owner=None):
        self.path = Path(path)
        need(self.path.is_absolute() and '..' not in self.path.parts,
             'canonical absolute input path required')
        self.maximum, self.expected_links = maximum, links
        self.fds, self.parents, self.fd = [], [], None
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            self.fds.append(os.open('/', flags | os.O_DIRECTORY))
            for part in self.path.parts[1:-1]:
                fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=self.fds[-1])
                before = os.fstat(fd)
                self.parents.append((self.fds[-1], part, fd, parent_stamp(before)))
                self.fds.append(fd)
            self.fd = os.open(self.path.name, flags, dir_fd=self.fds[-1])
            self.before = os.fstat(self.fd)
            need(stat.S_ISREG(self.before.st_mode) and self.before.st_nlink == links
                 and 0 <= self.before.st_size <= maximum,
                 'input kind, exact link count or size differs: ' + str(path))
            need(owner is None or self.before.st_uid == owner, 'input owner differs')
            need(mode is None or stat.S_IMODE(self.before.st_mode) == mode, 'input mode differs')
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        need(stamp(os.fstat(self.fd)) == stamp(self.before)
             and stamp(os.stat(self.path.name, dir_fd=self.fds[-1], follow_symlinks=False))
                 == stamp(self.before), 'held input was changed or replaced: ' + str(self.path))
        for parent, name, fd, expected in self.parents:
            need(parent_stamp(os.fstat(fd)) == expected
                 and parent_stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,
                 'held ancestor changed: ' + str(self.path))

    def read(self, *, keep=False):
        self.check()
        sha, blob = hashlib.sha256(), hashlib.sha1(
            b'blob ' + str(self.before.st_size).encode() + b'\0')
        at, parts = 0, []
        while True:
            remaining()
            chunk = os.pread(self.fd, 1 << 20, at)
            if not chunk:
                break
            at += len(chunk)
            need(at <= self.maximum, 'held input exceeded its bound')
            sha.update(chunk)
            blob.update(chunk)
            if keep:
                parts.append(chunk)
        need(at == self.before.st_size, 'complete held input length differs')
        self.check()
        row = {'path': str(self.path), 'bytes': at, 'sha256': sha.hexdigest(),
               'git_blob': blob.hexdigest(), 'mode': stat.S_IMODE(self.before.st_mode),
               'identity': [str(value) for value in stamp(self.before)]}
        return row, b''.join(parts) if keep else None

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        for fd in reversed(self.fds):
            os.close(fd)
        self.fds.clear()


class OwnedDirectory:
    """Only a new child of the fixed BASE is writable by this observer."""

    def __init__(self):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        self.fds, self.parents, self.fd = [], [], None
        self.before = None
        try:
            self.fds.append(os.open('/', flags))
            for part in BASE.parts[1:]:
                parent = self.fds[-1]
                fd = os.open(part, flags, dir_fd=parent)
                self.parents.append((parent, part, fd, parent_stamp(os.fstat(fd))))
                self.fds.append(fd)
            os.mkdir(OUTPUT.name, mode=0o700, dir_fd=self.fds[-1])
            self.fd = os.open(OUTPUT.name, flags, dir_fd=self.fds[-1])
            self.before = os.fstat(self.fd)
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        need(parent_stamp(os.fstat(self.fd)) == parent_stamp(self.before)
             and parent_stamp(os.stat(OUTPUT.name, dir_fd=self.fds[-1], follow_symlinks=False))
                 == parent_stamp(self.before)
             and stat.S_IMODE(self.before.st_mode) == 0o700
             and self.before.st_uid == os.getuid(), 'private output identity differs')
        for parent, name, fd, expected in self.parents:
            need(parent_stamp(os.fstat(fd)) == expected
                 and parent_stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,
                 'private output ancestor changed')

    def save(self, name, value):
        self.check()
        need(re.fullmatch(r'[a-z0-9][a-z0-9.-]*', name), 'ordinary evidence filename required')
        raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
        need(len(raw) <= 2 << 20, 'diagnostic report is too large')
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                     | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        try:
            view = memoryview(raw)
            while view:
                size = os.write(fd, view)
                need(size > 0, 'diagnostic save made no progress')
                view = view[size:]
            os.fsync(fd)
            info = os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600
                 and info.st_size == len(raw)
                 and stamp(os.stat(name, dir_fd=self.fd, follow_symlinks=False)) == stamp(info),
                 'published evidence differs')
        finally:
            os.close(fd)
        os.fsync(self.fd)
        self.check()
        return pin(raw)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        for fd in reversed(self.fds):
            os.close(fd)
        self.fds.clear()


def trace_summary(raw):
    """Lossless original trace remains separate; numbers below describe syscalls only."""
    text = raw.decode('utf-8', errors='strict')
    # -ttt provides realtime timestamps, not monotonic phase or CPU time.
    pattern = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+([a-z_0-9]+)\((.*)\)\s+=\s+(.+?)(?:\s+<(\d+\.\d+)>)?$')
    counts, byte_totals, syscall_seconds, markers, unmatched = {}, {}, {}, [], []
    previous, monotone = {}, True
    for number, line in enumerate(text.splitlines(), 1):
        match = pattern.match(line)
        if match is None:
            unmatched.append({'line': number, 'text': line})
            continue
        pid, clock, name, args, result, elapsed = match.groups()
        now = Decimal(clock)
        monotone = monotone and (pid not in previous or now >= previous[pid])
        previous[pid] = now
        counts[name] = counts.get(name, 0) + 1
        if elapsed is not None:
            syscall_seconds[name] = syscall_seconds.get(name, Decimal(0)) + Decimal(elapsed)
        returned = re.match(r'(-?\d+)(?:\s|$)', result)
        returned_int = int(returned.group(1)) if returned else None
        if name in ('read', 'pread64', 'write', 'pwrite64') and returned_int is not None and returned_int > 0:
            byte_totals[name] = byte_totals.get(name, 0) + returned_int
        marker = None
        if name == 'execve':
            marker = 'image_exec'
        elif name == 'read' and args.startswith('0,') and returned_int == 0:
            marker = 'captured_stdin_eof'
        elif name == 'mprotect' and 'PROT_READ' in args and 'PROT_WRITE' not in args:
            marker = 'captured_package_readonly'
        elif name in ('mkdirat', 'renameat2', 'getdents64'):
            marker = name
        if marker:
            markers.append({'line': number, 'pid': pid, 'realtime_seconds': clock,
                            'syscall_seconds': elapsed, 'marker': marker, 'text': line})
    need(len(unmatched) <= 1000 and len(markers) <= 10000, 'unexpected trace structure')
    return {'scope': 'instrumented complete syscall trace; not an original gate pass',
            'timestamp_clock': 'strace -ttt realtime; no monotonic or CPU equivalence claimed',
            'per_pid_timestamps_nondecreasing': monotone, 'counts': counts,
            'positive_returned_bytes': {k: str(v) for k, v in byte_totals.items()},
            'syscall_reported_seconds': {k: str(v) for k, v in syscall_seconds.items()},
            'markers': markers, 'unparsed_original_lines': unmatched,
            'complete_original_trace_retained': True,
            'pure_hash_cpu_seconds_known': False}


def main():
    need(sys.platform == 'linux' and sys.flags.isolated and sys.dont_write_bytecode
         and not sys.flags.optimize and len(sys.argv) == 2
         and re.fullmatch(r'[0-9a-f]{64}', sys.argv[1])
         and Path(__file__).absolute() == SELF and os.getuid() == 1000,
         'exact isolated Linux invocation, uid and source pin required')
    os.umask(0o077)
    report = {'schema': 'hepta.r5-d93.ordinary-install-syscall-diagnostic.v1',
              'status': 'HOLD', 'observation_seconds': 300, 'command_seconds': 60,
              'owned_cleanup_seconds': 3, 'original_parent_status': 'HOLD',
              'original_key_reused': False, 'new_installed16_started': False,
              'native_qualification_granted': False, 'instrumented_invocation': True,
              'input_before': {}, 'input_after': {}, 'output': str(OUTPUT)}
    directory, owner, child, handles = None, None, None, {}
    trace_fd = None
    cleanup_done = False
    try:
        directory = OwnedDirectory()
        boot_fd = os.open('/proc/sys/kernel/random/boot_id', os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            boot = os.read(boot_fd, 64)
            need(os.read(boot_fd, 1) == b'' and boot == b'dd08e59f-12c1-4844-83cb-0387fb415de1\n',
                 'diagnostic requires the exact original ROG boot')
            report['boot_id'] = boot.decode().strip()
            report['uname'] = list(os.uname())
        finally:
            os.close(boot_fd)
        raw_inputs = {}
        inputs = dict(INPUTS)
        inputs['observer'] = (SELF, 65536, sys.argv[1], 1, None)
        for name, (path, size, expected, links, mode) in inputs.items():
            held = Held(path, size, links=links, mode=mode,
                        owner=0 if name == 'strace' else os.getuid())
            handles[name] = held
            row, raw = held.read(keep=name in ('owner', 'original_parent', 'original_failure', 'native_distribution'))
            report['input_before'][name] = row
            need((row['bytes'] == size or name == 'observer') and row['sha256'] == expected,
                 'fixed whole input differs: ' + name)
            if name == 'strace':
                need(os.listxattr(held.fd) == [], 'the diagnostic must not introduce tracer capabilities')
            raw_inputs[name] = raw
        parent = json.loads(raw_inputs['original_parent'])
        failure = json.loads(raw_inputs['original_failure'])
        distribution = json.loads(raw_inputs['native_distribution'])
        need(parent['status'] == 'HOLD' and parent['sources']['runtime']['commit']
             == '24ddfd69abe1e7376a5790c1946f90f78ff4e549'
             and parent['sources']['hepta']['commit'] == '93dc38752bc4300664d57aee58086a7c6d92fda8',
             'original parent identity differs')
        original_argv = [str(INSTALLER), 'install', str(ORIGINAL / 'ordinary-depot'), INPUTS['package'][2]]
        need(failure['argv'] == original_argv and failure['passed'] is False
             and failure['timed_out'] is True and failure['terminal'] is True
             and failure['timeout_seconds'] == 60, 'original bounded failure differs')
        need(distribution['passed'] is True and distribution['installed_rebuild_equal'] is True
             and distribution['package']['sha256'] == INPUTS['package'][2]
             and distribution['package']['bytes'] == INPUTS['package'][1]
             and distribution['installed_members_verified'] == 369
             and distribution['source'] == str(HEPTA), 'retained actual distribution differs')
        module = types.ModuleType('fixed_r5_original_native_owner')
        module.__file__ = str(OWNER)
        exec(compile(raw_inputs['owner'], str(OWNER), 'exec'), module.__dict__)
        owner = module.Owner()
        need(os.statvfs(OUTPUT).f_bavail * os.statvfs(OUTPUT).f_frsize >= 1 << 30,
             'new private installation requires one GiB free')
        # The original Owner launch uses DEVNULL. This one explicit launch binds
        # only stdin to the already fully read retained package FD; all tick,
        # pidfd identity, reap, cancellation and shared 3-second cleanup are original.
        os.mkdir('depot', mode=0o700, dir_fd=directory.fd)
        diagnostic_argv = [str(INSTALLER), 'install', str(OUTPUT / 'depot'), INPUTS['package'][2]]
        need(original_argv[:2] == diagnostic_argv[:2] and original_argv[3:] == diagnostic_argv[3:],
             'instrumented installer inputs differ beyond the new private depot')
        calls = ('execve,execveat,read,pread64,write,pwrite64,openat,close,fstat,newfstatat,'
                 'mmap,mprotect,munmap,fsync,fdatasync,fchmod,mkdirat,renameat2,lseek,getdents64,'
                 'getrandom,geteuid,exit,exit_group')
        # Publish the trace file relative to our held output FD. The tracer
        # receives only this owned output FD and reopens its own /proc FD link,
        # never a mutable parent pathname or a caller-selected destination.
        trace_fd = os.open('install.trace', os.O_RDWR | os.O_CREAT | os.O_EXCL
                           | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=directory.fd)
        trace_before = os.fstat(trace_fd)
        command = [str(STRACE), '-f', '-qq', '-ttt', '-T', '-s', '0', '-e', 'trace=' + calls,
                   '-o', '/proc/self/fd/' + str(trace_fd), '--', *diagnostic_argv]
        report['original_argv'], report['argv'] = original_argv, command
        report['environment'] = {'PATH': '', 'LANG': 'C', 'LC_ALL': 'C'}
        report['input_package_fd'] = handles['package'].fd
        report['owned_trace_fd'] = trace_fd
        report['trace_fd_before'] = [str(v) for v in stamp(trace_before)]
        os.lseek(handles['package'].fd, 0, os.SEEK_SET)
        before_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        started = time.monotonic()
        command_deadline = started + COMMAND_SECONDS
        need(remaining() > COMMAND_SECONDS + 3, 'insufficient original command and cleanup budget')
        directory.save('prelaunch.json', report)
        directory.check()
        out = os.open('install.stdout', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                      0o600, dir_fd=directory.fd)
        err = None
        try:
            err = os.open('install.stderr', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                          0o600, dir_fd=directory.fd)
            child = subprocess.Popen(command, stdin=handles['package'].fd, stdout=out, stderr=err,
                                     start_new_session=True, cwd=HEPTA, env=report['environment'],
                                     pass_fds=(trace_fd,))
            owner.processes[child.pid] = child
            owner.direct_pidfds[child.pid] = os.pidfd_open(child.pid)
            owner.observed_echild = False
            owner.events.append({'kind': 'started', 'name': 'instrumented-install', 'pid': child.pid,
                                 'command': command, 'at_ns': time.monotonic_ns()})
        finally:
            os.close(out)
            if err is not None:
                os.close(err)
        report['pid'] = child.pid
        while child.returncode is None and not owner.interrupted and time.monotonic() < command_deadline:
            owner.tick()
            need(os.fstat(trace_fd).st_size <= TRACE_LIMIT, 'instrumented trace exceeded its original diagnostic cap')
            if child.returncode is None:
                time.sleep(min(0.025, max(0, command_deadline - time.monotonic())))
        owner.tick()
        report['command_before_cleanup'] = {
            'elapsed_seconds': time.monotonic() - started, 'exit_code': child.returncode,
            'deadline_reached': time.monotonic() >= command_deadline,
            'observed_echild': owner.observed_echild, 'interrupted': owner.interrupted}
        report['instrumented_command_completed_within_original_budget'] = (
            child.returncode == 0 and owner.observed_echild and not owner.interrupted
            and time.monotonic() < command_deadline)
        report['cleanup'] = owner.cleanup()
        cleanup_done = True
        report['command_after_cleanup'] = {'elapsed_seconds': time.monotonic() - started,
                                            'exit_code': child.returncode,
                                            'observed_echild': owner.observed_echild}
        after_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        report['owned_descendant_usage'] = {
            'scope': 'RUSAGE_CHILDREN after minus before for this only new owned process family; includes strace',
            'user_seconds': after_usage.ru_utime - before_usage.ru_utime,
            'system_seconds': after_usage.ru_stime - before_usage.ru_stime,
            'minor_faults': after_usage.ru_minflt - before_usage.ru_minflt,
            'major_faults': after_usage.ru_majflt - before_usage.ru_majflt,
            'input_blocks': after_usage.ru_inblock - before_usage.ru_inblock,
            'output_blocks': after_usage.ru_oublock - before_usage.ru_oublock}
        need(report['cleanup']['complete'] is True and report['cleanup']['remaining_children'] == []
             and report['cleanup']['elapsed_seconds'] < 3 and not owner.interrupted,
             'instrumented child ownership did not close within original cleanup')
        report['streams'] = {}
        for name, maximum in (('install.stdout', 1 << 20), ('install.stderr', 1 << 20), ('install.trace', TRACE_LIMIT)):
            held = Held(OUTPUT / name, maximum, owner=os.getuid())
            try:
                row, raw = held.read(keep=True)
                report['streams'][name] = row
                if name == 'install.trace':
                    need(held.before.st_dev == trace_before.st_dev
                         and held.before.st_ino == trace_before.st_ino
                         and held.before.st_mode == trace_before.st_mode
                         and held.before.st_uid == trace_before.st_uid
                         and held.before.st_nlink == 1
                         and stamp(os.fstat(trace_fd)) == stamp(held.before),
                         'trace output lost its original held descriptor')
                    report['syscalls'] = trace_summary(raw)
            finally:
                held.close()
        for name, held in handles.items():
            row, _ = held.read()
            report['input_after'][name] = row
            need(row == report['input_before'][name], 'complete retained input changed: ' + name)
            if name == 'strace':
                need(os.listxattr(held.fd) == [], 'tracer capabilities changed')
        report['status'] = 'DIAGNOSTIC_CAPTURE_COMPLETE_NOT_QUALIFIED'
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error),
                           'traceback': traceback.format_exc()}
    finally:
        if owner is not None:
            try:
                if not cleanup_done:
                    report['cleanup'] = owner.cleanup()
                    cleanup_done = True
                report['owner_events'] = owner.events
            except BaseException as error:
                report['status'] = 'HOLD'
                report['cleanup_error'] = type(error).__name__ + ': ' + str(error)
            finally:
                owner.close()
        for held in handles.values():
            held.close()
        if trace_fd is not None:
            os.close(trace_fd)
        report['elapsed_seconds'] = time.monotonic() - START
        if time.monotonic() >= DEADLINE:
            report['status'] = 'HOLD'
            report['final_deadline_exceeded'] = True
        if directory is not None:
            try:
                receipt = directory.save('report.json', report)
                if time.monotonic() >= DEADLINE:
                    report['status'] = 'HOLD'
                    report['final_save_deadline_exceeded'] = True
                    receipt = directory.save('late-report.json', report)
                print(json.dumps({'status': report['status'], 'output': str(OUTPUT),
                                  'receipt': receipt}, sort_keys=True), flush=True)
                if time.monotonic() >= DEADLINE:
                    report['status'] = 'HOLD'
                    report['final_output_deadline_exceeded'] = True
                    directory.save('late-output.json', report)
            finally:
                directory.close()
        else:
            print(json.dumps(report, sort_keys=True), flush=True)
    return int(report['status'] != 'DIAGNOSTIC_CAPTURE_COMPLETE_NOT_QUALIFIED')


if __name__ == '__main__':
    raise SystemExit(main())

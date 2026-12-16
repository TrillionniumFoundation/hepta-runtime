"""Finite Linux owner for one selected Rust CI matrix cell.

This new development-only controller has a 1,800-second Rust build/test budget
and a three-second cleanup budget. It does not alter or replace any HIA/native
qualification owner or its limits. It owns the fixed companion Rust workload
only; it is not a security sandbox and does not claim a historical inventory
of every descendant that existed during the build.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
PROCESS_SECONDS = 1800
CLEANUP_SECONDS = 3
MAX_EVENTS = 16384


def require(value, message):
    if not value:
        raise RuntimeError(message)


def write(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def capture(path):
    first = path.lstat()
    require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1, 'bound input is not an ordinary file')
    raw = path.read_bytes()
    last = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    physical = [getattr(last, field) for field in fields]
    require(physical == [getattr(first, field) for field in fields], 'bound input changed during read')
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'physical': physical}


def identity(pid):
    raw = Path('/proc/%d/stat' % pid).read_bytes()
    require(len(raw) <= 65536 and raw.startswith((str(pid) + ' (').encode()), 'invalid process stat')
    end = raw.rfind(b')')
    fields = raw[end + 2:].split()
    require(end >= 0 and len(fields) >= 20, 'incomplete process stat')
    return {'pid': pid, 'ppid': int(fields[1]), 'pgid': int(fields[2]),
            'sid': int(fields[3]), 'start_ticks': int(fields[19])}


def children():
    tasks = list(Path('/proc/self/task').iterdir())
    require(len(tasks) == 1 and tasks[0].name == str(os.getpid()), 'owner must remain single-threaded')
    entries = [path for path in Path('/proc').iterdir() if path.name.isdigit()]
    require(len(entries) <= 16384, 'bounded process metadata inventory exceeded')
    found = []
    for path in entries:
        try:
            item = identity(int(path.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
        if item['ppid'] == os.getpid():
            found.append(item)
    require(len(found) <= 4096, 'owned child count exceeded')
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--profile', choices=('default', 'c703-native-v1'), required=True)
    parser.add_argument('--features', choices=('all', 'no-default'), required=True)
    args = parser.parse_args()
    source, output = args.source.resolve(strict=True), args.output.resolve(strict=True)
    require(not output.is_relative_to(source), 'evidence must remain outside the tested source')
    controls = output / 'controls'
    controls.mkdir(mode=0o700)
    paths = {'owner': Path(__file__).resolve(), 'workload': ROOT / 'run_discovery_rust_controls.py',
             'source_binding': ROOT / 'SOURCE_BINDING.json', 'python': Path(sys.executable).resolve()}
    before = {name: capture(path) for name, path in paths.items()}
    write(output / 'RUST_OWNER_INPUTS_BEFORE.json', before)
    binding = json.loads(paths['source_binding'].read_bytes())
    require(binding['process_budget_seconds'] == PROCESS_SECONDS and
            binding['cleanup_budget_seconds'] == CLEANUP_SECONDS, 'Rust CI budget binding changed')
    require(sys.platform == 'linux' and hasattr(os, 'WNOWAIT'), 'Linux WNOWAIT owner required')
    interrupted, events, observed, signalled = [], [], {}, set()
    signal.signal(signal.SIGTERM, lambda number, frame: interrupted.append(number))
    signal.signal(signal.SIGINT, lambda number, frame: interrupted.append(number))
    report = {'schema': 'runtime.discovery-rust-ci-owner.v1', 'status': 'OWNER_FAILED',
        'supervisor_pid': os.getpid(), 'parent_pid': os.getppid(),
        'process_budget_seconds': PROCESS_SECONDS, 'cleanup_budget_seconds': CLEANUP_SECONDS,
        'source_commit': binding['source_commit'], 'source_tree': binding['source_tree'],
        'profile': args.profile, 'features': args.features, 'events': events,
        'interrupted_signals': interrupted, 'historical_descendant_inventory_complete': False,
        'event_overflow': False, 'subreaper_enabled': False, 'returncode': None,
        'timed_out': False, 'exit_observed_before_deadline': False,
        'cleanup': {'complete': False, 'observed_echild': False, 'leader_reaped': False,
                    'deadline_exceeded': False, 'errors': []}}
    process = None
    started = time.monotonic_ns()
    deadline = started + PROCESS_SECONDS * 10**9

    def event(kind, **values):
        if len(events) < MAX_EVENTS:
            events.append({'kind': kind, 'monotonic_ns': time.monotonic_ns(), **values})
        else:
            report['event_overflow'] = True

    def remember(item):
        require(item['ppid'] == os.getpid(), 'process is not a direct owned child')
        key = (item['pid'], item['start_ticks'])
        if key not in observed:
            observed[key] = item
            event('owned_child_observed', **item)
        return key

    try:
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and not children(),
                'fresh owner requires default SIGCHLD and no existing child')
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.restype = ctypes.c_int
        require(libc.prctl(36, 1, 0, 0, 0) == 0, 'subreaper configuration failed')
        readback = ctypes.c_int()
        require(libc.prctl(37, ctypes.byref(readback), 0, 0, 0) == 0 and readback.value == 1,
                'subreaper readback failed')
        report['subreaper_enabled'] = True
        require(libc.prctl(1, signal.SIGTERM, 0, 0, 0) == 0, 'parent-death notification unavailable')
        require(os.getppid() == report['parent_pid'] and not interrupted, 'owner parent changed')
        command = [sys.executable, '-I', '-B', str(paths['workload']), '--source', str(source),
                   '--output', str(controls), '--profile', args.profile, '--features', args.features]
        write(output / 'RUST_OWNER_STARTED.json', {'command': command, 'started_ns': started,
              'deadline_ns': deadline, 'source_commit': binding['source_commit']})
        with (output / 'rust-workload.log').open('xb') as log:
            process = subprocess.Popen(command, cwd=source, stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.STDOUT, close_fds=True)
        report['leader_pid'] = process.pid
        remember(identity(process.pid))
        while not interrupted:
            terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            now = time.monotonic_ns()
            if now >= deadline:
                report['timed_out'] = True
                break
            if terminal is not None:
                require(terminal.si_pid == process.pid, 'terminal observation names another child')
                report['exit_observed_before_deadline'] = True
                event('leader_exit_observed', pid=terminal.si_pid,
                      si_code=terminal.si_code, si_status=terminal.si_status)
                break
            time.sleep(min(0.02, (deadline - now) / 10**9))
    except BaseException:
        report['error'] = traceback.format_exc()
    finally:
        cleanup = report['cleanup']
        cleanup_started = time.monotonic_ns()
        cleanup_deadline = cleanup_started + CLEANUP_SECONDS * 10**9
        while report['subreaper_enabled']:
            if time.monotonic_ns() >= cleanup_deadline:
                cleanup['deadline_exceeded'] = True
                break
            try:
                for item in children():
                    key = remember(item)
                    pid = item['pid']
                    terminal = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if terminal is None and key not in signalled:
                        os.kill(pid, signal.SIGKILL)
                        signalled.add(key)
                        event('owned_child_sigkill', pid=pid, start_ticks=key[1])
                while True:
                    try:
                        terminal = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    except ChildProcessError:
                        cleanup['observed_echild'] = True
                        break
                    if terminal is None:
                        break
                    key = remember(identity(terminal.si_pid))
                    pid, status = os.waitpid(terminal.si_pid, os.WNOHANG)
                    require(pid == terminal.si_pid, 'terminal child was not reaped')
                    code = os.waitstatus_to_exitcode(status)
                    event('owned_child_reaped', pid=pid, start_ticks=key[1], returncode=code)
                    if process is not None and pid == process.pid:
                        process.returncode = code
                        report['returncode'] = code
                        cleanup['leader_reaped'] = True
                if cleanup['observed_echild']:
                    cleanup['deadline_exceeded'] = time.monotonic_ns() >= cleanup_deadline
                    cleanup['complete'] = not cleanup['deadline_exceeded'] and not children()
                    break
            except BaseException:
                cleanup['errors'].append(traceback.format_exc())
                break
            time.sleep(min(0.01, max(0, cleanup_deadline - time.monotonic_ns()) / 10**9))
        cleanup['elapsed_ns'] = time.monotonic_ns() - cleanup_started
        try:
            cleanup['remaining_direct_children'] = children()
        except BaseException:
            cleanup['errors'].append(traceback.format_exc())
            cleanup['complete'] = False
        after = {}
        for name, path in paths.items():
            try:
                after[name] = capture(path)
            except BaseException:
                report.setdefault('readback_errors', []).append(traceback.format_exc())
        write(output / 'RUST_OWNER_INPUTS_AFTER.json', after)
        report['bound_inputs_unchanged'] = before == after
        report['observed_direct_and_adopted_children'] = list(observed.values())
        if not cleanup['complete'] or cleanup['errors'] or report['event_overflow']:
            report['status'] = 'CLEANUP_HOLD'
        elif report.get('error') or report.get('readback_errors') or before != after:
            report['status'] = 'OWNER_FAILED'
        elif interrupted:
            report['status'] = 'RUST_CONTROLS_INTERRUPTED'
        elif report['timed_out']:
            report['status'] = 'RUST_CONTROLS_TIMEOUT'
        elif report['returncode'] == 0 and report['exit_observed_before_deadline']:
            report['status'] = 'RUST_CONTROLS_COMPLETED'
        else:
            report['status'] = 'RUST_CONTROLS_FAILED'
        report['elapsed_ns'] = time.monotonic_ns() - started
        write(output / 'RUST_OWNER.json', report)
    print(json.dumps({key: value for key, value in report.items() if key not in (
        'events', 'observed_direct_and_adopted_children')}, sort_keys=True))
    return 0 if report['status'] == 'RUST_CONTROLS_COMPLETED' else 1


if __name__ == '__main__':
    raise SystemExit(main())

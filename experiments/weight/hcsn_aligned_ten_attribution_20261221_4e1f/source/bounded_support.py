"""Inherited bounded Cargo pipe/CPU/disk accounting; no command at import.
Taken from the qualified focused21 driver. Only fixed log stem renamed cargo.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import resource
import selectors
import signal
import subprocess
import sys
import time
import traceback


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def check_pin(row):
    path = Path(row['path'])
    need(not path.is_symlink(), 'PIN_SYMLINK:' + str(path))
    raw = path.read_bytes()
    need(len(raw) == row['bytes'] and sha(raw) == row['sha256'], 'PIN:' + str(path))


def check_sources(protocol):
    root = Path(protocol['source_root'])
    rows = protocol['source_files']
    need(len(rows) == 726 and len({x['path'] for x in rows}) == 726, 'SOURCE_COUNT')
    actual = sorted(p.relative_to(root).as_posix() for p in root.rglob('*')
                    if p.is_file() or p.is_symlink())
    need(actual == sorted(x['path'] for x in rows), 'SOURCE_PATH_SET')
    for row in rows:
        check_pin({**row, 'path': str(root / row['path'])})


def final_identity_checks(protocol):
    checks = []
    for row in protocol['pins']:
        result = {'path': row['path'], 'expected_bytes': row['bytes'],
                  'expected_sha256': row['sha256'], 'passed': False}
        try:
            check_pin(row)
            result['passed'] = True
        except BaseException as error:
            result['error'] = repr(error)
        checks.append(result)
    source = {'files': 726, 'passed': False}
    try:
        check_sources(protocol)
        source['passed'] = True
    except BaseException as error:
        source['error'] = repr(error)
    return checks, source


def cgroup_cpu_usecs():
    rows = [line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
            if line.startswith('0::')]
    need(len(rows) == 1 and rows[0].startswith('/'), 'UNIFIED_CGROUP')
    raw = (Path('/sys/fs/cgroup') / rows[0].lstrip('/') / 'cpu.stat').read_text()
    values = dict(line.split() for line in raw.splitlines())
    return int(values['usage_usec'])


def disk_observation(root):
    stat = os.statvfs(root)
    logical = allocated = 0
    for directory, subdirs, files in os.walk(root, followlinks=False):
        for name in files:
            path = Path(directory) / name
            try:
                item = path.lstat()
            except FileNotFoundError:
                continue
            logical += item.st_size
            allocated += item.st_blocks * 512
    return {'free_bytes': stat.f_bavail * stat.f_frsize,
            'owned_regular_and_symlink_logical_bytes': logical,
            'owned_file_allocated_bytes': allocated}


def run_command(protocol, step, out, row, driver_start, cpu_start):
    limits = protocol['limits']
    proc = None
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    began = time.monotonic()
    error = None
    cleanup = []
    selector = selectors.DefaultSelector()
    files = {}
    observed = {'stdout': 0, 'stderr': 0}
    retained = {'stdout': 0, 'stderr': 0}
    truncated = {'stdout': False, 'stderr': False}
    deadline = None
    next_disk_check = 0.0
    max_owned = 0
    min_free = None
    try:
        for stream in ('stdout', 'stderr'):
            files[stream] = (out / ('cargo.' + stream)).open('xb')
        row['attempted'] = True
        put(out / 'cargo.attempted.json', row)
        proc = subprocess.Popen(step['argv'], cwd=protocol['source_root'],
                                env=dict(protocol['environment']), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, close_fds=True)
        row.update(started=True, pid=proc.pid)
        put(out / 'cargo.started.json', row)
        for stream in ('stdout', 'stderr'):
            pipe = getattr(proc, stream)
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, stream)
        while selector.get_map() or proc.poll() is None:
            now = time.monotonic()
            if error is None:
                if now - began >= step['wall_seconds']:
                    error = 'CARGO_WALL_LIMIT'
                elif now - driver_start >= protocol['driver_wall_seconds']:
                    error = 'DRIVER_WALL_LIMIT'
                elif cgroup_cpu_usecs() - cpu_start >= limits['monitored_inner_CPU_seconds'] * 1000000:
                    error = 'MONITORED_CGROUP_CPU_LIMIT'
                if now >= next_disk_check:
                    observation = disk_observation(Path(protocol['event_root']))
                    max_owned = max(max_owned, observation['owned_regular_and_symlink_logical_bytes'])
                    min_free = observation['free_bytes'] if min_free is None else min(min_free, observation['free_bytes'])
                    if observation['free_bytes'] < limits['minimum_free_bytes_during']:
                        error = 'SHARED_FILESYSTEM_RESERVE_LIMIT'
                    if observation['owned_regular_and_symlink_logical_bytes'] > limits['monitored_owned_tree_bytes']:
                        error = 'MONITORED_OWNED_TREE_LIMIT'
                    next_disk_check = now + limits['disk_poll_seconds']
            if error is not None and deadline is None:
                deadline = now + limits['cleanup_seconds']
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    cleanup.append('SIGKILL_OWN_CARGO_PROCESS_GROUP')
                except ProcessLookupError:
                    pass
            if deadline is not None and now >= deadline:
                break
            for key, _ in selector.select(timeout=limits['pipe_poll_seconds']):
                stream = key.data
                try:
                    data = os.read(key.fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not data:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                observed[stream] += len(data)
                available = max(0, limits['retained_log_bytes_per_stream'] - retained[stream])
                saved = data[:available]
                files[stream].write(saved)
                retained[stream] += len(saved)
                if len(saved) != len(data):
                    truncated[stream] = True
                    error = error or ('RETAINED_' + stream.upper() + '_LIMIT')
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                cleanup.append('SIGKILL_OWN_CARGO_PROCESS_GROUP_FINAL')
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=limits['cleanup_seconds'])
            except subprocess.TimeoutExpired:
                error = error or 'CARGO_UNREAPED_AFTER_CLEANUP'
        if selector.get_map():
            error = error or 'INCOMPLETE_PIPE_TERMINAL'
    except BaseException as exception:
        error = error or (type(exception).__name__ + ':' + str(exception))
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                cleanup.append('SIGKILL_OWN_CARGO_PROCESS_GROUP_EXCEPTION')
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=limits['cleanup_seconds'])
            except subprocess.TimeoutExpired:
                row['unreaped_after_cleanup'] = True
    finally:
        pipe_eof = not selector.get_map()
        for key in list(selector.get_map().values()):
            key.fileobj.close()
        selector.close()
        for stream in files.values():
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
        if proc is not None:
            row.update(completed=proc.poll() is not None, exit_code=proc.returncode)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row.update(error=error, cleanup_signals=cleanup, wall_seconds=time.monotonic() - began,
                   reaped_children_CPU_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                   complete_pipe_eof=pipe_eof, all_logs_retained=pipe_eof and not any(truncated.values()),
                   maximum_observed_owned_tree_logical_bytes=max_owned,
                   minimum_observed_shared_filesystem_free_bytes=min_free)
        for stream in ('stdout', 'stderr'):
            path = out / ('cargo.' + stream)
            raw = path.read_bytes() if path.exists() else b''
            row[stream] = {'observed_pipe_bytes': observed[stream], 'retained_bytes': len(raw),
                           'sha256': sha(raw), 'retained_prefix_truncated': truncated[stream]}
        put(out / 'cargo.receipt.json', row)


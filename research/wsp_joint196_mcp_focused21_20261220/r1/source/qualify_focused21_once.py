"""One bounded Rust test command for the frozen Joint196 MCP integration.

No server executable is built or started. The inherited systemd guard owns the
whole process tree; pipe/log, free-space and cumulative-CPU guards are additional
monitored limits, not substitutes for that cgroup.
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
            files[stream] = (out / ('joint196_tests.' + stream)).open('xb')
        row['attempted'] = True
        put(out / 'joint196_tests.attempted.json', row)
        proc = subprocess.Popen(step['argv'], cwd=protocol['source_root'],
                                env=dict(protocol['environment']), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, close_fds=True)
        row.update(started=True, pid=proc.pid)
        put(out / 'joint196_tests.started.json', row)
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
            path = out / ('joint196_tests.' + stream)
            raw = path.read_bytes() if path.exists() else b''
            row[stream] = {'observed_pipe_bytes': observed[stream], 'retained_bytes': len(raw),
                           'sha256': sha(raw), 'retained_prefix_truncated': truncated[stream]}
        put(out / 'joint196_tests.receipt.json', row)


def main():
    protocol_path, expected = sys.argv[1:]
    raw = Path(protocol_path).read_bytes()
    need(sha(raw) == expected, 'PROTOCOL_SHA256')
    protocol = json.loads(raw)
    need(protocol['schema'] == 'hepta.joint196.focused21-test-only.v1', 'PROTOCOL_SCHEMA')
    need(len(protocol['commands']) == 1, 'ONE_COMMAND')
    step = protocol['commands'][0]
    need(step['label'] == 'joint196_tests' and step['wall_seconds'] == 360,
         'FIXED_SINGLE_TEST_BUDGET')
    need(protocol['driver_wall_seconds'] == 400, 'FIXED_DRIVER_BUDGET')
    need('test' in step['argv'] and 'build' not in step['argv'] and '--lib' in step['argv']
         and step['argv'][-3:] == ['joint196_', '--', '--test-threads=1'], 'TEST_ONLY_ARGV')
    need(len(protocol['expected_test_names']) == len(set(protocol['expected_test_names'])) == 21,
         'TWENTY_ONE_DISTINCT_TESTS')
    release = json.loads(Path(protocol['root_release_path']).read_bytes())
    need(release['approved_for_one_focused21_test'] is True
         and release['protocol_sha256'] == expected
         and release['execution_key'] == protocol['execution_key']
         and release['source_manifest_sha256'] == protocol['source_manifest_sha256'], 'ROOT_RELEASE')
    out = Path(protocol['output_root'])
    out.mkdir(mode=0o700, exist_ok=False)
    put(out / 'RUN_STARTED.json', {'protocol_sha256': expected, 'pid': os.getpid(),
                                 'unix_time': time.time(), 'one_test_command': True})
    start = time.monotonic()
    own_start = time.process_time()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    row = {'label': 'joint196_tests', 'argv': step['argv'], 'attempted': False,
           'started': False, 'completed': False}
    result = {'schema': 'hepta.joint196.focused21-test-result.v1', 'passed': False,
              'protocol_sha256': expected, 'step': row, 'tests_expected': 21,
              'new_tests_expected': 10, 'inherited_regressions_expected': 11,
              'server_build_commands': 0, 'server_starts': 0, 'server_installations': 0,
              'native_HIA_calls': 0, 'model_forwards': 0, 'Actor_calls': 0, 'DP_calls': 0,
              'optimizer_calls': 0, 'actual_owner_mutations': 0,
              'synthetic_fixture_files_are_not_production_artifacts': True,
              'full_CI_claimed': False, 'quality_admission': False,
              'native_solver_qualified': False, 'old_unknown_audit_replayed': False}
    cpu_start = None
    try:
        need(os.sched_getaffinity(0) == set(protocol['CPU_affinity']), 'CGROUP_AFFINITY')
        executable = Path('/proc/self/exe').read_bytes()
        need(len(executable) == protocol['python_process_pin']['bytes']
             and sha(executable) == protocol['python_process_pin']['sha256'], 'RUNNING_PYTHON_PIN')
        for pin in protocol['pins']:
            check_pin(pin)
        check_sources(protocol)
        observation = disk_observation(Path(protocol['event_root']))
        need(observation['free_bytes'] >= protocol['limits']['minimum_free_bytes_before'], 'INITIAL_FREE_DISK')
        need(observation['owned_regular_and_symlink_logical_bytes'] <= protocol['limits']['monitored_owned_tree_bytes'],
             'INITIAL_OWNED_TREE')
        result['disk_before'] = observation
        Path(protocol['environment']['TMPDIR']).mkdir(mode=0o700, exist_ok=False)
        resource.setrlimit(resource.RLIMIT_FSIZE,
                           (protocol['limits']['per_file_write_bytes'], protocol['limits']['per_file_write_bytes']))
        cpu_start = cgroup_cpu_usecs()
        run_command(protocol, step, out, row, start, cpu_start)
        need(row.get('exit_code') == 0 and row['completed'] and not row.get('error'), 'CARGO_TERMINAL')
        need(row['all_logs_retained'], 'COMPLETE_LOGS')
        stdout = (out / 'joint196_tests.stdout').read_text()
        names = re.findall(r'^test (\S+) \.\.\. ok$', stdout, re.M)
        need(sorted(names) == sorted(protocol['expected_test_names']), 'EXACT_21_TEST_NAMES')
        need('21 passed; 0 failed; 0 ignored;' in stdout, 'EXACT_21_TEST_SUMMARY')
        need(time.monotonic() - start < protocol['driver_wall_seconds'], 'DRIVER_WALL')
        result.update(passed=True, tests_passed=21, tests_failed=0, test_names=names)
    except BaseException as error:
        result.update(passed=False, error=type(error).__name__ + ':' + str(error), traceback=traceback.format_exc())
    finally:
        pins, sources = final_identity_checks(protocol)
        result['terminal_pin_checks'] = pins
        result['terminal_source_check'] = sources
        result['original_servers_unchanged'] = all(x['passed'] for x in pins
            if x['path'] in {p['path'] for p in protocol['protected_servers_pinned_only_not_rebuilt']})
        if not all(x['passed'] for x in pins) or not sources['passed']:
            result.update(passed=False, terminal_identity_failure=True)
        try:
            result['cgroup_cpu_usecs_at_terminal'] = cgroup_cpu_usecs()
            result['cgroup_CPU_seconds_since_driver_sample'] = None if cpu_start is None else (
                result['cgroup_cpu_usecs_at_terminal'] - cpu_start) / 1000000
            result['disk_terminal'] = disk_observation(Path(protocol['event_root']))
            need(result['disk_terminal']['owned_regular_and_symlink_logical_bytes'] <= protocol['limits']['monitored_owned_tree_bytes'],
                 'TERMINAL_OWNED_TREE')
            need(result['disk_terminal']['free_bytes'] >= protocol['limits']['minimum_free_bytes_during'],
                 'TERMINAL_DISK_RESERVE')
            if cpu_start is not None:
                need(result['cgroup_CPU_seconds_since_driver_sample'] < protocol['limits']['monitored_inner_CPU_seconds'],
                     'TERMINAL_CPU_BUDGET')
        except BaseException as error:
            result.update(passed=False, terminal_resource_error=repr(error))
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(wall_seconds=time.monotonic() - start,
                      driver_CPU_seconds=time.process_time() - own_start,
                      reaped_children_CPU_seconds=child.ru_utime + child.ru_stime - children_start.ru_utime - children_start.ru_stime,
                      maximum_child_RSS_KiB=child.ru_maxrss, completed_unix=time.time(),
                      build_cache_reused=True, nested_child_CPU_already_in_reaped_total=True,
                      cgroup_CPU_is_overlapping_accounting_not_additive=True)
        if result['wall_seconds'] >= protocol['driver_wall_seconds']:
            result.update(passed=False, terminal_driver_wall_exceeded=True)
        put(out / 'TEST_RESULT.json', result)
        print(json.dumps({'passed': result['passed'], 'test_command_started': row['started'],
                          'test_command_reaped': row['completed'], 'wall_seconds': result['wall_seconds'],
                          'native_HIA_calls': 0}), flush=True)
    return 0 if result['passed'] else 2


if __name__ == '__main__':
    sys.exit(main())

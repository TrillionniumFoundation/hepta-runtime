"""One root-reviewed offline lib-test build. Never execute a test or HIA kernel."""
import ctypes
import fcntl
import hashlib
import json
import os
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

KEY = 'wsp601614-real24-value-owner-test-path-fix-build-20261221-v1'
ROOT = Path('/home/qian-qi/.local/state/hepta-research/wsp601614-real24-value-owner-test-path-fix-20261221-v1')
BASE_SOURCE = Path('/home/qian-qi/.local/state/hepta-research/wsp601614-real24-value-owner-direction-fix-20261221-v1/runtime')
SOURCE = ROOT / 'runtime'
CACHE = Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1')
TOOLCHAIN = Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu')
OUTPUT = ROOT / 'build_v1'
CLAIM = ROOT / 'BUILD_CLAIM_V1.json'
CARGO = TOOLCHAIN / 'bin/cargo'
ARGV = [str(CARGO),
        '--config', 'profile.dev.package.hepta-runtime.codegen-units=16',
        '--config', 'profile.test.package.hepta-runtime.codegen-units=16',
        '--config', 'profile.dev.package.hepta-runtime.opt-level=0',
        '--config', 'profile.test.package.hepta-runtime.opt-level=0',
        'test', '--locked', '--offline', '--all-features', '--lib', '--no-run',
        '--message-format=json-render-diagnostics']
ENVIRONMENT = {
    'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
    'PATH': str(TOOLCHAIN / 'bin') + ':/usr/bin:/bin',
    'CARGO_HOME': str(CACHE / 'cargo-home'),
    'CARGO_TARGET_DIR': str(CACHE / 'target'),
    'CARGO_NET_OFFLINE': 'true', 'CARGO_BUILD_JOBS': '2',
    'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_DEBUG': '0',
    'CARGO_PROFILE_TEST_DEBUG': '0', 'CARGO_PROFILE_DEV_CODEGEN_UNITS': '1',
    'CARGO_PROFILE_TEST_CODEGEN_UNITS': '1', 'CARGO_PROFILE_DEV_OPT_LEVEL': '0',
    'CARGO_PROFILE_TEST_OPT_LEVEL': '0', 'RUSTC': str(TOOLCHAIN / 'bin/rustc'),
    'RAYON_NUM_THREADS': '2',
}
MAX_LOG = 8 << 20


def need(value, message):
    if not value:
        raise RuntimeError(message)


def hash_file(path, limit=512 << 20):
    p = Path(path)
    st = p.lstat()
    need(stat.S_ISREG(st.st_mode) and not p.is_symlink(), 'regular file required: ' + str(p))
    need(p.resolve(strict=True) == p and 0 <= st.st_size <= limit, 'path or size: ' + str(p))
    h = hashlib.sha256()
    with p.open('rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    st2 = p.stat()
    need((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
         (st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns, st2.st_ctime_ns), 'file changed: ' + str(p))
    return {'path': str(p), 'bytes': st.st_size, 'sha256': h.hexdigest(),
            'uid': st.st_uid, 'mode': stat.S_IMODE(st.st_mode), 'link_count': st.st_nlink}


def checked(pin, limit=512 << 20):
    actual = hash_file(pin['path'], limit)
    for field in ('bytes', 'sha256', 'uid', 'mode', 'link_count'):
        if field in pin:
            need(actual[field] == pin[field], 'pin mismatch ' + field + ': ' + pin['path'])
    return actual


def exact_json(pin, limit):
    checked(pin, limit)
    data = Path(pin['path']).read_bytes()
    need(len(data) == pin['bytes'] and hashlib.sha256(data).hexdigest() == pin['sha256'], 'json read changed')
    return json.loads(data)


def create_json(path, obj, limit=2 << 20):
    data = (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    need(len(data) <= limit, 'metadata cap')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    finally:
        os.close(fd)
    dfd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return hash_file(path, limit)


def source_closure(pin, expected_root=SOURCE, expected_bytes=18502323,
                   expected_implementation='9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a'):
    m = exact_json(pin, 256 << 10)
    need(m['schema'] == 'hepta.real24-value-owner.source-closure.v1' and m['source_root'] == str(expected_root), 'source scope')
    need(m['base_commit'] == 'bf6114fabeaa41f2aadf0911abb9b433fd610c2b', 'base commit')
    need(len(m['files']) == 723 and m['bytes'] == expected_bytes, 'source count/size')
    paths = set()
    for entry in m['files']:
        rel = Path(entry['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in paths, 'source path')
        paths.add(str(rel))
        checked(dict(entry, path=str(expected_root / rel), uid=os.getuid(), link_count=1, mode=0o600), 32 << 20)
    observed = set()
    for directory, dirs, files in os.walk(expected_root, followlinks=False):
        for name in dirs:
            need(not (Path(directory) / name).is_symlink(), 'source directory symlink')
        for name in files:
            observed.add(str((Path(directory) / name).relative_to(expected_root)))
            need(len(observed) <= 723, 'extra source file')
    need(observed == paths, 'source file-set difference')
    h = hashlib.sha256()
    for rel in m['implementation_paths']:
        h.update((expected_root / rel).read_bytes())
    need(len(m['implementation_paths']) == 12 and h.hexdigest() == m['implementation_sha256'] ==
         expected_implementation, 'owner implementation')
    return {'files': len(paths), 'bytes': m['bytes'], 'implementation_sha256': h.hexdigest()}


def materialize_fresh_source(protocol, result):
    start, cpu = time.monotonic(), time.process_time()
    need(not os.path.lexists(SOURCE), 'fresh source root must be absent')
    base = exact_json(protocol['base_source_manifest'], 256 << 10)
    expected = exact_json(protocol['source_manifest'], 256 << 10)
    need(base['source_root'] == str(BASE_SOURCE) and expected['source_root'] == str(SOURCE), 'copy source roots')
    old_rows = {e['path']: e for e in base['files']}
    new_rows = {e['path']: e for e in expected['files']}
    need(len(old_rows) == len(base['files']) == len(new_rows) == len(expected['files']) == 723,
         'complete old/new source counts')
    need(set(old_rows) == set(new_rows), 'unchanged complete source path set')
    overlays = {e['relative_path']: e['file'] for e in protocol['source_overlays']}
    need(set(overlays) == {'src/mcp/weight_artifact_f64_gzip_tests.rs'}, 'only one frozen test overlay')
    need({p for p in old_rows if old_rows[p] != new_rows[p]} == set(overlays), 'exact one changed test path')
    for rel, pin in overlays.items():
        checked(pin, 64 << 10)
        need(pin['bytes'] == new_rows[rel]['bytes'] and pin['sha256'] == new_rows[rel]['sha256'], 'overlay target identity')
    create_json(OUTPUT / 'SOURCE_MATERIALIZATION_INTENT.json', {
        'key': KEY, 'source': str(BASE_SOURCE), 'target': str(SOURCE), 'files': 723,
        'changed_paths': sorted(overlays), 'new_build_test_native_model_DP': 0,
        'per_file_fsync_claimed': False, 'no_retry_after_partial_materialization': True})
    result['source_materialization_intents'] = 1
    SOURCE.mkdir(mode=0o700)
    copied = 0
    for entry in expected['files']:
        rel = Path(entry['path'])
        need(not rel.is_absolute() and '..' not in rel.parts, 'copy relative path')
        origin = Path(overlays[str(rel)]['path']) if str(rel) in overlays else BASE_SOURCE / rel
        wanted = dict(entry, path=str(origin), uid=os.getuid(), mode=0o600, link_count=1)
        checked(wanted, 32 << 20)
        data = origin.read_bytes()
        need(len(data) == entry['bytes'] and hashlib.sha256(data).hexdigest() == entry['sha256'], 'source copy read identity')
        target = SOURCE / rel
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as f:
                need(f.write(data) == len(data), 'partial source write')
                f.flush()
        finally:
            os.close(fd)
        copied += 1
        if copied % 64 == 0:
            create_json(OUTPUT / ('SOURCE_PREFIX_%04d.json' % copied),
                        {'key': KEY, 'completed_files': copied, 'last_relative_path': str(rel), 'new_build_test_native_model_DP': 0})
    need(copied == 723, 'all source files copied')
    result['source_materialization_returned'] = True
    summary = {'key': KEY, 'files_created': copied, 'bytes_created': expected['bytes'],
               'changed_paths': sorted(overlays), 'CPU_seconds': time.process_time()-cpu,
               'wall_seconds': time.monotonic()-start, 'per_file_fsync_claimed': False,
               'new_build_test_native_model_DP': 0, 'source_bytes_require_separate_complete_closure_readback': True}
    create_json(OUTPUT / 'SOURCE_MATERIALIZATION_RESULT.json', summary)
    return summary


def registry_check(pin):
    m = exact_json(pin, 128 << 10)
    need(m['count'] == len(m['archives']) == 360 and m['registry_root'] == str(CACHE / 'cargo-home/registry'), 'registry scope')
    seen = set()
    for item in m['archives']:
        p = Path(item['path'])
        need(not p.is_absolute() and '..' not in p.parts and str(p).endswith('.crate') and str(p) not in seen, 'registry path')
        seen.add(str(p))
        checked(dict(item, path=str(CACHE / 'cargo-home/registry' / p)), 16 << 20)
    return {'archive_count': len(seen), 'bytes': sum(e['bytes'] for e in m['archives']),
            'expanded_dependency_source_or_target_cache_full_byte_identity_claimed': False}


def environment_check(p):
    observed = [checked(q) for q in p['host_toolchain_pins']]
    for q in p['absent_config_paths']:
        need(not os.path.lexists(q), 'unexpected Cargo config: ' + q)
    need(str(Path(sys.executable).resolve()) == p['python_executable'], 'Python executable')
    need(os.getuid() == 1000 and {0, 1}.issubset(os.sched_getaffinity(0)), 'operator/affinity')
    need(os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize >= 4 << 30, 'disk <4GiB')
    mem = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    need(int(mem['MemAvailable'].split()[0]) * 1024 >= 14 << 30, 'MemAvailable <14GiB')
    return observed


def cgroup_snapshot():
    entries = [line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::')]
    need(len(entries) == 1 and '..' not in Path(entries[0]).parts, 'cgroup2 path')
    base = Path('/sys/fs/cgroup') / entries[0].lstrip('/')
    result = {'path': str(base)}
    for name in ('cpu.max', 'cpu.stat', 'memory.max', 'memory.current', 'memory.peak', 'memory.events'):
        result[name] = (base / name).read_text()
    result['process_identities'] = []
    for token in (base / 'cgroup.procs').read_text().split():
        pid = int(token)
        try:
            raw = Path('/proc') / str(pid) / 'stat'
            fields = raw.read_text().rsplit(')', 1)[1].split()
            result['process_identities'].append([pid, int(fields[19])])
        except FileNotFoundError:
            pass
    return result


def cgroup_fields(snapshot, name):
    return {k: int(v) for k, v in (line.split() for line in snapshot[name].splitlines())}


def numeric_limits_before(snapshot):
    quota, period = snapshot['cpu.max'].split()
    need(quota != 'max' and 0 < int(quota) <= 2 * int(period), 'CPUQuota exceeds 200%')
    need(snapshot['memory.max'].strip() != 'max' and int(snapshot['memory.max']) <= 12 << 30, 'MemoryMax exceeds 12GiB')


def child_setup():
    resource.setrlimit(resource.RLIMIT_CPU, (600, 601))
    resource.setrlimit(resource.RLIMIT_AS, (10 << 30, 10 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 30, 1 << 30))
    os.sched_setaffinity(0, {0, 1})
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, 'PDEATHSIG')
    need(os.getppid() != 1, 'parent disappeared')


def run_cargo(result):
    create_json(OUTPUT / 'CARGO_INTENT.json', {'key': KEY, 'argv': ARGV, 'cwd': str(SOURCE), 'environment': ENVIRONMENT,
                'max_starts': 1, 'no_run': True, 'test_native_model_DP_budget': 0})
    result['cargo_dispatch_intents'] = 1
    proc = None
    selector = None
    logs = {}
    start = time.monotonic()
    kill_at = None
    exit_at = None
    status = usage = None
    reason = None
    try:
        proc = subprocess.Popen(ARGV, cwd=SOURCE, env=ENVIRONMENT, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, preexec_fn=child_setup)
        result['cargo_start_returned'] = True
        create_json(OUTPUT / 'CARGO_STARTED.json', {'pid': proc.pid, 'key': KEY, 'argv': ARGV})
        selector = selectors.DefaultSelector()
        for name, stream in [('stdout', proc.stdout), ('stderr', proc.stderr)]:
            os.set_blocking(stream.fileno(), False)
            handle = open(OUTPUT / ('cargo.' + name), 'xb', buffering=0)
            logs[name] = {'handle': handle, 'seen': 0, 'stored': 0, 'eof': False, 'error': None}
            selector.register(stream, selectors.EVENT_READ, name)
        while True:
            elapsed = time.monotonic() - start
            if reason is None and elapsed > 500:
                reason = 'cargo wall exceeded 500 seconds'
            if reason is None and exit_at is not None and time.monotonic() - exit_at > 5:
                reason = 'pipe remained open more than five seconds after Cargo exit'
            if reason is not None and kill_at is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                kill_at = time.monotonic()
            for key, unused in selector.select(0.2):
                name = key.data
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    logs[name]['eof'] = True
                    continue
                info = logs[name]
                info['seen'] += len(data)
                keep = data[:max(0, MAX_LOG - info['stored'])]
                if keep:
                    try:
                        n = info['handle'].write(keep)
                        info['stored'] += n
                        need(n == len(keep), 'partial log write')
                    except BaseException as e:
                        info['error'] = str(e)
                        reason = reason or 'log write failure'
                if info['seen'] > MAX_LOG:
                    reason = reason or 'cargo log cap exceeded'
            if status is None:
                pid, st, ru = os.wait4(proc.pid, os.WNOHANG)
                if pid:
                    status, usage = st, ru
                    proc.returncode = os.waitstatus_to_exitcode(st)
                    exit_at = time.monotonic()
            if status is not None and not selector.get_map():
                break
            if kill_at is not None and time.monotonic() - kill_at > 5:
                reason = reason or 'post-kill state unknown'
                break
    except BaseException as e:
        reason = reason or ('supervision exception: ' + type(e).__name__ + ': ' + str(e))
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 5
        while proc is not None and status is None and time.monotonic() < deadline:
            pid, st, ru = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                status, usage = st, ru
                proc.returncode = os.waitstatus_to_exitcode(st)
                break
            time.sleep(0.05)
    finally:
        result['cargo_wall_seconds'] = time.monotonic() - start
        result['cargo_exit_code'] = os.waitstatus_to_exitcode(status) if status is not None else None
        result['cargo_wait4'] = None if usage is None else {'user_seconds': usage.ru_utime, 'system_seconds': usage.ru_stime,
                'CPU_seconds': usage.ru_utime + usage.ru_stime, 'maxrss_KiB': usage.ru_maxrss}
        result['cargo_supervision_error'] = reason
        result['logs'] = {}
        for name, info in logs.items():
            try:
                os.fsync(info['handle'].fileno())
            except BaseException as e:
                info['error'] = str(e)
            info['handle'].close()
            result['logs'][name] = {k: v for k, v in info.items() if k != 'handle'}
        if selector is not None:
            selector.close()
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                stream.close()
    need(status is not None and result['cargo_exit_code'] == 0 and reason is None, 'Cargo failed/unknown')
    need(all(v['eof'] and v['error'] is None and v['seen'] == v['stored'] for v in result['logs'].values()), 'incomplete logs')


def freeze_binary():
    artifacts = []
    finished = []
    data = (OUTPUT / 'cargo.stdout').read_bytes()
    for line in data.splitlines():
        event = json.loads(line)
        if event.get('reason') == 'build-finished':
            finished.append(event)
        if event.get('reason') == 'compiler-artifact' and event.get('target', {}).get('name') == 'hepta_runtime' and event.get('profile', {}).get('test') is True:
            need(event['target']['kind'] == ['lib'], 'unexpected test target kind')
            artifacts.append(event)
    need(len(finished) == 1 and finished[0].get('success') is True and len(artifacts) == 1, 'one successful lib-test artifact required')
    source = Path(artifacts[0]['executable'])
    need(source.is_absolute() and source.resolve(strict=True).is_relative_to(CACHE / 'target'), 'test artifact outside target cache')
    pin = hash_file(source)
    need(pin['uid'] == os.getuid() and 0 < pin['bytes'] <= 512 << 20, 'test artifact bounds')
    target = OUTPUT / 'qualified-lib-tests'
    h = hashlib.sha256()
    count = 0
    with source.open('rb') as src, target.open('xb') as dst:
        first = src.read(4)
        need(first == b'\x7fELF', 'not ELF')
        dst.write(first); h.update(first); count += 4
        while True:
            b = src.read(1 << 20)
            if not b:
                break
            dst.write(b); h.update(b); count += len(b)
        dst.flush(); os.fsync(dst.fileno())
    need(count == pin['bytes'] and h.hexdigest() == pin['sha256'], 'binary copy changed')
    os.chmod(target, 0o700)
    installed = hash_file(target)
    need(installed['sha256'] == pin['sha256'], 'binary readback')
    create_json(OUTPUT / 'SELECTED_COMPILER_ARTIFACT.json', artifacts[0])
    return {'source': pin, 'retained': installed, 'executed': False}


def main():
    os.umask(0o077)
    start, cpu = time.monotonic(), time.process_time()
    result = {'schema': 'hepta.real24-owner.lib-test-build.v5', 'key': KEY, 'passed': False,
              'cargo_dispatch_intents': 0, 'cargo_start_returned': False, 'new_test_native_model_DP': 0,
              'automatic_retry': False, 'binary_executed': False,
              'source_materialization_intents': 0, 'source_materialization_returned': False}
    claimed = False
    lock_fd = None
    protocol = None
    before = None
    errors = []
    def deadline(signum, frame):
        raise TimeoutError('driver alarm 600 seconds')
    try:
        need(len(sys.argv) == 3, 'argv: protocol path and SHA256')
        protocol_path = Path(sys.argv[1])
        raw = protocol_path.read_bytes()
        need(len(raw) <= 256 << 10 and hashlib.sha256(raw).hexdigest() == sys.argv[2], 'protocol bytes')
        protocol = json.loads(raw)
        need(protocol['schema'] == 'hepta.real24-owner.lib-test-build-protocol.v5' and protocol['key'] == KEY, 'protocol identity')
        need(protocol['cargo_argv'] == ARGV and protocol['cargo_environment'] == ENVIRONMENT, 'exact Cargo request')
        need(protocol['root_admission_required'] is True and protocol['budgets'] == {'source_materializations': 1, 'cargo_starts': 1, 'tests': 0, 'HIA_native': 0, 'models': 0, 'DP': 0}, 'budget')
        checked(protocol['driver'], 64 << 10)
        need(Path(protocol['driver']['path']) == Path(__file__).resolve(), 'driver identity')
        need(ROOT.is_dir() and ROOT.resolve() == ROOT and not CLAIM.exists() and not OUTPUT.exists(), 'existing build state')
        create_json(CLAIM, {'key': KEY, 'protocol_sha256': sys.argv[2], 'driver_sha256': protocol['driver']['sha256'], 'cargo_dispatch_intents': 0, 'automatic_retry': False})
        claimed = True
        OUTPUT.mkdir(mode=0o700)
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(600)
        before = cgroup_snapshot()
        numeric_limits_before(before)
        result['cgroup_before'] = before
        checked(protocol['cache_lock'])
        lock_fd = os.open(protocol['cache_lock']['path'], os.O_RDONLY | os.O_NOFOLLOW)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prep = exact_json(protocol['base_source_preparation_result'], 4096)
        need(prep['key'] == 'wsp601614-real24-value-owner-direction-fix-build-20261221-v1'
             and prep['files_created'] == 723 and prep['bytes_created'] == 18502355
             and prep['new_build_test_native_model_DP'] == 0, 'completed V4 source materialization')
        failed = exact_json(protocol['base_failed_build_result'], 64 << 10)
        need(failed['key'] == prep['key'] and failed['passed'] is False
             and failed['cargo_exit_code'] == 101 and failed['cargo_dispatch_intents'] == 1
             and failed['cargo_start_returned'] is True and failed['cargo_supervision_error'] is None
             and failed['new_test_native_model_DP'] == 0 and failed['source_materialization_returned'] is True
             and failed['source_before'] == failed['source_after']
             and failed['source_after'] == {'files':723,'bytes':18502355,
                 'implementation_sha256':'9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a'},
             'actual failed V4 build and retained source identity')
        result['host_before'] = environment_check(protocol)
        result['base_source_before'] = source_closure(protocol['base_source_manifest'], BASE_SOURCE, 18502355,
                                                     '9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a')
        result['preserved_before'] = [checked(q) for q in protocol['preserved_file_pins']]
        result['registry_before'] = registry_check(protocol['registry_manifest'])
        result['source_materialization'] = materialize_fresh_source(protocol, result)
        result['source_before'] = source_closure(protocol['source_manifest'])
        result['cgroup_before_cargo'] = cgroup_snapshot()
        run_cargo(result)
        result['test_binary'] = freeze_binary()
    except BaseException as e:
        errors.append(type(e).__name__ + ': ' + str(e))
    finally:
        if claimed:
            if protocol is not None:
                for name, fn in [('base_source_after', lambda: source_closure(protocol['base_source_manifest'], BASE_SOURCE, 18502355,
                                          '9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a')),
                                 ('source_after', lambda: source_closure(protocol['source_manifest'])),
                                 ('registry_after', lambda: registry_check(protocol['registry_manifest'])),
                                 ('host_after', lambda: environment_check(protocol)),
                                 ('preserved_after', lambda: [checked(q) for q in protocol['preserved_file_pins']])]:
                    try:
                        result[name] = fn()
                    except BaseException as e:
                        errors.append(name + ': ' + type(e).__name__ + ': ' + str(e))
            try:
                after = cgroup_snapshot()
                result['cgroup_after'] = after
                if before is not None:
                    need(after['path'] == before['path'], 'cgroup identity changed')
                    result['cgroup_CPU_seconds'] = (cgroup_fields(after, 'cpu.stat')['usage_usec'] - cgroup_fields(before, 'cpu.stat')['usage_usec']) / 1000000
                    result['cgroup_memory_peak_bytes'] = int(after['memory.peak'])
                    original_processes = {tuple(x) for x in before['process_identities']}
                    result['new_cgroup_processes_remaining'] = [x for x in after['process_identities'] if tuple(x) not in original_processes]
                    need(not result['new_cgroup_processes_remaining'], 'unreconciled new cgroup processes remain')
                    for key in ('oom', 'oom_kill'):
                        need(cgroup_fields(after, 'memory.events')[key] == cgroup_fields(before, 'memory.events')[key], 'cgroup memory event: ' + key)
            except BaseException as e:
                errors.append('cgroup: ' + str(e))
            result['log_file_pins'] = []
            for name in ('cargo.stdout', 'cargo.stderr'):
                try:
                    if (OUTPUT / name).exists():
                        result['log_file_pins'].append(hash_file(OUTPUT / name, MAX_LOG))
                except BaseException as e:
                    errors.append('log pin: ' + str(e))
        signal.alarm(0)
        if lock_fd is not None:
            os.close(lock_fd)
        result['errors'] = errors
        result['driver_CPU_seconds'] = time.process_time() - cpu
        result['driver_wall_seconds'] = time.monotonic() - start
        result['passed'] = not errors and bool(result.get('test_binary')) and result['cargo_start_returned'] and result.get('cargo_exit_code') == 0
        result['final_collection_scope'] = 'driver alarm remains through postchecks; final bounded metadata write after alarm cancellation, outer 650-second process envelope retained'
        if claimed and OUTPUT.is_dir():
            pin = create_json(OUTPUT / 'BUILD_RESULT.json', result)
            print(json.dumps({'key': KEY, 'passed': result['passed'], 'result': pin,
                'cargo_start_returned': result['cargo_start_returned'], 'new_test_native_model_DP': 0, 'errors': errors}, sort_keys=True), flush=True)
        else:
            print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

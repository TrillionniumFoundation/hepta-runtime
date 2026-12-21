"""One frozen lib-test child; no Cargo, HIA compilation, model or DP entry."""
import hashlib
import importlib.util
import json
import os
import platform
import resource
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
KEY = 'wsp601614-real24-value-owner-directional-native-test-20261221-v1'
ROOT = Path('/home/qian-qi/.local/state/hepta-research/wsp601614-real24-value-owner-test-path-fix-20261221-v1')
CONTROL = ROOT / 'functional_run_v1'
CLAIM = ROOT / 'FUNCTIONAL_TEST_CLAIM_V1.json'
TEST = 'mcp::weight_artifact::f64_gzip::tests::real24_value_owner_native_functional_gate_once'
IMPLEMENTATION = '9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a'
MAX_LOG = 1 << 20
MAX_FILES = 510
MAX_RAW = 14 << 20
MAX_ARCHIVE = 24 << 20
EXPECTED_PARENT_PID = os.getpid()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def identity(s):
    return [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns,
            stat.S_IMODE(s.st_mode), s.st_uid, s.st_nlink]


def pinned(pin, capture=False):
    p = Path(pin['path'])
    s = p.lstat()
    require(p.is_absolute() and p.resolve() == p and stat.S_ISREG(s.st_mode) and
            s.st_nlink == pin.get('link_count', 1) and s.st_size == pin['bytes'], 'pinned regular path/extent')
    require(s.st_uid == pin.get('uid', os.getuid()) and
            stat.S_IMODE(s.st_mode) == pin.get('mode', 0o600), 'pinned ownership/mode')
    h = hashlib.sha256()
    chunks = [] if capture else None
    with p.open('rb') as f:
        require(identity(os.fstat(f.fileno())) == identity(s), 'opened identity')
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
            if capture:
                chunks.append(chunk)
        require(identity(os.fstat(f.fileno())) == identity(s), 'pinned descriptor changed')
    require(identity(p.stat()) == identity(s) and h.hexdigest() == pin['sha256'], 'complete pinned bytes')
    record = {'path': str(p), 'bytes': s.st_size, 'sha256': h.hexdigest(), 'identity': identity(s)}
    return (b''.join(chunks) if capture else None), record


def write(name, value, cap=262144):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'
    require(len(data) <= cap, 'bounded metadata ' + name)
    p = CONTROL / name
    with p.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(CONTROL, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {'path': str(p), 'bytes': len(data), 'sha256': sha(data)}


def proc_identity(pid):
    try:
        data = Path('/proc', str(pid), 'stat').read_text()
        right = data.rfind(')')
        tail = data[right + 2:].split()
        return [pid, int(tail[19])]
    except FileNotFoundError:
        return None


def cgroup():
    line = next(x for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
    base = Path('/sys/fs/cgroup') / line[3:].lstrip('/')
    out = {'path': str(base)}
    for name in ('cpu.max', 'cpu.stat', 'memory.max', 'memory.current', 'memory.peak', 'memory.events'):
        out[name] = (base / name).read_text()
    out['process_identities'] = [v for p in (base / 'cgroup.procs').read_text().split()
                                 if (v := proc_identity(int(p))) is not None]
    return out


def usage(cg):
    return int(dict(x.split() for x in cg['cpu.stat'].splitlines())['usage_usec'])


def cgroup_cpu(before, after):
    require(before['path'] == after['path'], 'same execution cgroup')
    return (usage(after) - usage(before)) / 1000000


def alarm(signum, frame):
    raise TimeoutError('frozen 90-second driver alarm')


def child_setup():
    # Only this child: limits precede the already-qualified lib-test executable.
    resource.setrlimit(resource.RLIMIT_CPU, (30, 31))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    os.sched_setaffinity(0, {0, 1})
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    parent = EXPECTED_PARENT_PID
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(125)


def stop_group(p):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            break
        if sig == signal.SIGTERM:
            time.sleep(0.1)


def capture_child(argv, env, cg_before):
    write('TEST_INTENT.json', {'key': KEY, 'argv': argv, 'environment': env,
          'one_child_only': True, 'maximum_real_native_calls': 5, 'new_build_value_Actor_DP_training': 0})
    started = time.monotonic()
    p = None
    sel = selectors.DefaultSelector()
    streams = {name: {'seen': 0, 'stored': 0, 'eof': False, 'error': None}
               for name in ('stdout', 'stderr')}
    outputs = {}
    status = None
    ru = None
    failed = None
    try:
        p = subprocess.Popen(argv, cwd=str(CONTROL), env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True, preexec_fn=child_setup, close_fds=True)
        write('TEST_STARTED.json', {'pid': p.pid, 'identity': proc_identity(p.pid), 'argv': argv,
              'monotonic': started, 'Popen_returned': True})
        for label, pipe in [('stdout', p.stdout), ('stderr', p.stderr)]:
            os.set_blocking(pipe.fileno(), False)
            sel.register(pipe, selectors.EVENT_READ, label)
            outputs[label] = (CONTROL / ('test.' + label)).open('xb')
        while sel.get_map() or status is None:
            if time.monotonic() - started > 60:
                raise TimeoutError('frozen child wall 60 seconds')
            if cgroup_cpu(cg_before, cgroup()) > 40:
                raise RuntimeError('sampled cgroup CPU exceeds 40 seconds')
            for key, _ in sel.select(0.05):
                name = key.data
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    streams[name]['eof'] = True
                    sel.unregister(key.fileobj)
                    continue
                streams[name]['seen'] += len(chunk)
                room = MAX_LOG - streams[name]['stored']
                retained = chunk[:max(0, room)]
                outputs[name].write(retained)
                streams[name]['stored'] += len(retained)
                if len(retained) != len(chunk):
                    raise RuntimeError('test log exceeded its frozen 1 MiB cap')
            if status is None:
                pid, ws, use = os.wait4(p.pid, os.WNOHANG)
                if pid:
                    status, ru = ws, use
                    p.returncode = os.waitstatus_to_exitcode(ws)
    except BaseException as error:
        failed = type(error).__name__ + ': ' + str(error)
        if p is not None:
            stop_group(p)
            if status is None:
                try:
                    _, status, ru = os.wait4(p.pid, 0)
                    p.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    failed += '; wait4 outcome unavailable'
    finally:
        for name, f in outputs.items():
            try:
                f.flush()
                os.fsync(f.fileno())
            except BaseException as error:
                streams[name]['error'] = type(error).__name__ + ': ' + str(error)
            finally:
                f.close()
        sel.close()
        if p is not None:
            for pipe in (p.stdout, p.stderr):
                if pipe is not None:
                    pipe.close()
    result = {'Popen_returned': p is not None, 'pid': p.pid if p is not None else None,
              'exit_code': p.returncode if p is not None else None,
              'supervision_error': failed, 'wall_seconds': time.monotonic() - started, 'streams': streams,
              'wait4': None if ru is None else {'user_seconds': ru.ru_utime, 'system_seconds': ru.ru_stime,
                        'CPU_seconds': ru.ru_utime + ru.ru_stime, 'maxrss_KiB': ru.ru_maxrss}}
    write('TEST_PROCESS_RESULT.json', result)
    return result


def extract_inputs(protocol):
    raw, packet = pinned(protocol['input_packet'], True)
    import io
    z = zipfile.ZipFile(io.BytesIO(raw))
    expected = {x['relative_path']: x for x in protocol['inputs']}
    require(len(expected) == 27 and len(z.infolist()) == 27 and
            set(z.namelist()) == set(expected), 'complete 27-input packet names')
    require(sum(x.file_size for x in z.infolist()) == 2194675, 'fixed packet expanded total')
    target = CONTROL / 'inputs'
    target.mkdir(mode=0o700)
    for item in z.infolist():
        name = item.filename
        rel = Path(name)
        require(not rel.is_absolute() and '..' not in rel.parts and not item.is_dir(), 'normal packet member')
        pin = expected[name]
        require(item.file_size == pin['bytes'] and 0 < item.file_size <= 2 << 20, 'bounded packet member')
        data = z.read(item)
        require(sha(data) == pin['sha256'], 'complete packet input bytes')
        p = target / rel
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(str(p) == pin['path'], 'frozen remote input path')
        with p.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    return packet


def archive_prefix(checker):
    # An incomplete test may still have a complete *snapshot*. The flags stay distinct.
    artifact_root = CONTROL / 'artifacts'
    listing = checker.list_files(artifact_root, MAX_FILES, MAX_RAW) if artifact_root.exists() else {'files': [], 'count': 0, 'bytes': 0}
    members = []
    for e in listing['files']:
        members.append(('artifacts/' + e['path'], artifact_root / e['path'], e))
    for name in ('FIXTURE.json', 'INPUT_PREFLIGHT.json', 'TEST_INTENT.json', 'TEST_STARTED.json',
                 'test.stdout', 'test.stderr', 'TEST_PROCESS_RESULT.json', 'INPUT_POSTCHECK.json',
                 'INDEPENDENT_SAVED_OUTPUT_CHECK.json', 'JOURNAL_PREFIX.json', 'LAUNCH_RESULT.json'):
        p = CONTROL / name
        if p.exists():
            b = checker.read(p, CONTROL, 1 << 20)
            members.append(('control/' + name, p, {'bytes': len(b), 'sha256': sha(b)}))
    require(len(members) <= 522 and sum(e['bytes'] for _, _, e in members) <= 20 << 20, 'complete archive raw cap')
    manifest = {'schema': 'hepta.real24-owner.functional-snapshot.v1',
                'functional_pass_is_separate': True, 'files': [{'path': n, 'bytes': e['bytes'], 'sha256': e['sha256']} for n, _, e in members]}
    path = CONTROL / 'OUTPUTS.zip'
    with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_STORED) as z:
        for name, p, expected in members:
            data = checker.read(p, CONTROL, 1 << 20)
            require(len(data) == expected['bytes'] and sha(data) == expected['sha256'], 'snapshot changed while collecting')
            z.writestr(name, data)
        z.writestr('MANIFEST.json', json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode() + b'\n')
    require(path.stat().st_size <= MAX_ARCHIVE, '24 MiB full archive cap')
    h = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    with zipfile.ZipFile(path) as z:
        require(z.testzip() is None, 'archive CRC')
        for e in manifest['files']:
            data = z.read(e['path'])
            require(len(data) == e['bytes'] and sha(data) == e['sha256'], 'complete saved member readback')
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': h.hexdigest(),
            'members': len(manifest['files']) + 1, 'snapshot_complete': True,
            'all_manifest_members_full_byte_verified': True}


def main():
    os.umask(0o077)
    require(len(sys.argv) == 3, 'protocol path and SHA required')
    pp = Path(sys.argv[1])
    require(pp == ROOT / 'FUNCTIONAL_PROTOCOL_V3.json' and pp.resolve() == pp, 'frozen protocol location')
    st = pp.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid() and
            stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= 131072, 'private protocol metadata')
    raw = pp.read_bytes()
    require(len(raw) <= 131072 and sha(raw) == sys.argv[2], 'complete protocol identity')
    protocol = parse(raw)
    require(protocol['schema'] == 'hepta.real24-owner.functional-protocol.v3' and protocol['key'] == KEY,
            'frozen protocol/key')
    require(Path(__file__).resolve() == Path(protocol['driver']['path']), 'frozen driver location')
    pinned(protocol['driver'])
    require(ROOT.resolve() == ROOT and ROOT.stat().st_uid == os.getuid(), 'owned research root')
    require(not CONTROL.exists() and not CLAIM.exists(), 'create-only original execution identity')
    with CLAIM.open('xb') as f:
        f.write(json.dumps({'key': KEY, 'protocol_sha256': sys.argv[2], 'driver_sha256': protocol['driver']['sha256'],
                            'new_test_child_max': 1, 'new_native_patch_max': 5, 'automatic_retry': False}, sort_keys=True).encode() + b'\n')
        f.flush()
        os.fsync(f.fileno())
    CONTROL.mkdir(mode=0o700)
    started_cpu, started_wall = time.process_time(), time.monotonic()
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(90)
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
    before = cgroup()
    outcome = {'schema': 'hepta.real24-owner.functional-launch.v3', 'key': KEY, 'passed': False,
               'errors': [], 'test_dispatch_intents': 0, 'test_started_returned': False,
               'new_Cargo_build_value_Actor_DP_training': 0, 'automatic_retry': False,
               'MCP_transport_exercised': False, 'actual_crash_recovery_claimed': False,
               'active_incumbent_pointer_modified': False, 'production_eligible': False}
    checker = None
    try:
        require(sys.platform == 'linux' and platform.machine() == 'x86_64' and sys.byteorder == 'little'
                and struct.calcsize('P') == 8 and sys.version_info[:2] == (3, 12), 'actual supported host')
        require({0, 1}.issubset(os.sched_getaffinity(0)), 'fixed child affinity availability')
        require(int(before['memory.max']) <= 1 << 30, 'actual systemd memory envelope')
        quota, period = before['cpu.max'].split()
        require(quota != 'max' and int(quota) <= int(period), 'actual systemd one CPU quota')
        fixed = protocol['host_pins'] + [protocol['binary'], protocol['build_result'],
                                        protocol['build_protocol'], protocol['reader'], protocol['fixture'], protocol['patch_contract']]
        originals = [pinned(x)[1] for x in fixed]
        build_raw, _ = pinned(protocol['build_result'], True)
        build = parse(build_raw)
        require(build['passed'] is True and build['cargo_exit_code'] == 0 and
                build['cargo_dispatch_intents'] == 1 and build['new_test_native_model_DP'] == 0 and
                build['test_binary']['retained']['sha256'] == protocol['binary']['sha256'] and
                build['source_after']['implementation_sha256'] == IMPLEMENTATION, 'actual no-run build binding')
        spec = importlib.util.spec_from_file_location('saved_output_check', protocol['reader']['path'])
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        extract_inputs(protocol)
        input_before = [pinned(x)[1] for x in protocol['inputs']]
        fixture_raw, _ = pinned(protocol['fixture'], True)
        fixture = parse(fixture_raw)
        require(fixture['output_root'] == str(CONTROL / 'artifacts') and
                fixture['allowed_roots'] == [str(CONTROL / 'inputs')], 'independent immutable owner root')
        with (CONTROL / 'FIXTURE.json').open('xb') as f:
            f.write(fixture_raw)
            f.flush()
            os.fsync(f.fileno())
        write('INPUT_PREFLIGHT.json', {'fixed': originals, 'inputs': input_before,
              'fixture_sha256': sha(fixture_raw), 'artifact_output_absent': not (CONTROL / 'artifacts').exists()})
        argv = [protocol['binary']['path'], '--exact', TEST, '--ignored', '--nocapture', '--test-threads=1']
        require(argv == protocol['test_argv'], 'exact one-test argv')
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
               'HEPTA_WSP_REAL24_OWNER_FIXTURE': str(CONTROL / 'FIXTURE.json'),
               'HEPTA_WSP_REAL24_OWNER_FIXTURE_SHA256': sha(fixture_raw)}
        require(env == protocol['test_environment'], 'exact child environment')
        outcome['test_dispatch_intents'] = 1
        process = capture_child(argv, env, before)
        outcome['test_started_returned'] = process['Popen_returned']
        outcome['test_process'] = process
        require(process['exit_code'] == 0 and process['supervision_error'] is None and
                all(x['eof'] and x['seen'] == x['stored'] and x['error'] is None for x in process['streams'].values()),
                'one successful complete test child')
        require(process['wait4']['CPU_seconds'] <= 30 and process['wall_seconds'] <= 60, 'actual child resource gate')
        actual = checker.check_complete(CONTROL / 'artifacts', fixture)
        write('INDEPENDENT_SAVED_OUTPUT_CHECK.json', actual)
        after_fixed = [pinned(x)[1] for x in fixed]
        after_inputs = [pinned(x)[1] for x in protocol['inputs']]
        require(originals == after_fixed and input_before == after_inputs, 'full original file identity preserved')
        write('INPUT_POSTCHECK.json', {'fixed': after_fixed, 'inputs': after_inputs, 'all_complete_bytes_unchanged': True})
        outcome['directional_metadata'] = actual['directional_metadata']
        outcome['actual_returned_native_patches'] = 5
        outcome['actual_native_intents'] = 6
        outcome['one_synthetic_unreturned_inverse'] = True
        outcome['passed'] = True
    except BaseException as error:
        outcome['errors'].append(type(error).__name__ + ': ' + str(error))
        outcome['native_counts_if_incomplete'] = 'unknown; read retained original journals; no automatic replay'
    finally:
        signal.alarm(0)
        if checker is not None:
            try:
                write('JOURNAL_PREFIX.json', checker.journal_prefix(CONTROL / 'artifacts'))
            except BaseException as error:
                outcome['passed'] = False
                outcome['errors'].append('journal snapshot: ' + type(error).__name__ + ': ' + str(error))
        after = cgroup()
        remaining = [x for x in after['process_identities'] if x not in before['process_identities']]
        if remaining or cgroup_cpu(before, after) > 40:
            outcome['passed'] = False
            outcome['errors'].append('new cgroup process remains or actual CPU gate exceeded')
        outcome.update(driver_CPU_seconds=time.process_time() - started_cpu,
                       driver_wall_seconds=time.monotonic() - started_wall,
                       cgroup_before=before, cgroup_after=after,
                       cgroup_CPU_seconds=cgroup_cpu(before, after),
                       cgroup_memory_peak_bytes=int(after['memory.peak']),
                       new_cgroup_processes_remaining=remaining,
                       collection_scope='alarm cancelled after test/postchecks; bounded collection retains outer 100-second runtime envelope')
        launch_pin = write('LAUNCH_RESULT.json', outcome)
    completion = {'schema': 'hepta.real24-owner.functional-completion.v3', 'passed': False,
                  'launch_result': launch_pin, 'functional_passed': outcome['passed'], 'collection_complete': False,
                  'automatic_retry': False, 'new_Cargo_build_value_Actor_DP_training': 0}
    try:
        require(checker is not None, 'reader was not admitted; retain existing control prefix remotely')
        completion['archive'] = archive_prefix(checker)
        completion['collection_complete'] = True
        final = cgroup()
        total_cpu = cgroup_cpu(before, final)
        require(total_cpu <= 40 and time.monotonic() - started_wall <= 90, 'actual complete collection resource gate')
        completion.update(cgroup_final=final, complete_cgroup_CPU_seconds=total_cpu,
                          complete_driver_CPU_seconds=time.process_time() - started_cpu,
                          complete_driver_wall_seconds=time.monotonic() - started_wall,
                          passed=outcome['passed'])
    except BaseException as error:
        completion['collection_error'] = type(error).__name__ + ': ' + str(error)
    pin = write('COMPLETION.json', completion)
    print(json.dumps({'passed': completion['passed'], 'functional_passed': outcome['passed'],
                      'completion': pin, 'archive': completion.get('archive'),
                      'no_automatic_retry': True}), flush=True)
    return 0 if completion['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

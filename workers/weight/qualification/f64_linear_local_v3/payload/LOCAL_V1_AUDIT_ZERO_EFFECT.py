"""Read only the original terminal and pinned source; never import HIA or replay."""
import ast, hashlib, json, os, resource, signal, stat, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'local_native_v1'
PROTOCOL_SHA = '1561799871bb62f08e9b3c373eb5a4c5a1e57c04ae11eaa8c52b92829734a886'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def ordinary(path):
    path = Path(path)
    assert path.resolve(strict=True) == path and not path.is_symlink()
    with path.open('rb') as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        raw = stream.read(32 * 1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
    assert len(raw) <= 32 * 1024 * 1024
    assert all(getattr(before, k) == getattr(after, k) for k in
               ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
    return raw

def run():
    raw = ordinary(OLD / 'payload/NATIVE_PROTOCOL.json')
    assert pin(raw)['sha256'] == PROTOCOL_SHA
    p = json.loads(raw)
    root, control = Path(p['root']), Path(p['durable_root'])
    assert ordinary(root / 'NATIVE_PROTOCOL.json') == raw
    before = {}
    for n, identity in p['sources'].items():
        for prefix in (OLD / 'payload', root):
            data = ordinary(prefix / n)
            assert pin(data) == identity
            before[str(prefix / n)] = pin(data)
    assert pin(ordinary(p['launcher']['path'])) == p['launcher']['identity']
    names = sorted(x.relative_to(control).as_posix() for x in control.rglob('*') if x.is_file())
    assert names == ['CHILD_START.json', 'LAUNCH_INTENT.json', 'TERMINAL.json', 'stderr.log', 'stdout.log']
    original = {n: ordinary(control / n) for n in names}
    terminal = json.loads(original['TERMINAL.json'])
    intent = json.loads(original['LAUNCH_INTENT.json'])
    child = json.loads(original['CHILD_START.json'])
    assert terminal['request_key'] == intent['request_key'] == p['operation_key']
    assert terminal['protocol'] == intent['protocol'] == pin(raw)
    assert intent['source'] == p['launcher']
    assert terminal['original_child_waited'] is True and terminal['exit_code'] == 1
    assert terminal['timed_out'] is False and terminal['logs_threads_complete'] is True
    assert terminal['state'] == 'UNKNOWN' and terminal['actual_result_received'] is False
    assert child['boot_id'] == intent['launcher']['boot_id']
    for name in ('stdout', 'stderr'):
        data = original[name + '.log']; item = terminal['logs'][name]
        assert item['complete'] is True and item['seen'] == item['stored'] == len(data)
        assert item['all_stream_sha256'] == pin(data)['sha256']
    assert original['stdout.log'] == b''
    stderr = original['stderr.log'].decode()
    assert stderr.endswith('ValueError: bounded ordinary owned source\n')
    assert 'line 21, in main\n    L.configure(p)' in stderr
    assert 'line 10, in configure\n    C.read(p[\'python\'][\'executable\']' in stderr
    assert not (root / 'run_local').exists()
    assert not any((control / 'mirror').iterdir())
    driver = ast.parse(ordinary(root / 'qualify_native.py'))
    main = next(x for x in driver.body if isinstance(x, ast.FunctionDef) and x.name == 'main')
    configure = next(x for x in ast.walk(main) if isinstance(x, ast.Call) and
                     isinstance(x.func, ast.Attribute) and isinstance(x.func.value, ast.Name) and
                     x.func.value.id == 'L' and x.func.attr == 'configure')
    imports = [x for x in ast.walk(main) if isinstance(x, ast.ImportFrom) and
               x.module and (x.module.startswith('hepta') or x.module.startswith('tools.hia'))]
    assert imports and all(x.lineno > configure.lineno for x in imports)
    assert all(not isinstance(x, ast.ImportFrom) or not x.module or
               not x.module.startswith(('hepta', 'tools.hia')) for x in driver.body)
    binary = Path(p['python']['executable']); binary_data = ordinary(binary); s = binary.stat()
    assert pin(binary_data) == p['python']['identity']
    assert s.st_uid == 65534 and os.getuid() == 1000
    assert stat.S_IMODE(s.st_mode) == 0o755 and s.st_nlink == 1
    assert s.st_uid not in (0, os.getuid())
    assert all(ordinary(control / n) == data for n, data in original.items())
    assert all(pin(ordinary(path)) == value for path, value in before.items())
    return {'schema': 'hepta.f64-local-v1-zero-effect-audit.v1', 'passed': True,
            'original_state_retained': 'UNKNOWN', 'resolved_observation': 'terminated_before_HIA_import',
            'Core_calls': 0, 'native_invocations': 0, 'HIA_service_instances': 0,
            'Actor_calls': 0, 'fit_calls': 0, 'replays': 0,
            'evidence_basis': 'Original child was waited to exit1 with complete stderr; exact published source failed in configure before HIA imports, output creation or service construction.',
            'original_protocol': pin(raw), 'original_request_key': p['operation_key'],
            'original_control': {n: pin(data) for n, data in original.items()},
            'original_child_identity': child, 'original_output_absent': str(root / 'run_local'),
            'source_and_control_bytes_unchanged': True,
            'python': {'path': str(binary), **pin(binary_data), 'uid': s.st_uid, 'mode': stat.S_IMODE(s.st_mode), 'nlink': s.st_nlink},
            'original_child_CPU_seconds': None,
            'original_child_CPU_note': 'The original supervisor did not retain RUSAGE_CHILDREN; zero invocation is not a claim of zero coordinator CPU.',
            'original_supervisor_wall_seconds': terminal['supervisor_wall_seconds'],
            'audit_new_native_calls': 0, 'audit_new_Core_calls': 0}

if __name__ == '__main__':
    os.umask(0o077); resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('audit10s')))
    signal.alarm(10); start = time.monotonic(); cpu = time.process_time()
    result = run()
    result.update(audit_wall_seconds=time.monotonic()-start, audit_CPU_seconds=time.process_time()-cpu,
                  source=pin(Path(__file__).read_bytes()))
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    with (HERE / 'AUDIT_ZERO_EFFECT.json').open('xb') as out:
        out.write(raw); out.flush(); os.fsync(out.fileno())
    print(json.dumps({'passed': result['passed'], 'result': pin(raw), 'Core_calls': 0, 'native_invocations': 0}))

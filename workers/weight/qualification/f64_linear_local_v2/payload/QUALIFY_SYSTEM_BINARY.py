"""Fixed read-only binary identity checks and pure metadata negatives; no HIA."""
import copy, hashlib, json, os, resource, signal, stat, sys, time, traceback
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'payload'))
import COMMON as C
import system_binary as SB

def changed(p, role, section, key, value, bind=False):
    q = copy.deepcopy(p); q['system_binaries'][role][section][key] = value
    if bind and section == 'identity':
        if role == 'python': q['python']['identity'][key] = value
        else: q['linker'][key] = value
    return q

def main():
    os.umask(0o077); resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); os.sched_setaffinity(0, {0})
    if os.getpriority(os.PRIO_PROCESS, 0) < 19: os.nice(19-os.getpriority(os.PRIO_PROCESS, 0))
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('identity qualification20s')))
    signal.alarm(20); started = time.monotonic(); cpu = time.process_time()
    protocol_raw = (HERE / 'IDENTITY_QUALIFICATION_PROTOCOL.json').read_bytes()
    protocol = json.loads(protocol_raw); p = json.loads(C.read(HERE / 'SYSTEM_BINARY_TEST_INPUT.json'))
    for name, identity in protocol['sources'].items():
        assert C.pin(C.read(HERE / name)) == identity
    records = []
    def accept(name, fn):
        fn(); records.append({'name': name, 'observed': 'accepted'})
    def reject(name, fn):
        try: fn()
        except ValueError as error: records.append({'name': name, 'observed': 'rejected', 'error': str(error)})
        else: raise AssertionError('unexpected acceptance: ' + name)
    result = {'schema': 'hepta.system-binary-identity-qualification.v1', 'passed': False,
              'Core_calls': 0, 'HIA_native_invocations': 0, 'linker_executions': 0,
              'HIA_imports': 0, 'Actor_calls': 0, 'cases': records}
    try:
        for role in ('python', 'linker'):
            accept(role + '_complete_identity', lambda r=role: SB.read(p, r))
            reject(role + '_original_source_gate_still_rejects_system_owner',
                   lambda r=role: C.read(p['system_binaries'][r]['path'],
                                         p['system_binaries'][r]['identity'], cap=32*1024*1024))
        for name, value in [('uid', 0), ('gid', 0), ('mode', 0o555), ('nlink', 2)]:
            reject('mismatched_' + name, lambda n=name, v=value: SB.read(changed(p, 'python', 'metadata', n, v), 'python'))
        reject('mismatched_full_hash', lambda: SB.read(changed(p, 'python', 'identity', 'sha256', '0'*64, True), 'python'))
        reject('mismatched_byte_length', lambda: SB.read(changed(p, 'python', 'identity', 'bytes', p['python']['identity']['bytes']-1, True), 'python'))
        q = copy.deepcopy(p); q['system_binaries']['python']['path'] = '/usr/bin/python3'; q['python']['executable'] = '/usr/bin/python3'
        reject('unregistered_absolute_path', lambda: SB.read(q, 'python'))
        reject('unknown_role', lambda: SB.read(p, 'compiler'))
        q = copy.deepcopy(p); q['system_binaries']['python']['extra'] = True
        reject('extra_descriptor_field', lambda: SB.read(q, 'python'))
        q = copy.deepcopy(p); q['system_binaries']['extra'] = q['system_binaries']['python']
        reject('extra_registered_role', lambda: SB.read(q, 'python'))
        reject('boolean_metadata', lambda: SB.read(changed(p, 'python', 'metadata', 'nlink', True), 'python'))
        info = Path(p['python']['executable']).stat()
        def fake_metadata(mode=None, nlink=None):
            q = SimpleNamespace(**{key: getattr(info, key) for key in SB.STAT_FIELDS})
            if mode is not None: q.st_mode = mode
            if nlink is not None: q.st_nlink = nlink
            metadata = {'uid': q.st_uid, 'gid': q.st_gid, 'mode': stat.S_IMODE(q.st_mode), 'nlink': q.st_nlink}
            return q, metadata
        for name, mode, nlink in [('group_writable', stat.S_IFREG|0o775, None),
                                  ('not_regular', stat.S_IFDIR|0o755, None),
                                  ('hardlinked', None, 2),
                                  ('not_executable', stat.S_IFREG|0o644, None)]:
            fake, metadata = fake_metadata(mode, nlink)
            reject(name + '_even_when_descriptor_matches', lambda f=fake, m=metadata: SB._metadata(f, m))
        accept('exact_metadata', lambda: SB._metadata(info, p['system_binaries']['python']['metadata']))
        fake, _ = fake_metadata(); fake.st_ctime_ns += 1
        assert SB._same(info, fake) is False
        records.append({'name': 'changed_ctime_is_not_same_open_file', 'observed': 'rejected'})
        assert len(records) == protocol['case_count'] == 21
        assert not any(k == 'hepta' or k.startswith('hepta.') for k in sys.modules)
        for name, identity in protocol['sources'].items():
            assert C.pin(C.read(HERE / name)) == identity
        result.update(passed=True, source_bytes_unchanged=True)
    except BaseException as error:
        result['failure'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
    result.update(protocol=C.pin(protocol_raw), wall_seconds=time.monotonic()-started,
                  CPU_seconds=time.process_time()-cpu, max_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    identity = C.write(HERE / 'IDENTITY_QUALIFICATION_RESULT.json', result)
    print(json.dumps({'passed': result['passed'], 'cases_completed': len(records), 'result': identity, 'Core': 0, 'native': 0}))
    return 0 if result['passed'] else 1

if __name__ == '__main__': raise SystemExit(main())

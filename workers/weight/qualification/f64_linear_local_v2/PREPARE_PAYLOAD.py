"""Install only the frozen v2 payload; reuse original source/dependency bytes."""
import hashlib, json, os
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTOCOL_SHA = 'daeb9e5bbcebf6008c83a05ec6fd55e3bf2a5406ca7e9ee652847c190ceb63ff'

def pin(raw): return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def main():
    os.umask(0o077)
    source = HERE / 'payload'
    m = json.loads((source / 'PAYLOAD_MANIFEST.json').read_bytes())
    p_raw = (source / 'NATIVE_PROTOCOL.json').read_bytes(); p = json.loads(p_raw)
    assert pin(p_raw)['sha256'] == PROTOCOL_SHA
    target = Path(m['target'])
    assert str(target) == p['root'] == '/dev/shm/e044_f64_linear_local_v2/payload'
    assert not target.parent.exists() and not target.parent.is_symlink()
    assert target.parent.parent.resolve(strict=True) == target.parent.parent
    assert not Path(p['durable_root']).exists()
    assert {f.name for f in source.iterdir()} == set(m['files']) | {'PAYLOAD_MANIFEST.json'}
    for name, identity in m['files'].items():
        f = source / name
        assert Path(name).name == name and not f.is_symlink() and pin(f.read_bytes()) == identity
    old = HERE.parent / 'local_native_v1'
    for current, archived in [('TERMINAL.json', 'LOCAL_V1_TERMINAL.json'),
                              ('LAUNCH_INTENT.json', 'LOCAL_V1_LAUNCH_INTENT.json'),
                              ('CHILD_START.json', 'LOCAL_V1_CHILD_START.json'),
                              ('stderr.log', 'LOCAL_V1_STDERR.log')]:
        assert (old / 'control' / current).read_bytes() == (source / archived).read_bytes()
    assert (old / 'control/stdout.log').read_bytes() == b''
    old_p = json.loads((old / 'payload/NATIVE_PROTOCOL.json').read_bytes())
    assert not (Path(old_p['root']) / 'run_local').exists()
    assert not any((old / 'control/mirror').iterdir())
    audit = json.loads((source / 'LOCAL_V1_AUDIT_ZERO_EFFECT.json').read_bytes())
    assert audit['passed'] and audit['Core_calls'] == audit['native_invocations'] == 0
    target.parent.mkdir(mode=0o700); target.mkdir(mode=0o700)
    for f in sorted(source.iterdir()):
        raw = f.read_bytes()
        with (target / f.name).open('xb') as out:
            out.write(raw); out.flush(); os.fsync(out.fileno())
        (target / f.name).chmod(0o600)
        assert (target / f.name).read_bytes() == raw
    result = {'schema': 'hepta.f64-local-v2-payload-preparation.v1', 'prepared': True,
              'target': str(target), 'files': len(m['files']) + 1, 'protocol': pin(p_raw),
              'prior_local_v1_controls_unchanged': True, 'prior_local_v1_native': 0,
              'reused_source': p['hepta_source'], 'reused_dependencies': p['dependencies'],
              'new_Core_calls': 0, 'new_native_invocations': 0, 'large_source_copies': 0,
              'source': pin(Path(__file__).read_bytes())}
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    with (HERE / 'PAYLOAD_PREPARATION.json').open('xb') as out:
        out.write(raw); out.flush(); os.fsync(out.fileno())
    print(json.dumps(result, sort_keys=True))

if __name__ == '__main__': main()

"""Create-only ROG copy of the exact 759-file qualified source edition.

This prepares source and preserves old executables. It never compiles, starts
the Runtime, invokes a model, or changes an existing source or qualified binary.
"""
from pathlib import Path
import base64
import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import time
import traceback


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(x):
    return (json.dumps(x, sort_keys=True, indent=2) + '\n').encode()


def read(path, pin):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        with os.fdopen(os.dup(fd), 'rb') as f:
            raw = f.read(pin['bytes'] + 1)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        assert identity(before) == identity(os.fstat(fd)) == identity(path.lstat())
        assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], str(path)
        return raw
    finally:
        os.close(fd)


def file_hash(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(65536), b''):
            h.update(part)
    return h.hexdigest()


def implementation(source):
    text = (source / 'src/mcp/weight_policy.rs').read_text()
    block = text.split('const SOURCES:', 1)[1].split('\n];', 1)[0]
    names = re.findall(r'"((?:src/|qualification/)[^"]+|Cargo\.lock)"', block)
    assert len(names) == len(set(names)) == 30
    h = hashlib.sha256(b'hepta.policy-delta-guard-source.v1\0')
    for name in names:
        label, raw = name.encode(), (source / name).read_bytes()
        h.update(struct.pack('<Q', len(label)) + label + struct.pack('<Q', len(raw)) + raw)
    return h.hexdigest()


def main():
    os.umask(0o022)
    started = time.monotonic()
    package = json.loads(lzma.decompress(base64.b64decode(sys.stdin.read(), validate=True)))
    plan_raw = package['plan'].encode()
    assert len(sys.argv) == 2 and sha(plan_raw) == sys.argv[1]
    plan = json.loads(plan_raw)
    payload_raw = base64.b64decode(package['payload_base64'], validate=True)
    assert sha(payload_raw) == plan['payload_sha256']
    assert sha(package['stage_source'].encode()) == plan['stage_sha256']
    payload = json.loads(payload_raw)
    root = Path(plan['remote'])
    assert not root.exists() and root.parent.is_dir()
    assert shutil.disk_usage(root.parent).free >= plan['disk_free_minimum_bytes']
    root.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hepta.runtime.all-cost-rog-source-preparation.v1', 'status': 'RUNNING',
              'compiler_calls': 0, 'test_calls': 0, 'model_calls': 0, 'production_changes': False,
              'plan_sha256': sha(plan_raw), 'preserved_binaries': []}
    (root / 'PREPARATION_PLAN.json').write_bytes(plan_raw)
    (root / 'prepare_source.py').write_text(package['stage_source'])
    try:
        manifest_raw = base64.b64decode(payload['manifest_base64'], validate=True)
        assert sha(manifest_raw) == plan['source_manifest_sha256']
        manifest = json.loads(manifest_raw)
        assert manifest == payload['manifest'] and len(manifest) == 759
        assert len(payload['patch']) == 14
        source = root / 'source'; source.mkdir()
        old = Path(payload['old_source_root'])
        for name, pin in manifest.items():
            p = Path(name)
            assert not p.is_absolute() and '..' not in p.parts
            if name in payload['patch']:
                raw = base64.b64decode(payload['patch'][name], validate=True)
                assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256']
            else:
                raw = read(old / name, pin)
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as f:
                f.write(raw)
            dest.chmod(0o644)
        for name, pin in manifest.items():
            read(source / name, pin)
        for name, pin in plan['qualified_numerical_sources'].items():
            read(source / name, pin)
        assert implementation(source) == plan['owner_implementation_sha256']
        (root / 'SOURCE_MANIFEST.json').write_bytes(manifest_raw)
        report.update(source_manifest_sha256=sha(manifest_raw), source_files=759,
                      owner_implementation_sha256=implementation(source),
                      qualified_numerical_sources_unchanged=True)
        prior = root / 'prior-binaries'; prior.mkdir(mode=0o700)
        target = Path(plan['target_cache'])
        paths = [target / 'debug/hepta-runtime']
        paths += [p for p in sorted((target / 'debug/deps').glob('*'))
                  if p.is_file() and '.' not in p.name and p.name.startswith(('hepta_runtime-', 'weight_forward_external-'))
                  and os.access(p, os.X_OK)]
        for src in paths:
            if not src.is_file():
                continue
            assert not src.is_symlink()
            digest = file_hash(src)
            dest = prior / digest
            if not dest.exists():
                with src.open('rb') as i, dest.open('xb') as o:
                    shutil.copyfileobj(i, o, length=65536)
                dest.chmod(0o700)
            assert file_hash(src) == file_hash(dest) == digest and dest.stat().st_nlink == 1
            report['preserved_binaries'].append({'original': str(src), 'retained': str(dest),
                                                'bytes': dest.stat().st_size, 'sha256': digest})
        versions = []
        for pin in plan['tools'].values():
            p = Path(pin['path'])
            assert p.is_file() and p.stat().st_size == pin['bytes'] and file_hash(p) == pin['sha256']
            cmd = subprocess.run([str(p), '--version'], capture_output=True, timeout=10)
            assert cmd.returncode == 0
            versions.append({'path': str(p), 'stdout': cmd.stdout.decode(), 'stderr': cmd.stderr.decode()})
        report['tool_versions'] = versions
        assert not Path(plan['cargo_home'], 'config.toml').exists()
        for name, pin in manifest.items():
            read(source / name, pin)
            if name not in payload['patch']:
                read(old / name, pin)
        for saved in report['preserved_binaries']:
            assert file_hash(Path(saved['original'])) == saved['sha256']
        report.update(status='PREPARED', old_sources_and_binaries_unchanged=True,
                      original_source_modified=False, transferred_files=14, copied_verified_files=745)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        report['wall_seconds'] = time.monotonic() - started
        report['disk_free_after'] = shutil.disk_usage(root).free
        (root / 'PREPARATION_RESULT.json').write_bytes(encode(report))
        print(json.dumps(report, sort_keys=True))
    return 0 if report['status'] == 'PREPARED' else 1


if __name__ == '__main__':
    raise SystemExit(main())

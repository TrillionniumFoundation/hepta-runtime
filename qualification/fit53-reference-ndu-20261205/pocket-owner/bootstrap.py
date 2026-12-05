"""Prepare one isolated, pinned Runtime source and public dependency directory.

No model execution, compilation, service operation, or global cache mutation.
Formatting occurs before the final compiler-source manifest is sealed.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import tomllib
import traceback
import urllib.request

HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    os.umask(0o077)
    started = time.monotonic()
    plan_raw = (HERE / 'PREPARATION_PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(plan_raw) == sys.argv[1]
    plan = json.loads(plan_raw)
    assert sha(Path(__file__).read_bytes()) == plan['bootstrap_sha256']
    report = {'status': 'RUNNING', 'phase': 'preflight', 'plan_sha256': sha(plan_raw),
              'model_calls': 0, 'compiler_calls': 0, 'global_cache_modified': False,
              'network_downloads': [], 'commands': []}

    def save():
        (HERE / 'PREPARATION_RESULT.json').write_bytes(encoded(report))

    def command(label, argv, env, timeout):
        report['phase'] = label
        save()
        t = time.monotonic()
        p = subprocess.run(argv, cwd=HERE / 'source', env=env, capture_output=True,
                           timeout=timeout)
        (HERE / (label + '.stdout')).write_bytes(p.stdout)
        (HERE / (label + '.stderr')).write_bytes(p.stderr)
        report['commands'].append({'label': label, 'argv': argv, 'exit_code': p.returncode,
                                  'wall_seconds': time.monotonic() - t,
                                  'stdout_sha256': sha(p.stdout), 'stderr_sha256': sha(p.stderr)})
        assert p.returncode == 0, (label, p.returncode, p.stderr[-2000:].decode(errors='replace'))
        return p.stdout

    save()
    try:
        assert shutil.disk_usage(HERE).free >= 8 * 1024 ** 3
        chunks = []
        for part in plan['source_archive']['parts']:
            raw = (HERE / part['name']).read_bytes()
            assert len(raw) == part['bytes'] and sha(raw) == part['sha256']
            chunks.append(raw)
        archive = b''.join(chunks)
        assert len(archive) == plan['source_archive']['bytes']
        assert sha(archive) == plan['source_archive']['sha256']
        (HERE / 'source').mkdir(mode=0o700, exist_ok=False)
        with tarfile.open(fileobj=io.BytesIO(archive), mode='r:xz') as tf:
            members = tf.getmembers()
            assert len(members) <= 1000 and sum(m.size for m in members) <= 32 * 1024 ** 2
            assert len({m.name for m in members}) == len(members)
            for member in members:
                name = PurePosixPath(member.name)
                assert member.isfile() and not name.is_absolute() and '..' not in name.parts
                assert name.parts[0] == 'source' or member.name in ('SOURCE_INPUT_MANIFEST.json', 'OVERLAY_INPUTS.json')
                target = HERE / member.name
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with target.open('xb') as f:
                    f.write(tf.extractfile(member).read())
        source = HERE / 'source'
        manifest_raw = (HERE / 'SOURCE_INPUT_MANIFEST.json').read_bytes()
        assert sha(manifest_raw) == plan['source_input_manifest_sha256']
        initial = json.loads(manifest_raw)
        assert len(initial) == plan['source_file_count']
        for name, pin in initial.items():
            raw = (source / name).read_bytes()
            assert sha(raw) == pin['sha256'] and len(raw) == pin['bytes']
        packages = [x for x in tomllib.loads((source / 'Cargo.lock').read_text())['package'] if x.get('source')]
        assert all(x['source'] == 'registry+https://github.com/rust-lang/crates.io-index' for x in packages)
        assert sha((source / 'Cargo.lock').read_bytes()) == plan['cargo_lock_sha256']
        assert len(packages) == 360
        vendor = HERE / 'vendor-lock'
        vendor.mkdir(mode=0o700, exist_ok=False)
        archives = HERE / 'dependency-archives'
        archives.mkdir(mode=0o700, exist_ok=False)
        caches = sorted((Path.home() / '.cargo/registry/cache').glob('*'))
        report['phase'] = 'public_dependencies'
        save()

        def acquire(item):
            name = item['name'] + '-' + item['version']
            filename = name + '.crate'
            cached = next((root / filename for root in caches if (root / filename).is_file()), None)
            url = 'https://static.crates.io/crates/' + item['name'] + '/' + filename
            if cached is not None:
                raw = cached.read_bytes()
            else:
                with urllib.request.urlopen(url, timeout=25) as r:
                    raw = r.read(16 * 1024 ** 2 + 1)
            assert len(raw) <= 16 * 1024 ** 2 and sha(raw) == item['checksum'], name
            (archives / filename).write_bytes(raw)
            destination = vendor / name
            destination.mkdir(mode=0o700, exist_ok=False)
            hashes = {}
            with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tf:
                entries = tf.getmembers()
                assert len(entries) <= 20000 and sum(m.size for m in entries) <= 256 * 1024 ** 2
                for member in entries:
                    path = PurePosixPath(member.name)
                    assert not path.is_absolute() and '..' not in path.parts and path.parts[0] == name
                    if member.isdir():
                        continue
                    assert member.isfile() and len(path.parts) >= 2
                    relative = '/'.join(path.parts[1:])
                    assert relative not in hashes and relative != '.cargo-checksum.json'
                    data = tf.extractfile(member).read()
                    target = destination / relative
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with target.open('xb') as f:
                        f.write(data)
                    target.chmod(0o700 if member.mode & 0o111 else 0o600)
                    hashes[relative] = sha(data)
            (destination / '.cargo-checksum.json').write_bytes(encoded({'files': hashes, 'package': item['checksum']}))
            return {'package': name, 'sha256': sha(raw), 'bytes': len(raw),
                    'source': 'existing_checksum_verified_archive' if cached else url,
                    'unpacked_files': len(hashes)}

        with ThreadPoolExecutor(max_workers=4) as pool:
            report['dependencies'] = list(pool.map(acquire, packages))
        assert sum(x['bytes'] for x in report['dependencies']) <= 256 * 1024 ** 2
        report['network_downloads'] = [x for x in report['dependencies'] if x['source'].startswith('https:')]
        tooling = HERE / 'tooling/bin'
        tooling.mkdir(mode=0o700, parents=True, exist_ok=False)
        asset = plan['nextest_release_asset']
        with urllib.request.urlopen(asset['url'], timeout=45) as response:
            tool_archive = response.read(asset['bytes'] + 1)
        assert len(tool_archive) == asset['bytes'] and sha(tool_archive) == asset['sha256']
        (HERE / 'nextest.tar.gz').write_bytes(tool_archive)
        with tarfile.open(fileobj=io.BytesIO(tool_archive), mode='r:gz') as tf:
            candidates = [m for m in tf.getmembers() if m.isfile() and PurePosixPath(m.name).name == 'cargo-nextest']
            assert len(candidates) == 1 and candidates[0].size < 64 * 1024 ** 2
            raw = tf.extractfile(candidates[0]).read()
            (tooling / 'cargo-nextest').write_bytes(raw)
            (tooling / 'cargo-nextest').chmod(0o700)
        report['nextest_binary'] = {'path': str(tooling / 'cargo-nextest'), 'sha256': sha(raw), 'bytes': len(raw)}
        cargo_home = HERE / 'cargo-home'
        cargo_home.mkdir(mode=0o700, exist_ok=False)
        config = '[source.crates-io]\nreplace-with = "qualification-vendor"\n[source.qualification-vendor]\ndirectory = ' + json.dumps(str(vendor)) + '\n'
        (cargo_home / 'config.toml').write_text(config)
        env = dict(os.environ, CARGO_HOME=str(cargo_home), CARGO_NET_OFFLINE='true',
                   PATH=str(tooling) + ':' + str(Path.home() / '.cargo/bin') + ':' + os.environ.get('PATH', ''))
        cargo = str(Path.home() / '.cargo/bin/cargo')
        command('nextest-version', [cargo, '+1.95.0', 'nextest', '--version'], env, 20)
        command('fmt', [cargo, '+1.95.0', 'fmt', '--all'], env, 40)
        command('fmt-check', [cargo, '+1.95.0', 'fmt', '--all', '--', '--check'], env, 40)
        final = {name: {'sha256': sha((source / name).read_bytes()), 'bytes': (source / name).stat().st_size} for name in initial}
        changed = [name for name in initial if initial[name] != final[name]]
        assert set(changed) <= set(plan['format_change_allowlist'])
        for name, pin in plan['qualified_numerical_core'].items():
            assert final[name] == pin, 'qualified mathematical core changed: ' + name
        (HERE / 'SOURCE_MANIFEST_FINAL.json').write_bytes(encoded(final))
        owner_source = (source / 'src/mcp/weight_policy.rs').read_text()
        import re
        names = re.findall(r'\(\s*"([^"]+)",\s*include_bytes!\(', owner_source[owner_source.index('const SOURCES:'):owner_source.index('\n];', owner_source.index('const SOURCES:'))])
        assert len(names) == 27
        digest = hashlib.sha256(b'hepta.policy-delta-guard-source.v1\0')
        for name in names:
            raw = (source / name).read_bytes()
            digest.update(struct.pack('<Q', len(name.encode()))); digest.update(name.encode())
            digest.update(struct.pack('<Q', len(raw))); digest.update(raw)
        report.update(status='PREPARED', phase='completed', formatted_paths=changed,
                      final_source_manifest_sha256=sha((HERE / 'SOURCE_MANIFEST_FINAL.json').read_bytes()),
                      owner_implementation_sha256=digest.hexdigest(), owner_source_count=27,
                      isolated_cargo_config_sha256=sha(config.encode()))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        report['wall_seconds'] = time.monotonic() - started
        save()
        print(json.dumps({k: report.get(k) for k in ('status', 'phase', 'error', 'wall_seconds',
              'final_source_manifest_sha256', 'owner_implementation_sha256')}, sort_keys=True))
    return 0 if report['status'] == 'PREPARED' else 1


if __name__ == '__main__':
    sys.exit(main())

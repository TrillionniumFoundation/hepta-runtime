import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time

SOURCE = Path('/var/tmp/hia-prepare-perf-a0c846c577cc/original-oracle-d022-v2/source')
OUT = Path('/var/tmp/hia-prepare-perf-a0c846c577cc/original-oracle-d022-rebuild-v2-bins-examples')
HEAD = 'd022649c64b48fb2a43263faf90103a9a8957b94'
TREE = 'd1fde2b0f5855dc20e9a0e5791ac88aef97a759d'
EXPECTED = 'beb253af13ab729bd8c25c96f2d4b80a2c931c905ad33559ef8997f4cabf43c7'
MANIFEST_SHA = '9bed5e202c06e58ac381d82174d9eb3a8256c5378430268c1c07dc7d658f22fd'
START = time.monotonic()
os.umask(0o022)
OUT.mkdir(mode=0o700, exist_ok=False)
report = {
    'schema': 'hepta.original-oracle-source-rebuild.v1',
    'source_head': HEAD, 'source_tree': TREE, 'source': str(SOURCE),
    'expected_historical_image': {'bytes': 24685136, 'sha256': EXPECTED},
    'original_build_environment_fully_recovered': False,
    'reconstruction_toolchain_basis': 'Original d022 AGENTS.md and CI pin Rust 1.95.0 and release --bins --examples; this attempt preserves the original release target set',
    'production_modified': False, 'original_qualification_rerun': False,
    'status': 'RUNNING', 'commands': [], 'build_budget_seconds': 1200,
}

def publish(phase):
    report['phase'] = phase
    report['observer_elapsed_seconds'] = time.monotonic() - START
    temporary = OUT / 'progress.tmp'
    temporary.write_text(json.dumps(report, indent=2) + '\n')
    temporary.replace(OUT / 'progress.json')

def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode), str(path)
        parts = []
        while True:
            block = os.read(fd, 1024*1024)
            if not block:
                break
            parts.append(block)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
        assert all(getattr(before, key) == getattr(after, key) for key in fields), str(path)
        raw = b''.join(parts)
        assert len(raw) == before.st_size, str(path)
        return raw, before
    finally:
        os.close(fd)

def source_readback():
    raw, _ = read_file(SOURCE.parent / 'source-files.json')
    assert hashlib.sha256(raw).hexdigest() == MANIFEST_SHA
    manifest = json.loads(raw)
    assert manifest['head'] == HEAD and manifest['tree'] == TREE
    files = manifest['files']
    assert len(files) == 5319
    total = 0
    for name, pin in files.items():
        raw, metadata = read_file(SOURCE / name)
        assert len(raw) == pin['bytes'] and stat.S_IMODE(metadata.st_mode) == pin['mode'], name
        assert hashlib.sha256(raw).hexdigest() == pin['sha256'], name
        assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == pin['git_blob'], name
        total += len(raw)
    assert total == 162503706
    return {'files': len(files), 'bytes': total, 'all_full_sha256_git_blob_and_modes_verified': True, 'manifest_sha256': MANIFEST_SHA}

env = os.environ.copy()
env['PATH'] = '/home/qian-qi/.cargo/bin:' + env.get('PATH', '')
env['GIT_NO_LAZY_FETCH'] = '1'
env['CARGO_TARGET_DIR'] = str(OUT / 'target')
env['CARGO_BUILD_JOBS'] = '2'
assert not (OUT / 'target').exists()
report['target_initially_absent'] = True
report['environment'] = {key: env.get(key) for key in ['CARGO_TARGET_DIR','CARGO_BUILD_JOBS','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC_WRAPPER','CARGO_BUILD_TARGET','CC','CFLAGS','LD','LDFLAGS']}

def command(argv, timeout=20):
    done = subprocess.run(argv, cwd=SOURCE, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    row = {'argv': argv, 'returncode': done.returncode, 'stdout': done.stdout.decode(errors='replace'), 'stderr': done.stderr.decode(errors='replace')}
    report['commands'].append(row)
    if done.returncode:
        raise RuntimeError(str(row))
    return done.stdout.decode()

exit_code = 2
try:
    report['source_before'] = source_readback()
    assert command(['/usr/bin/git','rev-parse','HEAD','HEAD^{tree}']).splitlines() == [HEAD, TREE]
    assert command(['/usr/bin/git','status','--porcelain']) == ''
    command(['/home/qian-qi/.cargo/bin/rustc','+1.95.0','-Vv'])
    command(['/home/qian-qi/.cargo/bin/cargo','+1.95.0','-Vv'])
    argv = ['/home/qian-qi/.cargo/bin/cargo','+1.95.0','build','--offline','--locked','--all-features','--release','--bins','--examples']
    report['build_argv'] = argv
    publish('building_clean_target')
    started = time.monotonic()
    with (OUT/'build.stdout').open('wb') as stdout, (OUT/'build.stderr').open('wb') as stderr:
        child = subprocess.Popen(argv, cwd=SOURCE, env=env, stdout=stdout, stderr=stderr, start_new_session=True)
        report['owned_build_pid'] = child.pid
        publish('building_clean_target')
        try:
            returncode = child.wait(timeout=1200)
        except subprocess.TimeoutExpired:
            # This unreaped child is the session leader created by this observer.
            os.killpg(child.pid, signal.SIGTERM)
            try:
                returncode = child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                returncode = child.wait(timeout=3)
            report['owned_build_timed_out'] = True
    report['build_returncode'] = returncode
    report['build_elapsed_seconds'] = time.monotonic() - started
    report['source_after'] = source_readback()
    assert command(['/usr/bin/git','status','--porcelain']) == ''
    report['source_unchanged'] = True
    for name in ['build.stdout','build.stderr']:
        raw, _ = read_file(OUT/name)
        report[name] = {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
    if returncode != 0 or report.get('owned_build_timed_out'):
        raise RuntimeError('original-source build failed; complete stdout/stderr retained')
    image = OUT / 'target/release/hepta-runtime'
    raw, metadata = read_file(image)
    report['built_image'] = {'path':str(image),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mode':stat.S_IMODE(metadata.st_mode)}
    report['rmcp_feature_fingerprints'] = []
    for fingerprint in sorted((OUT/'target/release/.fingerprint').glob('rmcp-*/lib-*.json')):
        fingerprint_raw, _ = read_file(fingerprint)
        fingerprint_data = json.loads(fingerprint_raw)
        report['rmcp_feature_fingerprints'].append({'path':str(fingerprint),'bytes':len(fingerprint_raw),'sha256':hashlib.sha256(fingerprint_raw).hexdigest(),'features':fingerprint_data.get('features'),'declared_features':fingerprint_data.get('declared_features')})
    assert raw[:4] == b'\x7fELF'
    report['historical_image_exactly_reconstructed'] = len(raw) == 24685136 and hashlib.sha256(raw).hexdigest() == EXPECTED
    report['status'] = 'EXACT_HISTORICAL_IMAGE_RECONSTRUCTED' if report['historical_image_exactly_reconstructed'] else 'SOURCE_BUILD_SUCCEEDED_REFERENCE_BYTES_DIFFER'
    exit_code = 0 if report['historical_image_exactly_reconstructed'] else 2
except Exception as exc:
    report['error'] = str(exc)
    report['status'] = 'HOLD'
    exit_code = 1
finally:
    publish('finished')
    raw = (OUT/'progress.json').read_bytes()
    (OUT/'report.json').write_bytes(raw)
    print(json.dumps({'status':report['status'],'report':str(OUT/'report.json'),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'build_elapsed_seconds':report.get('build_elapsed_seconds'),'observer_elapsed_seconds':report['observer_elapsed_seconds'],'error':report.get('error')}),flush=True)
raise SystemExit(exit_code)

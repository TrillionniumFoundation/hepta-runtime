#!/usr/bin/env python3
"""Qualify a pinned repair snapshot without changing old tests or live services."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time

BASE = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-complete-subject-20261221-v1')
RUN = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-runtime-repair-20261221-v2')
TOOLCHAIN = Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
NEXTEST = Path('/home/qian-qi/.cargo/bin/cargo-nextest')
PRIOR_DRIVER_SHA = '9ab1ea24d7ec44b6757bf8212be9742b208808afd9fab967f9300b80da50172e'
FILTER = ' | '.join('test(' + name + ')' for name in (
    'mcp::rea_model::tests::', 'mcp::weight_guard::tests::',
    'mcp::weight_guard_journal::tests::', 'mcp::weight_gzip_tools::tests::',
    'mcp::runtime::request_audit::index::codec::tests::',
    'mcp::weight_artifact::cohort::saved_head::evaluation::',
))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def save(path, value):
    with path.open('x') as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())

def main():
    os.umask(0o077)
    bundle, expected = Path(sys.argv[1]), sys.argv[2]
    if digest(bundle) != expected:
        raise ValueError('repair bundle identity mismatch')
    prior_driver = BASE / 'run_required_gates_continuation.py'
    if digest(prior_driver) != PRIOR_DRIVER_SHA:
        raise ValueError('prior step recorder changed')
    spec = importlib.util.spec_from_file_location('pinned_step_recorder', prior_driver)
    prior = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prior)
    RUN.mkdir(mode=0o700, exist_ok=False)
    source = RUN / 'source'
    source.mkdir()
    started = time.monotonic()
    with tarfile.open(bundle) as tf:
        manifest = json.loads(tf.extractfile('REPAIR_SOURCE_MANIFEST.json').read())
        overlay = {x['path']: x for x in manifest['overlay']}
        if (len(overlay) != 9 or len(manifest['source_files']) != 1078
                or sum(x['role'] == 'new_rust_repair' for x in overlay.values()) != 7):
            raise ValueError('unexpected source or overlay count')
        for item in manifest['source_files']:
            rel = item['path']
            if Path(rel).is_absolute() or '..' in Path(rel).parts:
                raise ValueError('invalid relative source path')
            old = BASE / 'required-gates-v2/source' / rel
            if old.is_symlink() or not old.is_file():
                raise ValueError('missing or linked source: ' + rel)
            old_sha = overlay[rel]['before_sha256'] if rel in overlay else item['sha256']
            if digest(old) != old_sha:
                raise ValueError('prior source changed: ' + rel)
            data = tf.extractfile('overlay/' + rel).read() if rel in overlay else old.read_bytes()
            if len(data) != item['bytes'] or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('new source identity mismatch: ' + rel)
            target = source / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as f:
                f.write(data)
        save(RUN / 'REPAIR_SOURCE_MANIFEST.json', manifest)
    if shutil.disk_usage(RUN).free < 12 * 1024**3:
        raise ValueError('insufficient disk for independent build')
    base_env = json.loads((BASE / 'BUILD_PROTOCOL.json').read_text())['build_env']
    env = os.environ.copy()
    env.update(base_env)
    if env.get('RUST_MIN_STACK'):
        raise ValueError('stack-size override is outside this qualification')
    env['PATH'] = str(TOOLCHAIN) + os.pathsep + str(NEXTEST.parent) + os.pathsep + env.get('PATH', '')
    env['CARGO_TARGET_DIR'] = str(RUN / 'target')
    cargo = str(TOOLCHAIN / 'cargo')
    versions = {}
    for name, argv in [('rustc', [str(TOOLCHAIN / 'rustc'), '--version']),
                       ('cargo', [cargo, '--version']), ('nextest', [str(NEXTEST), '--version'])]:
        r = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
        versions[name] = {'exit_code': r.returncode, 'stdout': r.stdout.strip(), 'stderr': r.stderr.strip()}
    if not (versions['rustc']['stdout'].startswith('rustc 1.95.0 ')
            and versions['nextest']['stdout'].startswith('cargo-nextest 0.9.137')):
        raise ValueError('required compiler or nextest version unavailable')
    cgname = next(x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
    cg = Path('/sys/fs/cgroup') / cgname.lstrip('/')
    limits = {n: (cg / n).read_text().strip() for n in ['memory.max', 'cpu.max']}
    quota, period = limits['cpu.max'].split()
    if limits['memory.max'] != str(10 * 1024**3) or quota == 'max' or not 0 < int(quota) <= 2 * int(period):
        raise ValueError('unexpected resource limits')
    protocol = {'schema': 'hepta.wsp.targeted-runtime-repair-validation.v1',
        'baseline_commit': manifest['baseline_commit'], 'driver_sha256': digest(Path(__file__)),
        'source_manifest_sha256': digest(RUN / 'REPAIR_SOURCE_MANIFEST.json'),
        'input_bundle_sha256': expected, 'versions': versions,
        'build_env': {k: env[k] for k in base_env}, 'observed_cgroup_limits': limits,
        'source_files': 1078, 'test_filter': FILTER, 'new_target_no_shared_mutable_cache': True,
        'preparation_wall_seconds': time.monotonic() - started,
        'prior_matrices_preserved': True, 'stack_limit_override': False,
        'full_matrix_or_release_qualification': False,
        'new_scientific_model_calls': 0, 'new_training_calls': 0, 'live_service_changes': 0}
    save(RUN / 'PROTOCOL.json', protocol)
    print(json.dumps({'protocol': protocol}), flush=True)
    records = [prior.run_step(RUN, source, env, 'format', [cargo, 'fmt', '--all', '--', '--check'])]
    if records[-1]['exit_code'] == 0:
        for feature in ['--all-features', '--no-default-features']:
            records.append(prior.run_step(RUN, source, env, 'affected-nextest-' + feature[2:],
                [cargo, 'nextest', 'run', '--offline', '--locked', '--all-targets', feature,
                 '--test-threads', '1', '--retries', '0', '--no-fail-fast', '-E', FILTER]))
        if all(r['exit_code'] == 0 for r in records):
            records.append(prior.run_step(RUN, source, env, 'new-readback-binary',
                [cargo, 'build', '--offline', '--locked', '--all-features', '--bin', 'hepta-runtime']))
    for item in manifest['source_files']:
        if digest(source / item['path']) != item['sha256']:
            raise ValueError('source changed during validation')
    binary = RUN / 'target/debug/hepta-runtime'
    binary_record = None
    if len(records) == 4 and records[-1]['exit_code'] == 0:
        binary_record = {'path': str(binary), 'bytes': binary.stat().st_size, 'sha256': digest(binary)}
    result = {'schema': 'hepta.wsp.targeted-runtime-repair-result.v1',
        'protocol_sha256': digest(RUN / 'PROTOCOL.json'), 'steps': records,
        'passed': len(records) == 4 and all(r['exit_code'] == 0 for r in records),
        'source_unchanged': True, 'original_matrices_remain_incomplete_or_failed': True,
        'full_matrix_or_release_qualification': False, 'new_runtime_binary': binary_record,
        'new_scientific_model_calls': 0, 'new_training_calls': 0, 'live_service_changes': 0}
    save(RUN / 'RESULT.json', result)
    print(json.dumps(result), flush=True)
    return 0 if result['passed'] else 1

if __name__ == '__main__':
    sys.exit(main())

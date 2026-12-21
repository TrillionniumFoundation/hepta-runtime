#!/usr/bin/env python3
"""Run required Rust gates on an isolated copy of the pinned source closure."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import resource
import shutil
import subprocess
import tarfile
import time


BASE = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-complete-subject-20261221-v1')
COMMIT = '36bc4b35d24ecd324e8cb9392bed89af12832e8f'
ARCHIVE_SHA = '1dc91f564824b9dc5ffbc96028a87a34ad55991ef21e6eb45f17a5efff57c45d'
TOOLCHAIN = Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
NEXTEST = Path('/home/qian-qi/.cargo/bin/cargo-nextest')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


def verify_original(manifest):
    for group, prefix in (('source_files', 'source'), ('evidence_files', 'evidence')):
        for item in manifest[group]:
            path = BASE / prefix / item['path']
            if path.stat().st_size != item['bytes'] or digest(path) != item['sha256']:
                raise ValueError('original input mismatch: ' + item['path'])


def run_step(run, source, env, name, command):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    log = run / (name + '.private.log')
    with log.open('xb') as output:
        child = subprocess.run(command, cwd=source, env=env, stdout=output,
                               stderr=subprocess.STDOUT, check=False)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {'step': name, 'command': command, 'exit_code': child.returncode,
              'wall_seconds': time.monotonic() - started,
              'child_cpu_seconds': after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
              'child_peak_rss_kib': after.ru_maxrss, 'log_bytes': log.stat().st_size,
              'log_sha256': digest(log)}
    save(run / (name + '.json'), record)
    print(json.dumps(record), flush=True)
    return record


def main():
    os.umask(0o022)
    run = BASE / 'required-gates-v1'
    run.mkdir(mode=0o700, exist_ok=False)
    manifest = json.loads((BASE / 'INPUT_MANIFEST.json').read_text())
    if manifest['commit'] != COMMIT:
        raise ValueError('wrong source revision')
    verify_original(manifest)
    source = run / 'source'
    shutil.copytree(BASE / 'source', source)
    archive = BASE / 'required-gate-extra-36bc4b35.tar.xz'
    if archive.stat().st_size != 785588 or digest(archive) != ARCHIVE_SHA:
        raise ValueError('additional source archive mismatch')
    with tarfile.open(archive, 'r:xz') as bundle:
        extra = json.load(bundle.extractfile('EXTRA_MANIFEST.json'))
        if extra['source_commit'] != COMMIT or len(extra['files']) != 338:
            raise ValueError('additional source identity mismatch')
        expected_names = {'EXTRA_MANIFEST.json'} | {'extra/' + item['path'] for item in extra['files']}
        if {item.name for item in bundle.getmembers()} != expected_names:
            raise ValueError('unexpected archive member')
        for item in extra['files']:
            relative = PurePosixPath(item['path'])
            if relative.is_absolute() or '..' in relative.parts:
                raise ValueError('invalid relative source path')
            member = bundle.getmember('extra/' + item['path'])
            if not member.isfile() or member.size != item['bytes']:
                raise ValueError('invalid additional source member')
            raw = bundle.extractfile(member).read()
            if hashlib.sha256(raw).hexdigest() != item['sha256']:
                raise ValueError('additional source digest mismatch')
            destination = source / item['path']
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open('xb') as stream:
                stream.write(raw)
    env = os.environ.copy()
    env.update(json.loads((BASE / 'BUILD_PROTOCOL.json').read_text())['build_env'])
    env['PATH'] = str(TOOLCHAIN) + os.pathsep + str(NEXTEST.parent) + os.pathsep + env.get('PATH', '')
    env['CARGO_TARGET_DIR'] = str(run / 'target')
    cargo = str(TOOLCHAIN / 'cargo')
    versions = {}
    for name, command in (
        ('rustc', [str(TOOLCHAIN / 'rustc'), '--version']),
        ('cargo', [cargo, '--version']), ('nextest', [str(NEXTEST), '--version']),
    ):
        result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
        versions[name] = {'exit_code': result.returncode, 'stdout': result.stdout.strip(), 'stderr': result.stderr.strip()}
    nextest_matches = versions['nextest']['exit_code'] == 0 and versions['nextest']['stdout'].startswith('cargo-nextest 0.9.137')
    cgroup_name = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::'))
    cgroup = Path('/sys/fs/cgroup') / cgroup_name.lstrip('/')
    limits = {name: (cgroup / name).read_text().strip() for name in ('memory.max', 'cpu.max')}
    if limits['memory.max'] != str(10 * 1024**3):
        raise ValueError('unexpected cgroup memory limit')
    quota, period = limits['cpu.max'].split()
    if quota == 'max' or not 0 < int(quota) <= 2 * int(period):
        raise ValueError('unexpected cgroup CPU limit')
    if shutil.disk_usage(run).free < 12 * 1024**3:
        raise ValueError('insufficient free disk for full test/release build')
    protocol = {
        'schema': 'hepta.weight.complete-subject-required-gates.v1',
        'source_commit': COMMIT, 'source_tree': manifest['tree'],
        'original_manifest_sha256': digest(BASE / 'INPUT_MANIFEST.json'),
        'extra_archive_sha256': ARCHIVE_SHA, 'additional_source_files': len(extra['files']),
        'driver_sha256': digest(Path(__file__)), 'versions': versions,
        'nextest_pinned_version_available': nextest_matches, 'observed_cgroup_limits': limits,
        'isolated_source_and_target': True, 'new_scientific_model_calls': 0,
        'new_training_calls': 0, 'live_service_changes': 0,
    }
    save(run / 'PROTOCOL.json', protocol)
    save(run / 'EXTRA_MANIFEST.json', extra)
    records = []
    checks = {}
    started = time.monotonic()
    for feature in ('--all-features', '--no-default-features'):
        label = feature[2:]
        commands = [
            ('check-' + label, [cargo, 'check', '--offline', '--locked', '--all-targets', feature]),
            ('clippy-' + label, [cargo, 'clippy', '--offline', '--locked', '--all-targets', feature, '--', '-D', 'warnings']),
            ('nextest-' + label, [cargo, 'nextest', 'run', '--offline', '--locked', '--all-targets', feature,
                                  '--test-threads', '1', '--retries', '0', '--no-fail-fast']),
        ]
        for name, command in commands:
            if not name.startswith('check-') and not checks.get(feature, False):
                records.append({'step': name, 'status': 'not_run', 'reason': 'prerequisite all-target check failed'})
                continue
            if name.startswith('nextest-') and not nextest_matches:
                records.append({'step': name, 'status': 'not_run', 'reason': 'pinned nextest 0.9.137 unavailable'})
                continue
            record = run_step(run, source, env, name, command)
            records.append(record)
            if name.startswith('check-'):
                checks[feature] = record['exit_code'] == 0
    if checks.get('--all-features', False):
        command = [cargo, 'build', '--offline', '--locked', '--all-features', '--release', '--bins', '--examples']
        records.append(run_step(run, source, env, 'release-all-features-bins-examples', command))
    else:
        records.append({'step': 'release-all-features-bins-examples', 'status': 'not_run', 'reason': 'prerequisite all-target check failed'})
    verify_original(manifest)
    for item in extra['files']:
        if digest(source / item['path']) != item['sha256']:
            raise ValueError('additional source changed during validation')
    result = {'schema': 'hepta.weight.complete-subject-required-gates-result.v1',
              'source_commit': COMMIT, 'steps': records, 'wall_seconds': time.monotonic() - started,
              'passed': all(item.get('exit_code') == 0 for item in records),
              'original_inputs_unchanged': True, 'additional_source_unchanged': True,
              'new_scientific_model_calls': 0, 'new_training_calls': 0, 'live_service_changes': 0}
    save(run / 'RESULT.json', result)
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()

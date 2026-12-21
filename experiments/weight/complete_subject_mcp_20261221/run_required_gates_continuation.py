#!/usr/bin/env python3
"""Validate the test-only owner-route update in a separate source and build tree.

The interrupted v1 logs and source remain unchanged.  This is a new required-gate
attempt after an identified test-contract correction, never a replay of a model
experiment or an assertion that the interrupted matrix passed.
"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import time


BASE = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-complete-subject-20261221-v1')
PRIOR_DRIVER_SHA = '781facaa64d7df8dfcc3a0100f243df08de020e2d07048873c5ba1a4223d6b9e'
OVERLAY = 'src/mcp/runtime/effect_owner_fence_tests.rs'
OLD_TEST_SHA = '42c461afac0de5d6e412749b174bd73d5f71775e0756390fab81f177a81f6aae'
NEW_TEST_SHA = 'aabb5181ab932f8e7a2770d94206a61101e617d63f5f0e1ba410af1eef16210a'
TOOLCHAIN = Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
NEXTEST = Path('/home/qian-qi/.cargo/bin/cargo-nextest')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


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
              'cumulative_child_peak_rss_kib': after.ru_maxrss,
              'log_bytes': log.stat().st_size, 'log_sha256': digest(log)}
    save(run / (name + '.json'), record)
    print(json.dumps(record), flush=True)
    return record


def main():
    os.umask(0o022)
    prior = BASE / 'required-gates-v1'
    run = BASE / 'required-gates-v2'
    run.mkdir(mode=0o700, exist_ok=False)
    driver = BASE / 'run_required_gates.py'
    if digest(driver) != PRIOR_DRIVER_SHA:
        raise ValueError('prior driver changed')
    spec = importlib.util.spec_from_file_location('frozen_required_gate_driver_v1', driver)
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    manifest = json.loads((BASE / 'INPUT_MANIFEST.json').read_text())
    extra = json.loads((prior / 'EXTRA_MANIFEST.json').read_text())
    original.verify_original(manifest)
    source_pins = manifest['source_files'] + extra['files']
    if len({item['path'] for item in source_pins}) != len(source_pins):
        raise ValueError('source pins overlap')
    for item in source_pins:
        path = prior / 'source' / item['path']
        if path.stat().st_size != item['bytes'] or digest(path) != item['sha256']:
            raise ValueError('interrupted source drift: ' + item['path'])
    if digest(prior / 'source' / OVERLAY) != OLD_TEST_SHA:
        raise ValueError('original owner test identity mismatch')
    formatted = BASE / 'owner_fence_tests_v3.reviewed.rs'
    if digest(formatted) != NEW_TEST_SHA:
        raise ValueError('reviewed owner-test overlay mismatch')
    if shutil.disk_usage(run).free < 24 * 1024**3:
        raise ValueError('insufficient disk for independent target copy')
    preparation_started = time.monotonic()
    source = run / 'source'
    shutil.copytree(prior / 'source', source)
    shutil.copyfile(formatted, source / OVERLAY)
    subprocess.run(['/bin/cp', '-a', '--reflink=auto', str(prior / 'target'), str(run / 'target')],
                   check=True)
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
        versions[name] = {'exit_code': result.returncode, 'stdout': result.stdout.strip(),
                          'stderr': result.stderr.strip()}
    if not (versions['rustc']['stdout'].startswith('rustc 1.95.0 ')
            and versions['nextest']['stdout'].startswith('cargo-nextest 0.9.137')):
        raise ValueError('required compiler or nextest version unavailable')
    cgroup_name = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                       if line.startswith('0::'))
    cgroup = Path('/sys/fs/cgroup') / cgroup_name.lstrip('/')
    limits = {name: (cgroup / name).read_text().strip() for name in ('memory.max', 'cpu.max')}
    if limits['memory.max'] != str(10 * 1024**3):
        raise ValueError('unexpected memory limit')
    quota, period = limits['cpu.max'].split()
    if quota == 'max' or not 0 < int(quota) <= 2 * int(period):
        raise ValueError('unexpected CPU limit')
    protocol = {
        'schema': 'hepta.weight.complete-subject-required-gates-continuation.v1',
        'baseline_production_commit': manifest['commit'],
        'published_baseline_commit': 'e3a24edaad72815f5d3e940d4f83590c85373d30',
        'original_manifest_sha256': digest(BASE / 'INPUT_MANIFEST.json'),
        'extra_manifest_sha256': digest(prior / 'EXTRA_MANIFEST.json'),
        'source_files': len(source_pins),
        'sole_source_overlay': {'path': OVERLAY, 'before_sha256': OLD_TEST_SHA,
                               'after_sha256': NEW_TEST_SHA, 'test_only': True},
        'driver_sha256': digest(Path(__file__)), 'versions': versions,
        'observed_cgroup_limits': limits,
        'preparation_wall_seconds': time.monotonic() - preparation_started,
        'prior_attempt_job_id': '1a29739839b-d253-284f',
        'prior_attempt_state': 'cancelled; 1314 pass, 1 assertion fail, 1 signal, 1620 unrun',
        'prior_logs_and_source_preserved': True,
        'new_source_and_target': True, 'build_cache_copied_without_shared_writable_inodes': True,
        'production_source_changes': 0, 'owner_digest_input_changes': 0,
        'new_scientific_model_calls': 0, 'new_training_calls': 0, 'live_service_changes': 0,
        'known_clippy_findings_remain_reportable_failures': True,
    }
    save(run / 'PROTOCOL.json', protocol)
    print(json.dumps({'protocol': protocol}), flush=True)
    records = []
    checks = {}
    started = time.monotonic()
    records.append(run_step(run, source, env, 'format', [cargo, 'fmt', '--all', '--', '--check']))
    for feature in ('--all-features', '--no-default-features'):
        label = feature[2:]
        commands = [
            ('check-' + label, [cargo, 'check', '--offline', '--locked', '--all-targets', feature]),
            ('clippy-' + label, [cargo, 'clippy', '--offline', '--locked', '--all-targets', feature,
                                 '--', '-D', 'warnings']),
            ('nextest-' + label, [cargo, 'nextest', 'run', '--offline', '--locked', '--all-targets',
                                  feature, '--test-threads', '1', '--retries', '0', '--no-fail-fast']),
        ]
        for name, command in commands:
            if not name.startswith('check-') and not checks.get(feature, False):
                records.append({'step': name, 'status': 'not_run',
                                'reason': 'prerequisite all-target check failed'})
                continue
            record = run_step(run, source, env, name, command)
            records.append(record)
            if name.startswith('check-'):
                checks[feature] = record['exit_code'] == 0
    if checks.get('--all-features', False):
        records.append(run_step(run, source, env, 'release-all-features-bins-examples',
                                [cargo, 'build', '--offline', '--locked', '--all-features',
                                 '--release', '--bins', '--examples']))
    else:
        records.append({'step': 'release-all-features-bins-examples', 'status': 'not_run',
                        'reason': 'prerequisite all-target check failed'})
    original.verify_original(manifest)
    for item in source_pins:
        if digest(prior / 'source' / item['path']) != item['sha256']:
            raise ValueError('prior source changed during continuation')
        expected = NEW_TEST_SHA if item['path'] == OVERLAY else item['sha256']
        if digest(source / item['path']) != expected:
            raise ValueError('continuation source changed during validation')
    result = {'schema': 'hepta.weight.complete-subject-required-gates-continuation-result.v1',
              'protocol_sha256': digest(run / 'PROTOCOL.json'), 'steps': records,
              'wall_seconds': time.monotonic() - started,
              'passed': all(item.get('exit_code') == 0 for item in records),
              'prior_and_original_inputs_unchanged': True,
              'continuation_source_unchanged': True, 'production_source_changes': 0,
              'new_scientific_model_calls': 0, 'new_training_calls': 0,
              'live_service_changes': 0}
    save(run / 'RESULT.json', result)
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()

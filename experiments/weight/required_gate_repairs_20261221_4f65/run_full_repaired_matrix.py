#!/usr/bin/env python3
"""Run the required Rust matrix on the already qualified seven-file repair.

The former failed/interrupted matrices and the targeted repair receipts remain
unchanged.  The completed production MCP receipt is bound to a retained binary,
never to Cargo's feature-dependent mutable target/debug/hepta-runtime entry.
"""

import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time


BASE = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-runtime-repair-20261221-v2')
SOURCE = BASE / 'source'
RUN = BASE / 'full-repaired-matrix-v1'
TOOLCHAIN = Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
NEXTEST = Path('/home/qian-qi/.cargo/bin/cargo-nextest')
MANIFEST_SHA = '465e70a2efcf39ee87f6b3c68130b481a022f70daca11d584385bae4935e9b7c'
BINARY_SHA = '84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec'
PUBLISHED_COMMIT = '482d393f9ff737e76080cdcb25a6629f0852a3ce'


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def need(condition, message):
    if not condition:
        raise ValueError(message)


def verify_source(manifest):
    need(len(manifest['source_files']) == 1078, 'exact build/test/fixture closure')
    paths = set()
    for item in manifest['source_files']:
        rel = Path(item['path'])
        need(not rel.is_absolute() and '..' not in rel.parts, 'confined source path')
        need(item['path'] not in paths, 'unique source path')
        paths.add(item['path'])
        path = SOURCE / rel
        need(not path.is_symlink() and path.is_file(), 'regular source: ' + str(rel))
        need(path.stat().st_size == item['bytes'] and digest(path) == item['sha256'],
             'frozen source identity: ' + str(rel))


def interrupted(signum, frame):
    raise InterruptedError('external signal ' + str(signum))


def run_step(env, name, command, timeout_seconds):
    intent = {'step': name, 'command': command, 'timeout_seconds': timeout_seconds,
              'automatic_retries': 0, 'started_unix': time.time()}
    save(RUN / (name + '.intent.json'), intent)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    log = RUN / (name + '.private.log')
    record = dict(intent)
    failure = None
    try:
        with log.open('xb') as output:
            process = subprocess.run(command, cwd=SOURCE, env=env, stdout=output,
                                     stderr=subprocess.STDOUT, check=False,
                                     timeout=timeout_seconds)
            record['exit_code'] = process.returncode
    except BaseException as error:
        record['error'] = type(error).__name__ + ': ' + str(error)
        record['exit_code'] = None
        failure = error
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(wall_seconds=time.monotonic() - start,
                      child_cpu_seconds=(after.ru_utime + after.ru_stime
                                         - before.ru_utime - before.ru_stime),
                      cumulative_child_peak_rss_kib=after.ru_maxrss,
                      log_bytes=log.stat().st_size, log_sha256=digest(log))
        save(RUN / (name + '.json'), record)
        print(json.dumps(record, sort_keys=True), flush=True)
    if failure is not None:
        raise failure
    return record


def main():
    # Match the repository's CI process-isolation and filesystem-mode contract.
    os.umask(0o022)
    need(digest(BASE / 'REPAIR_SOURCE_MANIFEST.json') == MANIFEST_SHA,
         'frozen repaired source manifest')
    manifest = json.loads((BASE / 'REPAIR_SOURCE_MANIFEST.json').read_text())
    verify_source(manifest)
    retained_binary = BASE / 'frozen-built-binary-v1/hepta-runtime-all-features'
    need(digest(retained_binary) == BINARY_SHA, 'retained production binary')
    mcp_result = json.loads((BASE / 'mcp-readback-v2/RESULT.json').read_text())
    need(mcp_result['passed'] is True and mcp_result['binary_sha256'] == BINARY_SHA,
         'completed readback qualification before matrix')
    need(mcp_result['mcp_tool_calls'] == 5 and mcp_result['new_model_calls'] == 0,
         'readback scope')
    prior = json.loads((BASE / 'PROTOCOL.json').read_text())
    env = os.environ.copy()
    env.update(prior['build_env'])
    need(not env.get('RUST_MIN_STACK'), 'no stack-size override')
    env['PATH'] = str(TOOLCHAIN) + os.pathsep + str(NEXTEST.parent) + os.pathsep + env.get('PATH', '')
    env['CARGO_TARGET_DIR'] = str(BASE / 'target')
    cargo = str(TOOLCHAIN / 'cargo')
    versions = {}
    for name, command in [('rustc', [str(TOOLCHAIN / 'rustc'), '--version']),
                          ('cargo', [cargo, '--version']),
                          ('nextest', [str(NEXTEST), '--version'])]:
        value = subprocess.run(command, env=env, capture_output=True, text=True,
                               check=False, timeout=30)
        versions[name] = {'exit_code': value.returncode, 'stdout': value.stdout.strip(),
                          'stderr': value.stderr.strip()}
    need(versions['rustc']['stdout'].startswith('rustc 1.95.0 ')
         and versions['nextest']['stdout'].startswith('cargo-nextest 0.9.137'),
         'required toolchain versions')
    cgname = next(x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines()
                  if x.startswith('0::'))
    cg = Path('/sys/fs/cgroup') / cgname.lstrip('/')
    limits = {name: (cg / name).read_text().strip() for name in ['cpu.max', 'memory.max']}
    quota, period = limits['cpu.max'].split()
    need(limits['memory.max'] == str(10 * 1024**3) and quota != 'max'
         and 0 < int(quota) <= 2 * int(period), 'declared resource bounds')
    RUN.mkdir(mode=0o700, exist_ok=False)
    protocol = {
        'schema': 'hepta.wsp.full-repaired-rust-matrix.v1',
        'published_source_commit': PUBLISHED_COMMIT,
        'source_manifest_sha256': MANIFEST_SHA, 'source_files': 1078,
        'driver_sha256': digest(Path(__file__)), 'versions': versions,
        'observed_cgroup_limits': limits, 'build_env': prior['build_env'],
        'cache_reused_from_identical_frozen_source': True,
        'completed_targeted_tests': {'all_features': 36, 'no_default_features': 36},
        'readback_result_sha256': digest(BASE / 'mcp-readback-v2/RESULT.json'),
        'qualified_binary_sha256': BINARY_SHA,
        'cargo_mutable_binary_entry_not_used_for_qualification': True,
        'known_clippy_findings_remain_reportable_failures': True,
        'nextest_threads': 1, 'nextest_retries': 0, 'nextest_fail_fast': False,
        'historical_snapshots_and_receipts_unchanged': True,
        'new_scientific_model_calls': 0, 'new_training_calls': 0,
        'production_installation': False, 'live_service_changes': 0,
        'scope': 'Required Rust matrix only; additional Python/platform release gates remain separate',
    }
    save(RUN / 'PROTOCOL.json', protocol)
    print(json.dumps({'protocol': protocol}, sort_keys=True), flush=True)
    records = []
    checks = {}
    started = time.monotonic()
    parent_started = time.process_time()
    result = {'schema': 'hepta.wsp.full-repaired-rust-matrix-result.v1',
              'protocol_sha256': digest(RUN / 'PROTOCOL.json'), 'passed': False,
              'new_scientific_model_calls': 0, 'new_training_calls': 0,
              'live_service_changes': 0, 'production_installation': False}
    for sig in [signal.SIGTERM, signal.SIGINT]:
        signal.signal(sig, interrupted)
    try:
        records.append(run_step(env, 'format', [cargo, 'fmt', '--all', '--', '--check'], 300))
        for feature in ['--all-features', '--no-default-features']:
            label = feature[2:]
            commands = [
                ('check-' + label, [cargo, 'check', '--offline', '--locked', '--all-targets', feature], 1800),
                ('clippy-' + label, [cargo, 'clippy', '--offline', '--locked', '--all-targets', feature,
                                    '--', '-D', 'warnings'], 1800),
                ('nextest-' + label, [cargo, 'nextest', 'run', '--offline', '--locked', '--all-targets',
                                     feature, '--test-threads', '1', '--retries', '0', '--no-fail-fast'], 5400),
            ]
            for name, command, timeout in commands:
                if not name.startswith('check-') and not checks.get(feature, False):
                    records.append({'step': name, 'status': 'not_run',
                                    'reason': 'all-target check prerequisite failed'})
                    continue
                record = run_step(env, name, command, timeout)
                records.append(record)
                if name.startswith('check-'):
                    checks[feature] = record['exit_code'] == 0
        if checks.get('--all-features', False):
            records.append(run_step(env, 'release-all-features-bins-examples',
                [cargo, 'build', '--offline', '--locked', '--all-features', '--release', '--bins', '--examples'], 3600))
        else:
            records.append({'step': 'release-all-features-bins-examples', 'status': 'not_run',
                            'reason': 'all-target check prerequisite failed'})
        verify_source(manifest)
        need(digest(retained_binary) == BINARY_SHA, 'retained qualified binary unchanged')
        result.update(passed=len(records) == 8 and all(r.get('exit_code') == 0 for r in records),
                      source_unchanged=True, retained_qualified_binary_unchanged=True)
    except BaseException as error:
        result['error'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        result.update(steps=records, wall_seconds=time.monotonic() - started,
                      parent_cpu_seconds=time.process_time() - parent_started,
                      step_child_cpu_seconds=sum(r.get('child_cpu_seconds', 0.0) for r in records))
        save(RUN / 'RESULT.json', result)
        print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

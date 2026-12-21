#!/usr/bin/env python3
"""Run the six previously unselected descriptor tests and new-binary readback.

The original 30-test runs remain unchanged. The archived ignored test remains
ignored; the separate production MCP driver carries the new binary identity.
"""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

OLD = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-complete-subject-20261221-v1')
BASE = Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-runtime-repair-20261221-v2')
OUT = BASE / 'descriptor-mcp-supplement-v1'
SOURCE = BASE / 'source'
TOOLS = Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
MANIFEST_SHA = '465e70a2efcf39ee87f6b3c68130b481a022f70daca11d584385bae4935e9b7c'
BINARY_SHA = '84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec'
FILTER = 'test(mcp::rea_model::rea_model_tests::)'
PREFIX = 'mcp::rea_model::rea_model_tests::'
EXPECTED = {PREFIX + n for n in (
    'header_only_and_streaming_full_hash_are_distinct_for_large_real_file',
    'read_requires_fresh_descriptor_header_and_optional_full_content_identity',
    'descriptor_policy_rejects_symlinks_and_outside_roots_for_model_reads',
    'public_continuation_contract_rejects_unbound_pages_before_runtime_access',
    'response_limit_refuses_oversized_metadata_without_transport_truncation',
    'prefix_hash_future_keeps_its_io_buffer_off_the_stack',
)}

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def save(path, data):
    with path.open('x') as f:
        json.dump(data, f, indent=2, sort_keys=True, allow_nan=False)
        f.write('\n'); f.flush(); os.fsync(f.fileno())

def run(env, name, argv):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    out, err = OUT / (name + '.stdout'), OUT / (name + '.stderr')
    with out.open('xb') as stdout, err.open('xb') as stderr:
        result = subprocess.run(argv, env=env, cwd=SOURCE, stdout=stdout, stderr=stderr, check=False)
        stdout.flush(); stderr.flush(); os.fsync(stdout.fileno()); os.fsync(stderr.fileno())
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {'name': name, 'argv': argv, 'exit_code': result.returncode,
              'wall_seconds': time.monotonic() - start,
              'child_cpu_seconds': after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
              'stdout_sha256': sha(out), 'stderr_sha256': sha(err)}
    save(OUT / (name + '.json'), record)
    print(json.dumps(record), flush=True)
    if result.returncode:
        raise RuntimeError('failed supplemental stage: ' + name)
    return record, out

def main():
    os.umask(0o077)
    OUT.mkdir(mode=0o700, exist_ok=False)
    manifest = BASE / 'REPAIR_SOURCE_MANIFEST.json'
    if sha(manifest) != MANIFEST_SHA:
        raise ValueError('frozen source manifest changed')
    pins = json.loads(manifest.read_text())['source_files']
    for item in pins:
        if sha(SOURCE / item['path']) != item['sha256']:
            raise ValueError('frozen source changed: ' + item['path'])
    binary = BASE / 'target/debug/hepta-runtime'
    if sha(binary) != BINARY_SHA:
        raise ValueError('new binary identity changed')
    env = os.environ.copy()
    env.update(json.loads((BASE / 'PROTOCOL.json').read_text())['build_env'])
    env['PATH'] = str(TOOLS) + ':/home/qian-qi/.cargo/bin:' + env.get('PATH', '')
    if env.get('RUST_MIN_STACK'):
        raise ValueError('unexpected stack override')
    cargo = str(TOOLS / 'cargo')
    save(OUT / 'PROTOCOL.json', {'schema': 'hepta.wsp.descriptor-mcp-supplement.v1',
        'source_commit': '482d393f9ff737e76080cdcb25a6629f0852a3ce',
        'source_manifest_sha256': MANIFEST_SHA, 'binary_sha256': BINARY_SHA,
        'driver_sha256': sha(Path(__file__)), 'expected_tests_each_feature': sorted(EXPECTED),
        'previous_30_tests_replayed': False, 'ignored_archived_test_enabled': False,
        'new_scientific_model_calls': 0, 'new_training': 0, 'live_changes': 0})
    records = []
    for feature in ['--all-features', '--no-default-features']:
        label = feature[2:]
        common = ['--offline', '--locked', '--all-targets', feature, '-E', FILTER]
        record, listed = run(env, 'list-' + label,
                            [cargo, 'nextest', 'list'] + common + ['--message-format', 'json'])
        records.append(record)
        data = json.loads(listed.read_text())
        selected = {}
        for suite in data['rust-suites'].values():
            for name, item in suite.get('testcases', {}).items():
                if item['filter-match']['status'] == 'matches':
                    if name in selected:
                        raise ValueError('ambiguous selected test identity')
                    selected[name] = item
        if set(selected) != EXPECTED or any(x['ignored'] for x in selected.values()):
            raise ValueError('exact six-test enumeration mismatch')
        save(OUT / ('selected-' + label + '.json'), selected)
        record, _ = run(env, 'run-' + label, [cargo, 'nextest', 'run'] + common +
            ['--test-threads', '1', '--retries', '0', '--no-fail-fast'])
        records.append(record)
    mcp = SOURCE / 'experiments/weight/complete_subject_mcp_20261221/run_actual_readback.py'
    client = SOURCE / 'experiments/weight/mcp_eof_lifecycle_20261217/mcp_fixture_client.py'
    if sha(mcp) != 'd4919a476de960dff12ffbecdc595d0a1f9488f5ddeed51f24fd9a27362c738f':
        raise ValueError('production readback driver changed')
    if sha(client) != '5c0dd909b9cd0f214387725294150d93496e79d790f6f72dfe9a889dcdfd5351':
        raise ValueError('MCP fixture client changed')
    inputs = SOURCE / 'experiments/weight/native_owner_complete_subject_20261220_ef9a/INPUT_PINS.json'
    record, _ = run(env, 'new-binary-mcp', ['/usr/bin/python3', str(mcp),
        '--binary', str(binary), '--binary-sha256', BINARY_SHA,
        '--evidence', str(OLD / 'evidence'), '--input-pins', str(inputs),
        '--output', str(OUT / 'mcp')])
    records.append(record)
    mcp_result = json.loads((OUT / 'mcp/RESULT.json').read_text())
    if not mcp_result['passed'] or mcp_result['binary_sha256'] != BINARY_SHA:
        raise ValueError('new binary MCP result failed')
    for item in pins:
        if sha(SOURCE / item['path']) != item['sha256']:
            raise ValueError('source changed during supplemental validation')
    if sha(binary) != BINARY_SHA:
        raise ValueError('binary changed during supplemental validation')
    result = {'schema': 'hepta.wsp.descriptor-mcp-supplement-result.v1', 'passed': True,
        'steps': records, 'tests_each_feature': 6, 'features': 2,
        'previous_30_tests_replayed': False, 'new_binary_mcp_result': mcp_result,
        'source_and_binary_unchanged': True, 'full_matrix_qualification': False,
        'new_scientific_model_calls': 0, 'new_training': 0, 'live_changes': 0}
    save(OUT / 'RESULT.json', result)
    print(json.dumps(result), flush=True)

if __name__ == '__main__':
    main()

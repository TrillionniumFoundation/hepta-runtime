#!/usr/bin/env python3
"""Check retained evidence, including failures and the partial-recovery boundary.

This validates byte and internal report bindings. It does not replay private
operations, authenticate an external world, rebuild either binary or confer
production authorization.
"""
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads((ROOT / path).read_text())


def main():
    manifest = read('MANIFEST.json')
    actual = {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file()
              and p.name != 'MANIFEST.json' and '__pycache__' not in p.parts}
    assert actual == set(manifest['files'])
    for name, binding in manifest['files'].items():
        raw = (ROOT / name).read_bytes()
        assert len(raw) == binding['bytes'] and sha(raw) == binding['sha256'], name
    release = read('source-recovery/installed-release-selected.json')
    recovery = read('source-recovery/RECOVERED_SOURCE_MANIFEST.json')
    missing = read('source-recovery/missing_installed_source.json')
    comparison = read('source-recovery/source_hash_comparison.json')
    assert len(release['source_sha256']) == recovery['expected_count'] == 521
    assert recovery['recovered_count'] == len(recovery['files']) == 484
    assert len(missing) == 37 and set(missing) == set(recovery['missing'])
    assert set(missing).isdisjoint(recovery['files'])
    assert set(missing) | set(recovery['files']) == set(release['source_sha256'])
    for name, digest in missing.items():
        assert digest == release['source_sha256'][name]
    for name, binding in recovery['files'].items():
        assert binding['sha256'] == release['source_sha256'][name]
    assert sum(r['local_successor_changed'] for r in comparison['files']) == 47
    assert not release['source_proof_body_recovered'] and not release['full_installed_source_recovered']
    assert not release['original_request_replay_allowed'] and release['historical_unknown_preserved']
    assert sha((ROOT / 'source-recovery/RECOVERED_V3_SOURCE_MANIFEST.json').read_bytes()) == release['source_manifest_sha256']

    packet = read('launcher_canary_packet.json')
    archive = base64.b64decode(packet['archive_base64'], validate=True)
    assert sha(archive) == packet['archive_sha256'] == 'c5547bffd716a2c689b311812e6974f542b93bbe79e5bba34c681534d788f2a9'
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:xz') as source:
        for member in source.getmembers():
            assert member.isfile() and member.name in packet['members'] and member.name not in contents
            raw = source.extractfile(member).read()
            expected = packet['members'][member.name]
            assert len(raw) == expected['bytes'] and sha(raw) == expected['sha256']
            contents[member.name] = raw
    assert len(contents) == 9
    plan = contents['PLAN.md']
    canary = read('evidence/launcher/CANARY.json')
    assert sha(plan) == canary['plan_sha256'] == '60ef6ee4260beff834b38865205ad98b91c61e636de62b354664ff9fd4cec687'
    assert canary['methods_run'] == 34 and canary['successful_subtests'] == 36
    assert canary['all_passed'] and canary['failures'] == canary['errors'] == canary['skips'] == 0
    assert canary['provider_or_workload_dispatches'] == 0
    assert not canary['legacy_job_source_provenance_proved']
    assert canary['historical_execution_remains_unknown']
    assert sha((ROOT / 'evidence/launcher/CANARY.log').read_bytes()) == canary['log_sha256']
    constant = lambda raw, name: re.search(rb'const ' + name.encode() + rb': &str = r#"(.*?)"#;', raw, re.S).group(1)
    old_start = constant(contents['installed/source/src/mcp/runtime/jobs.rs'], 'START_CODE')
    candidate_start = constant(contents['candidate_v2/src/mcp/runtime/jobs.rs'], 'START_CODE')
    assert old_start == candidate_start and sha(old_start) == canary['old_launcher_sha256']
    assert sha(contents['main_START_CODE.py']) == canary['main_launcher_sha256']
    assert old_start != contents['main_START_CODE.py']

    build = read('evidence/shadow/v2_BUILD_V2_RESULT.json')
    failed = read('evidence/shadow/v2_SHADOW_V2_RESULT.json')
    assert build['exit_code'] == 0 and build['source_inputs'] == 546 and build['source_unchanged']
    assert failed['exit_code'] == 1 and not failed['legacy_retirement_ported']
    assert 'cannot establish model parser resource limits' in (ROOT / 'evidence/shadow/v2_SHADOW_V2.stderr').read_text()
    source_manifest = (ROOT / 'evidence/shadow/SOURCE_MANIFEST.json').read_bytes()
    assert sha(source_manifest) == build['source_manifest_sha256']
    assert len(json.loads(source_manifest)['compiler_inputs']) == 546
    math = read('evidence/shadow/mac-math-result.json')
    assert math['checks_passed'] == len(math['checks']) == 15 and math['rpc_count'] == 12
    assert len(math['successful_math_tools']) == 5 and math['math_status'] == 'passed'
    assert math['binary_sha256'] == build['binary']['sha256'] == failed['binary_sha256']
    assert math['source_manifest_sha256'] == build['source_manifest_sha256']
    assert math['all_owned_children_reaped'] and math['graceful_eof_shutdown']
    assert not math['all_eight_tool_edit_loop_qualified'] and not math['memory_cap_relaxed']
    assert not math['production_eligible'] and not math['task_quality_measured']
    assert sha((ROOT / 'mac_math_shadow.py').read_bytes()) == math['driver_sha256']
    assert sum('fails_at_original_resource_gate' in x['name'] for x in math['checks']) == 4
    probe = read('evidence/shadow/native-as-probe-result.json')
    assert len(probe['results']) == 2
    for result in probe['results']:
        row = result['observed']
        assert result['exit_code'] == row['mach_rc'] == 0
        assert row['virtual_bytes'] > row['requested'] == 805306368
        assert row['set_rc'] == -1 and row['errno'] == 22
    assert sha((ROOT / 'evidence/shadow/native-as-probe.c').read_bytes()) == probe['source_sha256']

    transcripts = {}
    for entry in read('evidence/transcript-encodings.json'):
        compressed = base64.b64decode((ROOT / entry['path']).read_text().strip(), validate=True)
        assert sha(compressed) == entry['xz_sha256']
        raw = lzma.decompress(compressed)
        assert len(raw) == entry['raw_bytes'] and sha(raw) == entry['raw_sha256']
        transcripts[entry['path']] = json.loads(raw)
    mac_rows = transcripts['evidence/shadow/mac-math-rpc-transcript.json.xz.base64']
    assert len(mac_rows) == math['rpc_count']
    encoded = lambda value: json.dumps(value, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()
    for row in mac_rows:
        assert sha(encoded(row['request'])) == row['request_sha256']
        if row['request']['method'] != 'tools/list':
            assert sha(encoded(row['response'])) == row['response_sha256']
    linux = read('evidence/linux-route/shadow-result.json')
    linux_build = read('evidence/linux-route/shadow-build-result.json')
    assert linux['status'] == 'passed' and linux['checks_passed'] == 22 and linux['rpc_count'] == 23
    assert len(linux['successful_native_tools']) == 8 and linux['owned_stdio_sessions'] == 2
    assert linux['binary_sha256'] == linux_build['binary_sha256'] == 'a734f9a81bb2a3a3639f4a18b559c5231e0680423bd91dc06f72863abe8eaca8'
    assert not linux['interrupted_inflight_request_tested'] and not linux['production_model_activated']
    assert sha((ROOT / 'evidence/linux-route/shadow-source-manifest.json').read_bytes()) == linux_build['source_manifest_sha256']
    print(json.dumps({'package_files': len(manifest['files']), 'source_recovered': 484,
                      'source_missing': 37, 'launcher_methods': 34, 'mac_math_tools': 5,
                      'mac_checks': 15, 'mac_parser_refusals': 4, 'linux_route_checks': 22,
                      'complete_migration_qualified': False, 'verified': True}, sort_keys=True))


if __name__ == '__main__':
    main()

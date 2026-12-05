#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare default native service errors with original Rust methods and SDK codec.

The supplied baseline is the preceding qualified native build. It records the
old named-host mismatch and verifies the shared health/process routes remain
unchanged. Only the original service pre-transport error paths are qualified;
SSH execution and the rest of service_status are outside this observer.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys
import traceback

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda path: {'bytes': path.stat().st_size, 'sha256': SHA(path.read_bytes())}
ENC = lambda value: json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()
WRITE = lambda path, value: path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'build', 'baseline', 'oracle', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    area = args.output.resolve()
    area.mkdir(parents=True, mode=0o700, exist_ok=False)
    built = json.loads((args.build / 'BUILD.json').read_bytes())
    baseline = json.loads((args.baseline / 'BUILD.json').read_bytes())
    assert built['status'] == 'NATIVE_BUILD_PASS' and built['default_public_entrypoint'] is True
    assert (built['direct_hia_members'], built['physical_images'], built['runtime_hia_images']) == (158, 164, 332)
    assert baseline['status'] == 'NATIVE_BUILD_PASS' and baseline['default_public_entrypoint']
    binary, previous = Path(built['elf']), Path(baseline['elf'])
    assert PIN(binary)['sha256'] == built['elf_sha256']
    assert PIN(previous)['sha256'] == baseline['elf_sha256']
    manifest = json.loads(Path(built['manifest']).read_bytes())
    assert PIN(Path(built['manifest']))['sha256'] == built['manifest_sha256']
    assert manifest['elf_sha256'] == built['elf_sha256']
    assert 'source_override' not in manifest
    assert manifest['extra_table'][120] == 'service_gateway'
    baseline_manifest = json.loads(Path(baseline['manifest']).read_bytes())
    assert PIN(Path(baseline['manifest']))['sha256'] == baseline['manifest_sha256']
    assert baseline_manifest['elf_sha256'] == baseline['elf_sha256']
    source_pins = {row['source']: {'bytes': (runtime / row['source']).stat().st_size,
                                  'sha256': row['source_sha256']} for row in manifest['members']}
    assert all(PIN(runtime / name) == pin for name, pin in source_pins.items())
    oracle_manifest = json.loads((args.oracle / 'oracle.json').read_bytes())
    assert oracle_manifest['status'] == 'ORIGINAL_SERVICE_ERROR_ORACLE_BUILD_PASS'
    oracle_refs = oracle_manifest['source_references']
    assert set(oracle_refs) == {
        'Cargo.lock', 'Cargo.toml', 'src/mcp/runtime/config.rs',
        'src/mcp/runtime/inspect.rs', 'src/mcp/runtime/service_inspect.py', 'src/mcp/server.rs'}
    assert all(PIN(runtime / name) == pin for name, pin in oracle_refs.items())
    oracle_binary = args.oracle / 'target/debug/original-service-error-oracle'
    assert PIN(oracle_binary) == oracle_manifest['oracle_executable']
    oracle_pin = PIN(args.oracle / 'oracle.json')
    sys.path.insert(0, str(runtime / 'tests/hia_native'))
    from runtime_mcp_public_capture import Public
    from public_registry_cases import initialize, tool, metadata

    hosts = {'rog': {'ssh_target': 'rog-ts', 'remote_state_dir': '/remote',
                     'allow_execute': False, 'allow_write': False, 'allow_pty': False},
             'desktop': {'ssh_target': 'desktop-ts', 'remote_state_dir': '/remote',
                         'allow_execute': False, 'allow_write': False, 'allow_pty': False}}
    state = area / 'state'
    state.mkdir(mode=0o700)
    config = area / 'config.json'
    config_value = {'state_dir': str(state), 'hosts': hosts}
    config.write_bytes(ENC(config_value))
    sessions, closed = [], set()
    next_id = 1
    report = {'schema': 'hepta.runtime.service-host.default-error-qualification.v1',
              'status': 'RUNNING', 'default_build_qualified': False, 'public_route_qualified': False,
              'public_service_error_paths_qualified': False,
              'original_service_error_parity_qualified': False,
              'whole_service_status_qualified': False, 'whole_runtime_replaced': False,
              'actual_default_entrypoint': True, 'actual_public_stdin_used': True,
              'private_selectors_used': False, 'elf': PIN(binary), 'baseline_elf': PIN(previous),
              'build': PIN(args.build / 'BUILD.json'), 'manifest': PIN(Path(built['manifest'])),
              'baseline_build': PIN(args.baseline / 'BUILD.json'), 'oracle': oracle_pin,
              'oracle_source_references': oracle_refs,
              'observer': PIN(Path(__file__)), 'cases': [],
              'oracle_scope': 'original host/runtime_config/valid_name/service entry/server method/SDK conversion; fixture host map, no config installation or SSH execution'}

    def save():
        WRITE(area / 'RESULT.json', report)

    def passed(label, **facts):
        report['cases'].append(dict(case=label, passed=True, **facts))
        save()
        print('SERVICE_HOST_PARITY_PASS', label, flush=True)

    def start(label, executable, path):
        session = Public(area / label, executable, area, path)
        sessions.append(session)
        value = json.loads(session.exchange(initialize('2025-06-18') + b'\n')[0])
        assert value['id'] == 0 and 'result' in value
        session.exchange(ENC({'jsonrpc': '2.0', 'method': 'notifications/initialized'}) + b'\n', expected=0)
        return session

    def close(session):
        receipt = session.close()
        closed.add(session)
        assert receipt['exit_code'] == 0 and receipt['unconsumed_stdout_bytes'] == 0

    def call(session, arguments, name='service_status', *, modern=False):
        nonlocal next_id
        ident = next_id
        next_id += 1
        raw_args = arguments if isinstance(arguments, bytes) else ENC(arguments)
        raw = session.exchange(tool(name, raw_args, ident=ident, meta=metadata() if modern else None) + b'\n')[0]
        value = json.loads(raw)
        assert value['id'] == ident and 'result' in value, value
        return value, raw

    def reference(label, arguments, *, enabled=True):
        raw_args = arguments if isinstance(arguments, bytes) else ENC(arguments)
        packet = ENC({'enabled': enabled, 'hosts': hosts}) + b'\n' + raw_args + b'\n'
        folder = area / 'original' / label
        folder.mkdir(parents=True, mode=0o700)
        (folder / 'stdin.jsonl').write_bytes(packet)
        process = subprocess.run([str(oracle_binary)], input=packet, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env={'LC_ALL': 'C', 'PATH': ''}, timeout=15)
        (folder / 'stdout.jsonl').write_bytes(process.stdout)
        (folder / 'stderr').write_bytes(process.stderr)
        assert process.returncode == 0 and process.stderr == b'', (label, process.returncode, process.stderr)
        value = json.loads(process.stdout)
        assert value['transport_entered'] == 0 and value['original_server_method_executed']
        return value

    def expected_result(reference, modern):
        expected = json.loads(reference['wire'])
        assert expected['resultType'] == 'complete' and expected['isError'] is True
        assert expected['content'] == [{'type': 'text', 'text': reference['error']}]
        if not modern:
            expected.pop('resultType')
        return expected

    def compare(label, session, arguments, *, enabled=True, modern=False):
        original = reference(label, arguments, enabled=enabled)
        value, raw = call(session, arguments, modern=modern)
        if not modern:
            assert 'resultType' not in value['result']
        assert value['result'] == expected_result(original, modern), (label, value, original)
        assert value['result']['content'][0]['text'].encode() == original['error'].encode()
        passed(label, response={'bytes': len(raw), 'sha256': SHA(raw)},
               original_error={'bytes': len(original['error'].encode()), 'sha256': SHA(original['error'].encode())},
               original_wire=PIN(area / 'original' / label / 'stdout.jsonl'), modern=modern)

    try:
        before = start('baseline', previous, config)
        baseline_error, _ = call(before, {'host': 'missing', 'services': []})
        original = reference('baseline-mismatch', {'host': 'missing', 'services': []})
        assert baseline_error['result'] != expected_result(original, False)
        assert baseline_error['result']['content'] == [{'type': 'text', 'text': 'unknown host; call host_list for configured names'}]
        old_health, _ = call(before, {'host': 'missing'}, name='host_health')
        old_process, _ = call(before, {}, name='process_list')
        close(before)
        passed('original-named-host-error-mismatch-observed-in-baseline', response=baseline_error)
        session = start('configured', binary, config)
        cases = [
            ('missing-before-empty-services', {'host': 'missing', 'services': []}),
            ('missing-before-invalid-unit', {'host': 'missing', 'services': ['bad/name']}),
            ('missing-before-65-units', {'host': 'missing', 'services': ['ok.service'] * 65}),
            ('ssh-alias-is-not-a-configured-name', {'host': 'rog-ts', 'services': []}),
            ('empty-host', {'host': '', 'services': []}),
            ('unicode-host', {'host': '台😀', 'services': []}),
            ('quote-backslash-backtick-host', {'host': '"\\`host', 'services': []}),
            ('newline-tab-host', {'host': '\n\r\thost', 'services': []}),
            ('nul-host', {'host': 'before\0after', 'services': []}),
            ('long-unicode-host', {'host': '台😀' * 3000, 'services': []}),
            ('configured-host-empty-units', {'host': 'rog', 'services': []}),
            ('second-configured-host-empty-units', {'host': 'desktop', 'services': []}),
            ('escaped-configured-host', b'{"host":"r\\u006fg","services":[]}'),
            ('configured-host-65-units', {'host': 'rog', 'services': ['ok.service'] * 65}),
            ('configured-host-invalid-unit', {'host': 'rog', 'services': ['bad/name']}),
            ('configured-host-unicode-unit', {'host': 'rog', 'services': ['台😀']}),
            ('configured-host-empty-unit', {'host': 'rog', 'services': ['']}),
            ('configured-host-unit-over-128-bytes', {'host': 'rog', 'services': ['x' * 129]}),
            ('all-units-validated-before-transport', {'host': 'rog', 'services': ['ok.service', 'bad/name']}),
        ]
        for label, arguments in cases:
            compare(label, session, arguments)
        value, _ = call(session, {'host': 'missing'}, name='host_health')
        assert value['result'] == old_health['result']
        passed('shared-health-operation13-behavior-retained')
        value, _ = call(session, {}, name='process_list')
        assert value['result'] == old_process['result']
        passed('published-native-process-list-behavior-retained')
        compare('modern-named-host-error', session, {'host': '台😀"\0', 'services': []}, modern=True)
        config.write_bytes(b'not JSON after immutable installation')
        compare('installed-host-map-retained-after-file-change', session, {'host': 'missing', 'services': []})
        close(session)
        disabled = start('unconfigured', binary, None)
        compare('disabled-before-unknown-host', disabled, {'host': 'missing', 'services': []}, enabled=False)
        compare('disabled-before-known-looking-host', disabled, {'host': 'rog', 'services': ['bad/name']}, enabled=False)
        compare('disabled-before-long-host', disabled, {'host': '台😀' * 3000, 'services': []}, enabled=False)
        close(disabled)
        assert len(report['cases']) == 27
        report.update(status='PASS', original_service_error_bytes_compared=True,
                      default_build_qualified=True, public_service_error_paths_qualified=True,
                      original_service_error_parity_qualified=True)
    except BaseException:
        report.update(status='FAIL', failure=traceback.format_exc())
        raise
    finally:
        errors = []
        for session in sessions:
            if session not in closed:
                try:
                    close(session)
                except BaseException:
                    errors.append(traceback.format_exc())
        report['cleanup_errors'] = errors
        report['oracle_source_references_unchanged'] = all(PIN(runtime / name) == pin for name, pin in oracle_refs.items())
        report['native_source_inputs_unchanged'] = all(PIN(runtime / name) == pin for name, pin in source_pins.items())
        report['original_oracle_unchanged'] = (
            PIN(args.oracle / 'oracle.json') == oracle_pin
            and PIN(oracle_binary) == oracle_manifest['oracle_executable'])
        if (errors or not report['oracle_source_references_unchanged']
                or not report['native_source_inputs_unchanged'] or not report['original_oracle_unchanged']):
            report.update(status='FAIL', default_build_qualified=False,
                          public_service_error_paths_qualified=False,
                          original_service_error_parity_qualified=False)
        save()
        print(json.dumps({'status': report['status'], 'cases': len(report['cases']),
                          'default_build_qualified': report['default_build_qualified'],
                          'public_service_error_paths_qualified': report['public_service_error_paths_qualified']}, sort_keys=True), flush=True)
    if report['status'] != 'PASS':
        raise SystemExit(1)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()

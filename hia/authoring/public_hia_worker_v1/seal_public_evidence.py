#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Seal the actual fixed-image HIA11, restart and cancellation observations.

The original full-scenario report remains unchanged, including its failure at
the subsequently requested generic process_read route.  This receipt qualifies
only the completed eleven-tool scope and records the remaining public blockers.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


REPORTS = {
    'public-eleven-cancellation': {'bytes': 3327655,
        'sha256': '93ed43ee1bc86ad0d84b98e825a91fb99cae41d5ea3104741286209f654c061f'},
    'public-restart-cancellation': {'bytes': 4121,
        'sha256': '8d7f1317ed0e353d78beb342a4eacb7b05d26c82ee2c2b02780f50253b8d9c11'},
    'public-cancellation-eof': {'bytes': 8908,
        'sha256': '8c862258b9ce0e6b08e90dcbcf78c5d1c927015428019ad4ec0c8140d0f576b7'},
}
ELF = {'bytes': 60768256,
       'sha256': 'cb69278bbfc2f051e9ca754e2ca677518d738a2835e353213c9450c5b35a3b50'}
WORKER = {'bytes': 726496,
          'sha256': '9a2152a45cbb4db43b69516cf902927519205f8e717cb6fce753ba1173702c46'}
TOOLS = sorted(('hia_describe', 'hia_artifact', 'hia_read', 'hia_context', 'hia_inspect',
                'hia_candidate', 'hia_verify', 'hia_emit', 'hia_evaluate', 'hia_adopt', 'hia_rollback'))
SCENARIO = {'bytes': 21980,
    'sha256': 'edd4f6c4347febb929b3f9f858da4eeb399a76e154418d08b1c3609c3a7c49f8'}


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def seal(root, output):
    members = {}
    def capture(name, path, expected=None):
        require(path.is_file() and not path.is_symlink(), 'evidence is not a regular file: ' + name)
        raw = path.read_bytes()
        if expected is not None:
            require(identity(raw) == expected, 'complete evidence bytes differ: ' + name)
        require(name not in members or members[name] == raw, 'evidence member collision: ' + name)
        members[name] = raw
        return raw
    reports = {}
    for folder, expected in REPORTS.items():
        reports[folder] = json.loads(capture(folder + '/report.json', root / folder / 'report.json', expected))
        for name in ('runtime.stderr', 'requests.jsonl', 'responses.jsonl', 'public-exec.trace'):
            capture(folder + '/' + name, root / folder / name)
        require(reports[folder]['public_elf'] == ELF
                and reports[folder]['cleanup_errors'] == []
                and reports[folder]['account_configuration_unchanged'] is True,
                'fixed actual public observation did not retain its identity/cleanup scope')
    full = reports['public-eleven-cancellation']
    restart = reports['public-restart-cancellation']
    cancel = reports['public-cancellation-eof']
    require(full['all_input_output_schemas_validated'] is True
            and full['scenario_source'] == SCENARIO
            and sorted(full['qualified_public_tools']) == TOOLS
            and sorted({row['tool'] for row in full['scenario_calls']}) == TOOLS
            and len(full['scenario_calls']) == 39 and len(full['operations']) == 41
            and full['public_returncode'] == 0, 'original complete HIA11 scenario differs')
    refusal = {'jsonrpc': '2.0', 'id': 925,
               'error': {'code': -32602, 'message': 'Unknown tool'}}
    require(full['error'] == {'type': 'RuntimeError',
        'message': 'public tool rejected: ' + json.dumps(refusal)},
        'original full-scenario failure is not the precise extra process_read blocker')
    requests = [json.loads(row) for row in members['public-eleven-cancellation/requests.jsonl'].splitlines()]
    match = [row for row in requests if row.get('id') == 925]
    require(len(match) == 1 and match[0]['params']['name'] == 'process_read',
            'original generic-route rejection lost its request correlation')
    capture('public-eleven-cancellation/qualifier.py', root / 'public-eleven-cancellation/qualifier.py',
            full['qualifier_source'])
    capture('public-eleven-cancellation/eleven-tool-journal.jsonl',
            root / 'public-eleven-cancellation/eleven-tool-journal.jsonl')
    observed = full['actual_worker_process_observations']
    require(observed and full['installed_worker_elf'] == WORKER
            and all(row['actual_executable'] == WORKER and row['pid'] > 0
                    and row['start_time_ticks'].isdigit() for row in observed),
            'actual fixed native Worker process observation is missing')
    jobs = {}
    for operation in full['operations']:
        job_id = operation['job_id']
        directory = root / 'public-eleven-cancellation/private/owner-state/jobs' / job_id
        saved = {}
        for name in ('stdin.bin', 'stdout.log', 'stderr.log', 'request.json', 'exit.json', 'exit.witness.json'):
            saved[name] = capture('durable-jobs/' + job_id + '/' + name, directory / name)
        require(identity(saved['stdin.bin']) == operation['original_worker_request']
                and identity(saved['stdout.log']) == operation['complete_worker_report'],
                'original full durable Worker bytes changed')
        request = json.loads(saved['stdin.bin'])
        worker = json.loads(saved['stdout.log'])
        terminal = json.loads(saved['exit.json'])
        witness = json.loads(saved['exit.witness.json'])
        require(worker['schema'] == 'hia-agent-worker-report-v1' and worker['complete'] is True
                and worker['request_sha256'] == request['request_sha256'] == operation['request_sha256']
                and worker['tool'] == request['tool'] == operation['tool']
                and identity(compact(worker['response'])) == operation['completed_response']
                and worker['response']['status'] == operation['status'],
                'original complete Worker/public response binding differs')
        require(terminal == operation['terminal'] and witness == operation['witness']
                and terminal['exit_code'] == 0 and terminal['output_complete'] is True
                and terminal['output_durable'] is True and terminal['timed_out'] is False
                and witness['exit_sha256'] == identity(saved['exit.json'])['sha256'],
                'original complete terminal witness differs')
        require(json.loads(saved['request.json']) == operation['actual_owner_request'],
                'original owner request changed')
        jobs[job_id] = {name: identity(raw) for name, raw in saved.items()}
    require(restart['hia_route_end_state'] == 'PASS'
            and restart['status'] == 'PUBLIC_HIA_RESTART_PASS'
            and restart['prior_report'] == REPORTS['public-eleven-cancellation']
            and restart['restart_replay']['same_response'] is True
            and restart['restart_replay']['no_new_job'] is True
            and restart['public_returncode'] == 0,
            'actual same-operation restart did not pass')
    checks = cancel['checks']
    require(cancel['hia_route_end_state'] == 'PASS' and cancel['status'] == 'PUBLIC_CANCELLATION_PASS'
            and checks['active_and_queued_eof_returncode'] == 0
            and checks['queued_request_started_no_worker'] is True
            and checks['uncancelled_peer_completed'] is True
            and checks['service_reaped_locks_released_sentinel_alive'] is True
            and len(checks['both_original_parent_locks_unchanged']) == 2
            and checks['active_and_queued_public_cancellation']['cancelled_caller_replies_suppressed'] == [100, 101]
            and checks['active_and_queued_public_cancellation']['original_request_child_reaped'],
            'actual cancellation/EOF/lock scope did not pass')
    source = root / 'runtime/authoring/public_hia_worker_v1'
    for name, expected in (
            ('qualify_public.py', restart['observer_source']),
            ('qualify_public_restart.py', restart['qualifier_source']),
            ('qualify_public_cancellation.py', cancel['qualifier_source'])):
        capture('controls/' + name, source / name, expected)
    construction = json.loads(capture('construction.json', root / 'native-build-cancellation/construction.json'))
    require(construction['elf'] == ELF and identity(Path(construction['elf_path']).read_bytes()) == ELF,
            'complete actual public native image changed')
    for name, expected in construction['source_before'].items():
        capture('candidate/' + name, root / 'candidate-cancellation' / name, expected)
    require(construction['source_before'] == construction['source_after'], 'construction sources changed')
    capture('inherited-service-component.json', root / 'inherited-service-build/component.json',
            construction['embedded_service_construction'])
    summary = {
        'schema': 'hepta.runtime.public-hia.fixed-image-qualified-scope.v1',
        'status': 'HIA_ELEVEN_FIXED_IMAGE_PASS', 'public_elf': ELF, 'native_worker_elf': WORKER,
        'original_scenario': SCENARIO, 'qualified_public_tools': TOOLS,
        'actual_schema_checked_scenario_calls': 39, 'actual_original_operation_observations': 41,
        'actual_native_worker_processes': observed, 'durable_jobs': jobs,
        'reports': REPORTS, 'original_report_status_preserved': full['status'],
        'original_report_end_state_preserved': full['end_state'],
        'original_report_error_preserved': full['error'],
        'restart_same_original_job_and_files': True, 'active_and_queued_cancellation': True,
        'eof_owned_group_reaped': True, 'both_original_parent_locks_retained_until_eof': True,
        'public_process_blockers': restart['public_process_blockers'] + cancel['public_process_blockers'],
        'cross_process_partial_audit_append_ownership_qualified': False,
        'whole_cold_qualified': False, 'whole_install_qualified': False,
        'new_compiler_qualification_inferred': False, 'whole_runtime_replaced': False,
        'old_stack_removal_qualified': False, 'production_activated': False,
        'sealer_source': identity(Path(__file__).read_bytes()),
    }
    members['summary.json'] = encoded(summary)
    manifest = {name: identity(raw) for name, raw in sorted(members.items())}
    members['MEMBERS.json'] = encoded(manifest)
    output.mkdir(parents=True, exist_ok=False)
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, raw in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            info.mode = 0o644
            info.mtime = 0
            tar.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(archive.getvalue(), compresslevel=9, mtime=0)
    (output / 'evidence.tar.gz').write_bytes(packed)
    (output / 'summary.json').write_bytes(encoded({**summary,
        'archive': identity(packed), 'archived_members': len(members),
        'archived_member_manifest': identity(members['MEMBERS.json'])}))
    print(json.dumps({'status': summary['status'], 'archive': identity(packed),
                      'members': len(members), 'unique_original_jobs': len(jobs)}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    a = parser.parse_args()
    seal(a.root.resolve(strict=True), a.output.absolute())


if __name__ == '__main__':
    main()

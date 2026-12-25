# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One fixed qualification through the unchanged pinned HIA worker and leases."""
import argparse
import json
from pathlib import Path
import sys
import traceback
from preflight import ROOT, RUNTIME, Record, enter_stage, pin, read
from transition_contract import TARGET


def qualify(protocol, out, writer, record):
    compiler = RUNTIME / 'compiler_62649'
    sys.path.insert(0, str(compiler))
    sys.path.insert(0, str(RUNTIME / 'owner'))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient
    from service_worker import Worker
    installation = installation_manifest()
    if installation != protocol['installation']:
        raise ValueError('original HIA installation identity changed')
    workload = read(ROOT / 'WORKLOAD.private.json')
    plan = read(ROOT / 'INPUT_PREPARATION.json')
    cases = workload['cases']
    if len(cases) != protocol['code_cases'] or len(cases) != plan['cases']:
        raise ValueError('complete frozen finite-case inventory changed')
    inputs = out / 'inputs'
    inputs.mkdir()
    worker = Worker(compiler, out, inputs, installation)
    sequence = 0

    def journal(event):
        nonlocal sequence
        writer.save(out / ('TOOL_%03d_%s.json' % (sequence, event['phase'])), event)
        sequence += 1

    class FileSession(Session):
        def artifact(self, content):
            raw = content.encode() if type(content) is str else json.dumps(
                content, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
            if not 0 < len(raw) <= 8388608:
                raise ValueError('bounded original path artifact required')
            path = inputs / ('artifact-%05d.bin' % self.sequence)
            writer.save(path, raw)
            return self.client.result('hia_artifact', self.arguments(context=False,
                artifact_profile=self.profiles['artifact'], source={'kind': 'path',
                    'path': str(path), 'expected_sha256': pin(raw)['sha256'], 'max_bytes': len(raw)}))['artifact']

    client = ToolClient(worker.call, journal=journal)
    session = FileSession(client, prefix=protocol['request_prefix'])
    record.phase('context_and_two_admissions', {'native_calls': [0, 0], 'worker_requests': [0, 24]})
    session.freeze(workload, budget={'max_candidates': 2, 'max_total_wall_ms': 180000,
                                    'max_native_wall_ms': 10000, 'max_memory_bytes': '536870912'})
    source = (ROOT / 'transition.hia').read_text()
    baseline = session.import_program(source, format='hia-asm.v1')
    candidate = session.import_program(source, format='hia-asm.v1')
    core = session.verify(candidate)
    if not all(c['status'] == 'proved' for c in core['checks']):
        raise ValueError('Core admission did not prove')
    record.phase('two_emit_requests', {'emit_requests': [0, 2], 'native_calls': [0, 0]})
    baseline_build = session.emit(baseline)
    build = session.emit(candidate, receipts=[core['verification_receipt']])
    encoding = session.encoding(candidate, build)
    if not all(c['status'] == 'proved' for c in encoding['checks']):
        raise ValueError('original encoding check did not prove')
    receipts = [core['verification_receipt'], encoding['verification_receipt']]
    record.phase('complete_finite_evaluation', {'native_calls': [0, 2 * len(cases)],
                 'VM_reference_calls': [0, 2 * len(cases)]})
    evaluation = session.evaluate(baseline_build, build, receipts=receipts)
    measurements = session.read_json(evaluation['measurements'])
    writer.save(out / 'MEASUREMENTS.private.json', measurements)
    writer.save(out / 'COST_LEDGER.json', session.read_json(evaluation['full_cost_ledger']))
    if evaluation['outcome'] != 'unchanged' or not evaluation['planned_workload_complete']:
        raise ValueError('fixed finite native evaluation did not complete')
    if len(measurements['observations']) != len(cases):
        raise ValueError('incomplete finite observation array')
    maximum_steps = 0
    for case, observed in zip(cases, measurements['observations']):
        for name in ('baseline_native', 'candidate_native', 'baseline_vm', 'candidate_vm'):
            row = observed[name]
            if row['status'] != 'returned' or row['values'] != case['expected']['values']:
                raise ValueError('actual VM/native value differs from frozen expected value')
            if name.endswith('native') and row['mismatch'] is not False:
                raise ValueError('native mismatch was reported')
            if name.endswith('vm'):
                maximum_steps = max(maximum_steps, row['ledger']['steps'])
    if maximum_steps > protocol['source_step_upper']:
        raise ValueError('acyclic static step upper was exceeded')
    record.data.update(native_calls_confirmed=2 * len(cases), VM_calls_confirmed=2 * len(cases),
        maximum_observed_VM_steps=maximum_steps, finite_cases_confirmed=len(cases),
        native_plus_ctypes_ns={name: value['total_native_ns'] for name, value in measurements['native_runs'].items()})
    record.phase('isolated_code_adoption', {'additional_native_calls': [0, 0]})
    adopted = client.result('hia_adopt', session.arguments(target_slot=protocol['target_slot'],
        expected_current={'generation': '0', 'epoch': '0'}, candidate_artifact=build['native_artifact'],
        evaluation_receipt=evaluation['evaluation_receipt'], verification_receipts=receipts))
    service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
    lease = None
    safe_to_release = True
    try:
        lease = service.acquire_slot(protocol['target_slot'])
        writer.save(out / 'LEASE.json', lease)
        if lease['artifact'] != build['native_artifact']:
            raise ValueError('code lease differs from the admitted artifact')
        for position, index in enumerate(plan['future_lease_case_indices']):
            case = cases[index]
            record.phase('future_lease_%02d' % position, {'additional_native_calls': [0, 1], 'case_index': index})
            safe_to_release = False
            invocation = service.invoke_lease(lease, TARGET, case['arguments'])
            safe_to_release = invocation.get('termination_confirmed') is True
            writer.save(out / ('FUTURE_%02d.json' % position), invocation)
            if (invocation.get('status') != 'returned' or invocation.get('termination_confirmed') is not True or
                    invocation.get('values') != case['expected']['values'] or
                    invocation.get('generation') != lease['generation'] or invocation.get('artifact') != lease['artifact']):
                raise ValueError('actual original code lease result differs')
            record.data['native_calls_confirmed'] += 1
        release = service.release_slot(lease)
        writer.save(out / 'RELEASE.json', release)
        if release['released'] is not True:
            raise ValueError('code lease release not confirmed')
        lease = None
        record.data.update(completed=True, parameter_owner_authority=False,
            signature={'parameters': ['u64', 'u64', 'u64'], 'results': ['u32']},
            target=TARGET, target_slot=protocol['target_slot'], native_artifact=build['native_artifact'],
            state_root=str(worker.state), artifact_root=str(inputs), installation=installation,
            context=session.context, adoption=adopted, lease_released=True,
            future_lease_cases=plan['future_lease_cases'], worker_requests=worker.sequence)
        record.phase('qualified', {})
    finally:
        if lease is not None and safe_to_release:
            try:
                release = service.release_slot(lease)
                writer.save(out / 'FAILURE_RELEASE.json', release)
                record.data['lease_released'] = release['released']
            except BaseException as error:
                record.data['lease_release_unknown'] = type(error).__name__
        elif lease is not None:
            writer.save(out / 'UNRELEASED_ORIGINAL_LEASE.json', {'lease': lease,
                'reason': 'original native child termination remains unconfirmed'})
            record.data['lease_release_unknown'] = 'child_termination_unconfirmed'
        service.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--parent-pid', type=int, required=True)
    args = parser.parse_args()
    protocol, out, writer = enter_stage('code', args.parent_pid)
    record = Record('code', out, writer)
    try:
        qualify(protocol, out, writer, record)
    except BaseException as error:
        record.data.update(completed=False, failure_type=type(error).__name__)
        writer.save(out / 'TRACEBACK.private.txt', traceback.format_exc().encode())
    finally:
        record.finish()
    print(json.dumps(record.data, sort_keys=True))
    return 0 if record.data['completed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

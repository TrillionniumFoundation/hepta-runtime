# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed 512-case partitions through existing worker admission and code leases."""
import argparse
import json
import sys
import time
import traceback
from preflight import ROOT, RUNTIME, Record, enter_stage, pin, read
from transition_contract import TARGET
from prefix_evidence import recover_prefix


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
    partition = read(ROOT / 'PARTITIONS.json')
    cases = workload['cases']
    if len(cases) != protocol['code_cases'] or len(cases) != plan['cases']:
        raise ValueError('complete frozen finite-case inventory changed')
    record.phase('verify_original_completed_prefix', {'new_VM_native_calls': [0, 0]})
    prefix_evidence = recover_prefix(workload)
    writer.save(out / 'REUSED_PREFIX.json', prefix_evidence)
    record.data.update(reused_cases=prefix_evidence['cases'],
        reused_native_function_calls=prefix_evidence['native_function_calls'],
        reused_VM_function_calls=prefix_evidence['VM_function_calls'],
        reused_emit_requests=prefix_evidence['emit_requests'])
    inputs = out / 'inputs'
    inputs.mkdir()
    worker = Worker(compiler, out, inputs, installation)
    sequence = 0
    read_service = None
    readonly_calls = 0

    def journal(event):
        nonlocal sequence
        writer.save(out / ('TOOL_%04d_%s.json' % (sequence, event['phase'])), event)
        sequence += 1

    def dispatch(tool, arguments):
        # Preserve original worker ownership for every executable/mutating tool.
        # Only public artifact paging uses the already existing service API in
        # this process. ToolClient still journals and schema-checks each page;
        # Session.read verifies the complete original SHA and contiguous cursor.
        nonlocal read_service, readonly_calls
        if tool != 'hia_read':
            return worker.call(tool, arguments)
        if read_service is None:
            read_service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        readonly_calls += 1
        return read_service.call(tool, arguments)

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
                    'path': str(path), 'expected_sha256': pin(raw)['sha256'],
                    'max_bytes': len(raw)}))['artifact']

    client = ToolClient(dispatch, journal=journal)
    session = FileSession(client, prefix=protocol['request_prefix'])
    source = (ROOT / 'transition.hia').read_text()
    last = None
    full_elf_pin = prefix_evidence['ELF']
    maximum_steps = prefix_evidence['maximum_steps']
    total_cases = prefix_evidence['cases']
    emit_requests = prefix_evidence['emit_requests']
    native_plus_ctypes_ns = {'baseline': 0, 'candidate': 0}
    part_receipts = list(prefix_evidence['parts'])
    stage_deadline = record.wall + protocol['stages']['code']['stage_wall_seconds']
    try:
        for part in partition['parts'][5:]:
            number, start, stop = part['index'], part['start'], part['stop']
            if start != total_cases or not 0 < stop - start <= 512:
                raise ValueError('partition gap, overlap or oversized workload')
            raw = (ROOT / part['file']).read_bytes()
            if pin(raw) != part['pin']:
                raise ValueError('frozen partition bytes changed')
            local = json.loads(raw)
            if local != {**workload, 'cases': cases[start:stop]}:
                raise ValueError('partition is not the exact original contiguous slice')
            prefix = 'PART_%02d' % number
            remaining_ms = int(1000 * (stage_deadline - time.monotonic()))
            if remaining_ms <= 0:
                raise TimeoutError('aggregate stage deadline exhausted before next partition')
            record.phase(prefix + '_context', {'native_calls': [0, 0],
                'emit_requests': [0, 0], 'case_range': [start, stop]})
            session.freeze(local, budget={'max_candidates': 2,
                'max_total_wall_ms': min(protocol['context_total_wall_ms'], remaining_ms),
                'max_native_wall_ms': protocol['native_child_wall_ms'],
                'max_memory_bytes': str(protocol['native_child_memory_bytes'])})
            baseline = session.import_program(source, format='hia-asm.v1')
            candidate = session.import_program(source, format='hia-asm.v1')
            core = session.verify(candidate)
            if not all(c['status'] == 'proved' for c in core['checks']):
                raise ValueError('Core admission did not prove')
            record.phase(prefix + '_emit', {'emit_requests': [0, 2], 'native_calls': [0, 0]})
            baseline_build = session.emit(baseline)
            emit_requests += 1
            build = session.emit(candidate, receipts=[core['verification_receipt']])
            emit_requests += 1
            for label, built in (('baseline', baseline_build), ('candidate', build)):
                elf = session.read(built['native_artifact'])
                current = pin(elf)
                if full_elf_pin is None:
                    full_elf_pin = current
                    writer.save(out / 'ORIGINAL_SHARED_ELF.private.so', elf)
                elif current != full_elf_pin:
                    raise ValueError('partition ELF differs from original exact bytes')
                if not (out / 'ORIGINAL_SHARED_ELF.private.so').exists():
                    writer.save(out / 'ORIGINAL_SHARED_ELF.private.so', elf)
                writer.save(out / (prefix + '_' + label + '_ELF_PIN.json'), {
                    'artifact': built['native_artifact'], 'exact_bytes': current})
            encoding = session.encoding(candidate, build)
            if not all(c['status'] == 'proved' for c in encoding['checks']):
                raise ValueError('original encoding check did not prove')
            receipts = [core['verification_receipt'], encoding['verification_receipt']]
            record.phase(prefix + '_evaluate', {'native_calls': [0, 2 * (stop - start)],
                'VM_reference_calls': [0, 2 * (stop - start)]})
            evaluation = session.evaluate(baseline_build, build, receipts=receipts)
            measurements = session.read_json(evaluation['measurements'])
            writer.save(out / (prefix + '_MEASUREMENTS.private.json'), measurements)
            writer.save(out / (prefix + '_COST_LEDGER.json'),
                        session.read_json(evaluation['full_cost_ledger']))
            if evaluation['outcome'] != 'unchanged' or not evaluation['planned_workload_complete']:
                raise ValueError('fixed partition native evaluation did not complete')
            if len(measurements['observations']) != stop - start:
                raise ValueError('incomplete finite observation array')
            for case, observed in zip(cases[start:stop], measurements['observations']):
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
            total_cases = stop
            for label, values in measurements['native_runs'].items():
                native_plus_ctypes_ns[label] = native_plus_ctypes_ns.get(label, 0) + int(values['total_native_ns'])
            part_receipt = {'index': number, 'range': [start, stop], 'cases': stop - start,
                'context': session.context, 'native_artifact': build['native_artifact'],
                'ELF': full_elf_pin, 'workload': part['pin'],
                'evaluation_receipt': evaluation['evaluation_receipt'],
                'verification_receipts': receipts,
                'measurements': pin((out / (prefix + '_MEASUREMENTS.private.json')).read_bytes()),
                'completed': True, 'native_calls': 2 * (stop - start)}
            writer.save(out / (prefix + '_RESULT.json'), part_receipt)
            part_receipts.append(part_receipt)
            last = {'context': session.context, 'build': build,
                    'evaluation': evaluation, 'receipts': receipts}
            record.data.update(native_calls_confirmed=2 * (total_cases - prefix_evidence['cases']),
                VM_calls_confirmed=2 * (total_cases - prefix_evidence['cases']),
                maximum_observed_VM_steps=maximum_steps,
                finite_cases_confirmed=total_cases, partitions_completed=len(part_receipts),
                emit_requests_confirmed=emit_requests - prefix_evidence['emit_requests'],
                matrix_emit_requests_total=emit_requests, native_plus_ctypes_ns=native_plus_ctypes_ns,
                worker_requests=worker.sequence, readonly_service_calls=readonly_calls)
            record.phase(prefix + '_complete', {})
        if total_cases != len(cases) or len(part_receipts) != 8 or emit_requests != 16:
            raise ValueError('full fixed matrix or all original ELF identities are incomplete')
        writer.save(out / 'ALL_PARTITIONS.json', {'full_workload': protocol['workload'],
            'partition_contract': pin((ROOT / 'PARTITIONS.json').read_bytes()),
            'parts': part_receipts, 'ELF': full_elf_pin, 'emit_requests': emit_requests,
            'reused_original_prefix': prefix_evidence['prefix_contract'],
            'matrix_VM_function_calls': 2 * len(cases),
            'matrix_native_function_calls': 2 * len(cases)})
        session.context = last['context']
        build, evaluation, receipts = last['build'], last['evaluation'], last['receipts']
        record.phase('isolated_code_adoption', {'additional_native_calls': [0, 0]})
        adopted = client.result('hia_adopt', session.arguments(target_slot=protocol['target_slot'],
            expected_current={'generation': '0', 'epoch': '0'}, candidate_artifact=build['native_artifact'],
            evaluation_receipt=evaluation['evaluation_receipt'], verification_receipts=receipts))
        service = read_service or HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        read_service = service
        lease = None
        safe_to_release = True
        try:
            lease = service.acquire_slot(protocol['target_slot'])
            writer.save(out / 'LEASE.json', lease)
            if lease['artifact'] != build['native_artifact']:
                raise ValueError('code lease differs from the admitted artifact')
            for position, index in enumerate(plan['future_lease_case_indices']):
                case = cases[index]
                record.phase('future_lease_%02d' % position,
                    {'additional_native_calls': [0, 1], 'case_index': index})
                safe_to_release = False
                invocation = service.invoke_lease(lease, TARGET, case['arguments'])
                safe_to_release = invocation.get('termination_confirmed') is True
                writer.save(out / ('FUTURE_%02d.json' % position), invocation)
                if (invocation.get('status') != 'returned' or not safe_to_release or
                        invocation.get('values') != case['expected']['values'] or
                        invocation.get('generation') != lease['generation'] or
                        invocation.get('artifact') != lease['artifact']):
                    raise ValueError('original future lease result differs')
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
                future_lease_cases=plan['future_lease_cases'], worker_requests=worker.sequence,
                readonly_service_calls=readonly_calls, ELF=full_elf_pin,
                matrix_VM_function_calls_total=2 * len(cases),
                matrix_native_function_calls_total=2 * len(cases),
                all_qualification_native_calls_total=2 * len(cases) + plan['future_lease_cases'],
                full_partition_receipt=pin((out / 'ALL_PARTITIONS.json').read_bytes()))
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
    finally:
        if read_service is not None:
            read_service.close()
        record.data.update(worker_requests=worker.sequence,
                           readonly_service_calls=readonly_calls)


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

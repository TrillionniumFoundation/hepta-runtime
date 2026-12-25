# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One new official code slot; unchanged P321 on three actual full payloads."""
from pathlib import Path
from snapshot_contract import need, pin
from owned_patch_bridge import TARGET_SLOT, COMPILER, KERNEL, initialize_native_origin
from contract_preflight import BUDGET, formal_workload, session_type, bind_workload


def qualify(service, source_root, compiler_files, protocol_pin, plan, evidence, tool_journal, prepared):
    from tools.hia_agent_native_qualification import ToolClient
    origin = initialize_native_origin(service, protocol_pin, compiler_files)
    # The unchanged service validates every request and response with its own
    # closed catalog validator. The optional third-party client validator is
    # outside this stdlib-plus-existing-Torch worker's dependency contract.
    client = ToolClient(service.call, validate=False, journal=tool_journal)
    session = session_type()(client, prefix='wsp-f32-six-generation-20261225-7b12-v3')
    workload = prepared['workload']
    need(workload == formal_workload(plan) and prepared['report']['passed'] is True,
         'actual formal data must equal the complete pre-Torch contract check')
    bind_workload(session, workload, prepared['path'], prepared['pin'], evidence.root)
    source = (source_root / 'reference/patch_f32.hia').read_bytes()
    need(pin(source) == KERNEL, 'original unchanged P321 source required')
    session.freeze(workload, budget=dict(BUDGET))
    candidate = session.import_program(source.decode(), format='hia-asm.v1')
    core = session.verify(candidate)
    need([x['claim'] for x in core['checks']] == ['core_admission']
         and all(x['status'] == 'proved' for x in core['checks']), 'original Core admission required')
    build = session.emit(candidate, receipts=[core['verification_receipt']])
    encoding = session.encoding(candidate, build)
    need([x['claim'] for x in encoding['checks']] == ['encoding_check']
         and all(x['status'] == 'proved' for x in encoding['checks']), 'original native encoding check required')
    receipts = [core['verification_receipt'], encoding['verification_receipt']]
    evidence.state['formal_native_calls_bound'] = [0, 6]
    evidence.state['formal_VM_calls_bound'] = [0, 6]
    evidence.flush()
    evaluation = session.evaluate(build, build, receipts=receipts)
    evidence.artifact('FORMAL_EVALUATION.private.json', evaluation)
    need(evaluation['outcome'] == 'unchanged' and evaluation['termination_confirmed'] is True
         and evaluation['planned_workload_complete'] is True, 'complete formal evaluation required')
    measurement = session.read_json(evaluation['measurements'])
    evidence.artifact('FORMAL_MEASUREMENTS.private.json', measurement)
    need(len(measurement['observations']) == 3
         and all(row[label + '_native']['mismatch'] is False
                 for row in measurement['observations'] for label in ('baseline', 'candidate')),
         'all native values and complete external buffers must match')
    need(all(measurement['reference_runs'][label]['status'] == 'returned'
             and measurement['reference_runs'][label]['report']['complete'] is True
             and len(measurement['reference_runs'][label]['report']['observations']) == 3
             for label in ('baseline', 'candidate')), 'both complete three-case VM runs required')
    evidence.state['formal_native_calls_bound'] = [6, 6]
    evidence.state['formal_VM_calls_bound'] = [6, 6]
    adoption = client.result('hia_adopt', session.arguments(target_slot=TARGET_SLOT,
        expected_current={'generation': '0', 'epoch': '0'}, candidate_artifact=build['native_artifact'],
        evaluation_receipt=evaluation['evaluation_receipt'], verification_receipts=receipts))
    code = {'slot': TARGET_SLOT, 'current': adoption['current'], 'artifact': adoption['active_artifact'],
        'source': KERNEL, 'compiler': COMPILER, 'context': session.context,
        'core_receipt': core['verification_receipt'], 'encoding_receipt': encoding['verification_receipt'],
        'evaluation_receipt': evaluation['evaluation_receipt'],
        'adoption_receipt': adoption['adoption_receipt'], 'native_origin': origin}
    evidence.artifact('CODE_QUALIFICATION.private.json', code)
    evidence.artifact('CODE_ADOPTION.private.json', adoption)
    return code

# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole fixed matrix audit across the original and recovered owner segments."""
import json
from pathlib import Path
import time
from evidence import *


def main():
    start = time.process_time_ns()
    here = Path(__file__).resolve().parent
    frozen_raw = (here / 'CONTINUATION_FREEZE.json').read_bytes(); frozen = json.loads(frozen_raw)
    old_raw = (BASE / 'ACTUAL_FREEZE.json').read_bytes(); old = json.loads(old_raw)
    assert pin(old_raw) == frozen['original_actual_freeze']
    for name, expected in frozen['sources'].items(): assert pin((here / name).read_bytes()) == expected
    original_root = Path(old['run_root']); new_root = Path(frozen['run_root'])
    reference_raw = (BASE.parent / 'inputs_factored_v3/REFERENCE_VALUES.private.json').read_bytes()
    assert pin(reference_raw) == old['actual_inputs']['REFERENCE_VALUES.private.json']
    references = json.loads(reference_raw)['cases']
    p = (original_root / 'case00/PLAN.private.bin').read_bytes(); assert pin(p) == old['packed_plan']
    original_admission = json.loads(Path(old['admission_result_path']).read_bytes())
    ar = Path(frozen['admission_result_path']).read_bytes(); assert pin(ar) == frozen['admission_result']
    new_admission = json.loads(ar)
    cases = []; totals = {'native_batches':0,'states':0,'actions':0,'leaves':0,'enters':0}
    known_self = known_wall = 0; known_child = 0.0; max_width = 0
    for index, plan in enumerate(old['cases']):
        folder = (original_root if index < 3 else new_root) / ('case%02d' % index)
        result_raw = (folder / 'RESULT.json').read_bytes(); result = json.loads(result_raw)
        assert result['completed'] and result['lease_released']
        assert json.loads((folder / 'RELEASE.json').read_bytes())['released'] is True
        lease = json.loads((folder / 'LEASE.json').read_bytes())
        admission = original_admission if index < 3 else new_admission
        assert lease['artifact'] == admission['native_artifact']
        assert lease['artifact']['sha256'] == 'a24759f40299e3f5b27050d4d5ebe620a86e85badcd88756040e702b9744b1a9'
        start_record = json.loads((folder / 'START.json').read_bytes())
        assert start_record['freeze'] == pin(old_raw if index < 3 else frozen_raw)
        assert (folder / 'PLAN.private.bin').read_bytes() == p
        initial_state = ((original_root / ('case%02d' % index) / 'INITIAL.private.bin').read_bytes()
                         if index < 5 else (folder / 'INITIAL.private.bin').read_bytes())
        assert pin(initial_state) == plan['initial_state']
        if index in (3,4):
            segment_initial, prefix = original_prefix(here, frozen, index, p, initial_state)
        else:
            segment_initial = initial_state
            prefix = {'native_batches':0,'states':0,'enter_nodes':0,'terminal_nodes':0}
        assert (folder / 'INITIAL.private.bin').read_bytes() == segment_initial
        count = plan['native_batches'] - prefix['native_batches']
        final, segment = read_segment(folder, p, segment_initial, index, prefix['native_batches'],
                                      count, plan['logical_steps'], lease, old['physical_parameters'])
        assert (folder / 'FINAL.private.bin').read_bytes() == final and pin(final) == result['final_state']
        assert u(final, 24) == 2
        assert segment['states'] + prefix['states'] == plan['logical_steps']
        assert segment['enter_nodes'] + prefix['enter_nodes'] == plan['enter_nodes']
        assert segment['terminal_nodes'] + prefix['terminal_nodes'] == plan['terminal_nodes']
        assert result.get('segment_native_calls_range', result.get('native_calls_range')) == [count,count]
        scores = {}; reference = references[index]
        assert set(result['values']) == set(reference['values'])
        for action, value in result['values'].items():
            lo, hi = pair(final, frame_at(0) + 1120 + 16 * int(action))
            assert [lo,hi] == value['native_Q48']
            rlo, rhi = reference['values'][action]['Q48']
            assert [rlo,rhi] == value['reference_Q48'] and lo <= rlo <= rhi <= hi
            scores[int(action)] = (lo,hi); max_width = max(max_width,hi-lo)
        winner = max(scores, key=lambda a:(scores[a][0],-a))
        certified = all((scores[winner][0] > v[1] if action < winner else scores[winner][0] >= v[1])
                        for action,v in scores.items() if action != winner)
        assert certified == result['certified'] == bool(u(final,88))
        assert u(final,80) == result['selected_action'] == (winner if certified else 255)
        if certified: assert winner == reference['selected_action']
        totals['native_batches'] += plan['native_batches']; totals['states'] += plan['logical_steps']
        totals['actions'] += len(scores); totals['leaves'] += plan['terminal_nodes']; totals['enters'] += plan['enter_nodes']
        known_self += result['self_cpu_ns']; known_wall += result['wall_ns']; known_child += result['children_cpu_seconds']
        cases.append({'case':index,'root':plan['root'],'belief':plan['belief'],'native_batches':plan['native_batches'],
            'full_state_equalities':plan['logical_steps'],'root_action_enclosures':len(scores),
            'terminal_input_constraints':plan['terminal_nodes'],'certified':certified,'abstained':not certified,
            'prefix_native_batches_reused':prefix['native_batches'],'known_segment_self_cpu_ns':result['self_cpu_ns'],
            'known_segment_child_lifecycle_cpu_seconds':result['children_cpu_seconds'],'known_segment_wall_ns':result['wall_ns'],
            'cost_complete_for_case':index not in (3,4),'missing_prefix_CPU_and_wall':None if index in (3,4) else False,
            'result':pin(result_raw),'confirmed_lease_released':True})
    assert totals == {'native_batches':860,'states':5960,'actions':56,'leaves':1956,'enters':2980}
    report = {'schema':'hepta.factored33.batch-v2.recovered-aggregate.v1','completed':True,
        'original_freeze':pin(old_raw),'continuation_freeze':pin(frozen_raw),'cases':cases,**totals,
        'certified_root_decisions':sum(item['certified'] for item in cases),
        'abstained_root_decisions':sum(item['abstained'] for item in cases),'maximum_root_width_Q48_units':max_width,
        'zero_child_IO_failures':2,'actual_owner_invocation_attempts':862,
        'actual_reference_state_computations':5974,'repeated_reference_states_after_pre_child_failure':14,
        'new_native_queries':12,'new_original_E6_Actor_calls':0,'new_original_Bayes_DP_calls':0,
        'new_worlds':0,'new_gradients':0,'model_parameter_commits':0,
        'known_actual_self_cpu_ns':known_self,'known_actual_child_lifecycle_cpu_seconds':known_child,
        'known_segment_wall_sum_ns':known_wall,'wall_sum_is_not_parallel_makespan':True,
        'full_actual_CPU_cost':None,'missing_cost_reason':'case03/04 original partial segments lost cost summary during ENOSPC; their confirmed native prefixes are retained',
        'pure_actual_native_kernel_cpu_ns':None,'pure_kernel_cost_not_exposed_by_formal_invoke_API':True,
        'original_isolated_admission_native_calls':6,'recovery_isolated_admission_native_calls':6,
        'original_direct_synthetic_native_calls':36,'distinct_released_actual_case_leases':14,
        'original_single_step_v1_5960_status':'UNKNOWN_NO_REPLAY',
        'whole_WSP_is_HIA_native':False,'native_control_scope':'all numerical and action/node/edge scheduling inside each at-most-seven-step HIA batch; host IO and outer batch loop remain',
        'live_MCP_foreign_buffer_upgrade':False,'production_promotion':False,'claimed_model_quality_improvement':False,
        'VM_tick_cap':10000000,'static_tick_upper':8457283,'owned_heap_bytes':332544,
        'audit_new_native_or_model_calls':0,'audit_cpu_ns':time.process_time_ns()-start}
    target = here / 'AGGREGATE_PUBLIC.json'
    with target.open('xb') as stream: stream.write((json.dumps(report,sort_keys=True,indent=2)+'\n').encode())
    print(json.dumps({key:report[key] for key in ('completed','native_batches','states','actions','leaves',
          'certified_root_decisions','abstained_root_decisions','known_actual_self_cpu_ns','known_actual_child_lifecycle_cpu_seconds')}))


if __name__ == '__main__': main()

"""Read-only accounting; never executes an oracle, VM, native code or model."""
from pathlib import Path
from collections import Counter
import hashlib
import json
import sys


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summarize(root):
    p = root / 'completed/MEASUREMENTS.private.json'
    assert sha(p) == '95a14392735ddcbb884052ab36658f9839b1a4f5a4aedcaddc85c4cab3442e4d'
    m = json.loads(p.read_bytes())
    ev = json.loads((root / 'completed/EVALUATION_RECEIPT.private.json').read_bytes())
    assert m['outcome'] == ev['outcome'] == 'budget_exceeded'
    assert m['planned_workload_complete'] is ev['planned_workload_complete'] is False
    assert ev['report_complete'] is ev['termination_confirmed'] is True
    assert ev['adopted'] is False
    roles = ('baseline_native', 'candidate_native', 'baseline_vm', 'candidate_vm')
    rows, native, refs = m['observations'], m['native_runs'], m['reference_runs']
    assert len(rows) == m['planned_cases'] == 256
    assert [r['index'] for r in rows] == list(range(256))
    counts = {role: dict(Counter(row[role]['status'] for row in rows)) for role in roles}
    traps = [t for v in native.values() for t in v['traps']]
    nw = {role: int(v['normal']['wall_ns']) + sum(int(t['wall_ns']) for t in v['traps']) for role, v in native.items()}
    rw = {role: int(v['wall_ns']) for role, v in refs.items()}
    reference_section_wall = int(m['reference_wall_ns'])
    failures = [{'index': r['index'], 'function': r['function'], 'role': role, 'status': r[role]['status'], 'returncode': r[role].get('returncode')} for r in rows for role in roles if r[role]['status'] not in ('returned', 'trapped')]
    assert len(failures) == 1 and failures[0]['index'] == 255 and failures[0]['role'] == 'candidate_native'
    last = native['candidate']['traps'][-1]
    assert last['index'] == 255 and last['started'] is last['termination_confirmed'] is True
    artifacts = {}
    for name in ('MEASUREMENTS.private.json', 'PROGRAM_CORE.json', 'native.so', 'native.o', 'BUILD_RECEIPT.private.json', 'EVALUATION_RECEIPT.private.json'):
        f = root / 'completed' / name
        artifacts[name] = {'bytes': f.stat().st_size, 'sha256': sha(f)}
    return {
        'schema': 'hepta.ndu.shared-gain.retained-accounting.v1',
        'event_key': 'wsp4e1f-ndu-q32-shared-instant-gain-20261221-r1',
        'status': 'NOT_QUALIFIED_BUDGET_EXCEEDED', 'outcome': m['outcome'],
        'report_complete': True, 'planned_workload_complete': False, 'termination_confirmed': True,
        'planned_cases': 256, 'normal_cases': 232, 'expected_trap_cases': 24,
        'saved_observation_rows': len(rows), 'saved_role_records': len(rows)*len(roles),
        'record_count_is_not_execution_count': True, 'role_status_counts': counts,
        'first_and_only_noncompletion': failures[0],
        'last_native_trap_process': {k:last[k] for k in ('index','started','status','returncode','termination_confirmed','wall_ns')},
        'normal_native_scalar_invocations_measured': sum(v['normal']['report']['measured_calls'] for v in native.values()),
        'native_expected_trap_processes_started': sum(t['started'] is True for t in traps),
        'native_expected_trap_processes_observed_trapped': sum(t['status']=='trapped' for t in traps),
        'native_expected_trap_processes_budget_stopped': sum(t['status']=='budget_exceeded' for t in traps),
        'actual_native_entry_of_budget_stopped_child': None,
        'top_level_vm_cases_completed': sum(v['report']['completed_cases'] for v in refs.values()),
        'cost': {
            'native_process_wall_ns_by_role': nw, 'native_process_wall_ns_total': sum(nw.values()),
            'reference_process_wall_ns_by_role': rw, 'reference_process_wall_ns_total': sum(rw.values()),
            'reference_section_wall_ns_recorded': reference_section_wall,
            'reference_section_and_process_wall_are_distinct_samples': True,
            'sum_disjoint_recorded_child_wall_ns': sum(nw.values())+sum(rw.values()),
            'normal_ctypes_scalar_call_elapsed_ns_by_role': {role:int(v['total_native_ns']) for role,v in native.items()},
            'normal_ctypes_scalar_call_elapsed_ns_nested_do_not_add': True,
            'native_wall_budget_ms': 60000, 'entire_event_cpu_seconds': None,
            'entire_event_wall_seconds': None, 'agent_model_tokens': None,
            'scope': 'Recorded child wall only, not CPU, whole-event wall or speedup; private immutable full-cost-ledger handle retained without downloading unrelated history.'
        },
        'explicit_scientific_tool_calls': {'candidate_import':1,'core_admission':1,'emit':1,'encoding_check':1,'evaluate':1,'postcheck':0,'adopt':0,'model':0},
        'encoding_check_includes_internal_reemission': True,
        'core_admission_status': 'proved_under_installed_profile',
        'encoding_check_status': 'proved_same_implementation_reemission',
        'independent_machine_semantic_refinement_requested': False,
        'frozen_integer_oracle_postcheck_executed': False, 'frozen_integer_oracle_pass_claim': False,
        'model_quality_or_speedup_claim': False,
        'baseline_and_candidate_native_sha_equal': m['baseline_artifact']['sha256']==m['candidate_artifact']['sha256'],
        'artifact_bytes_each': int(m['baseline_value']), 'artifacts': artifacts,
        'posthoc_method': 'Parse original saved status/count/time fields only; no returned-value oracle comparison, new case generation or executable rerun.',
        'preparation_summary_sha256': sha(root/'PREPARATION_SUMMARY.json')
    }


if __name__ == '__main__':
    root, output = Path(sys.argv[1]), Path(sys.argv[2])
    result = summarize(root)
    with output.open('x',encoding='utf-8') as f:
        json.dump(result,f,ensure_ascii=False,indent=2,sort_keys=True)
        f.write('\n')
    print(json.dumps({'bytes':output.stat().st_size,'sha256':sha(output),'status':result['status']}))

"""Freeze existing input bytes and code; never computes real-world advantages."""
from pathlib import Path
import argparse, json, sys
from common import canonical, decode, need, pin, save, MAX_FILE_BYTES

ROOT = Path(__file__).resolve().parents[1]
STUDY = ROOT.parent/'q147_joint_2x2_preparation'
ORIGINAL_PINS = {
    'PROTOCOL_FROZEN.json': 'e12a075d83543d7c861c911949d9f9196cc649c6d1b5926bc1ee68fc35aa3be5',
    'SOURCE_FROZEN.json': '8d5993133de1b3cb04c64d59bea849613988e132724f0014d81f327c440185d9',
    'run_v1/CANDIDATES_FROZEN.json': 'bdebab68e45b86abad0c219ca876ba1efebb67c8c4fdd1add74df4e6bf0e55ed',
    'run_v1/SELECTION_FROZEN.json': 'c64479e435c596823536b551d59fe27a70a1bc82cb157592cff5b970b082c9f9',
    'run_v1/AUDIT_FROZEN.json': 'a0f5872241778a3adfc2fb21fbdca9901260160b763a515cb4d52fb7c119ef6c',
}

def main():
    inputs = {}
    def add(relative, expected=None):
        p = STUDY/relative
        need(p.is_file() and p.stat().st_size <= MAX_FILE_BYTES, 'bounded required input '+relative)
        raw = p.read_bytes()
        record = {'relative_path': relative, **pin(raw)}
        if expected is not None:
            need(pin(raw) == {k: expected[k] for k in ('bytes', 'sha256')}, 'original input binding '+relative)
        if relative in ORIGINAL_PINS:
            need(record['sha256'] == ORIGINAL_PINS[relative], 'current original frozen epoch '+relative)
        need(relative not in inputs or inputs[relative] == record, 'consistent duplicate pin')
        inputs[relative] = record
        return record, raw
    globals_ = {}
    for name in [*ORIGINAL_PINS, 'ASSETS_FROZEN.json', 'ASSETS_SUPPLEMENT_FROZEN.json',
                 'run_v1/NUMERIC_PROFILE.json', 'run_v1/ORIGINAL_GUARDS_ALL_ARMS.json',
                 'inputs/original_source/frozen_value_core.py', 'source/mathematics.py',
                 'source/actor_and_guard.py', 'source/evaluate_stage.py']:
        globals_[name], _ = add(name)
    assets = decode((STUDY/'ASSETS_FROZEN.json').read_bytes())
    supplement = decode((STUDY/'ASSETS_SUPPLEMENT_FROZEN.json').read_bytes())
    audit = decode((STUDY/'run_v1/AUDIT_FROZEN.json').read_bytes())
    audit_members = {x['relative_path']: x for x in audit['files']}
    historic = {case for cases in supplement['historic_guard_support_by_role'].values() for case in cases}
    for arm in ('parent', 'e6'):
        relative = 'run_v1/baselines/'+arm+'/MODEL.json.gz'
        globals_[relative], _ = add(relative, assets['input_pins'][arm])
    cases = []
    for rec in assets['cases']:
        case = rec['case_id']
        need(rec['all_previously_exposed'] is True, 'all cases already exposed')
        world = 'inputs/worlds/'+case+'/INPUTS.json.gz'
        files = {'world': add(world, rec['world'])[0]}
        names = {
            'forward': 'current_cases/'+case+'/PARENT_FORWARD50.f64le',
            'body_binding': 'current_cases/'+case+'/CURRENT_H_BINDING.json',
            'values': 'evaluations/'+case+'/VALUES_PATHS_EXACT.json.gz',
            'e6_actions': 'evaluations/'+case+'/e6_ACTIONS.u8',
            'parent_actions': 'evaluations/'+case+'/parent_ACTIONS.u8',
            'case_summary': 'evaluations/'+case+'/CASE_SUMMARY.json',
        }
        for role, relative in names.items():
            need(relative in audit_members, 'input retained in original AUDIT_FROZEN')
            files[role] = add('run_v1/'+relative, audit_members[relative])[0]
        cases.append({k: rec[k] for k in ('case_id', 'ordinal', 'role', 'source_group', 'stratum', 'states')}
                     | {'historical_guard_member': case in historic, 'files': files})
    need(len(cases) == 177 and sum(c['states'] for c in cases) == 76984, 'original full177 extent')
    need(len({c['case_id'] for c in cases}) == 177, 'unique original cases')
    manifest = {'schema': 'hepta.e6-safe-actions.saved-inputs.v1',
                'input_root': str(STUDY.resolve()), 'cases': cases, 'globals': globals_,
                'files': list(inputs.values()), 'input_files': len(inputs),
                'input_bytes': sum(x['bytes'] for x in inputs.values()),
                'all_worlds_previously_exposed': True, 'real_advantage_rows_processed': 0,
                'Actor_calls': 0, 'DP_calls': 0, 'fit_calls': 0}
    input_pin = save(ROOT/'INPUTS_FROZEN.json', manifest)
    protocol = {
        'schema': 'hepta.e6-safe-actions.protocol.v1',
        'scope': 'Postfreeze retrospective diagnostic from already exposed saved outputs only',
        'input_manifest': input_pin,
        'cases': 177, 'states': 76984, 'laws': ['independent', 'learned'],
        'baseline': 'Current epoch e6 exact stored values and actual saved actions',
        'parent_crosscheck': 'Require saved parent and e6 actions and exact values equal; do not equate their parameter guard status',
        'restricted_actions': 'legal actions1,2,3 plus one fixed terminal bar from legal0,4,5',
        'fixed_terminal': 'first maximum in index order0,4,5 using actual saved current PARENT_FORWARD50 binary64 scores',
        'probabilities': 'Fraction(exact stored binary64) divided by exact sum of the same original row; original zero-mass edges retained',
        'continuation_one_step': 'sum_edges p_normalized*(saved_V_E6[child]-stored_fee)',
        'terminal_one_step': 'stored terminal reward, no continuation and no extra fee',
        'advantage': 'one_step - saved_V_E6[state], exact Fraction',
        'safe': 'both-law advantages >=0',
        'weak_strict': 'safe and at least one law advantage >0',
        'both_strict': 'both law advantages >0',
        'alternative': 'action different from saved E6 chosen action',
        'baseline_requirement': 'E6 chosen action must have exact delta=0 at every state in both laws; no tolerance',
        'proper_domain': 'validate every legal action edge is within the same complete state set, child index larger and tick exactly+1',
        'conflict_source': 'Existing CASE_SUMMARY.two_law_restricted_optimal_action_conflict_states; no new oracle evaluation',
        'expected_original_conflict_states': 493,
        'occupancy_source': 'Saved E6 root_occupancy; only report whether positive, no new path/occupancy recurrence',
        'outputs': ['every-state exact advantages and safe sets', 'safe-cardinality histogram',
                    'root/state weak-strict and both-strict alternative counts',
                    'each original493 conflict state and its safe/strict alternatives',
                    'separate originalrole/source/stratum/historicalguard summaries',
                    'per-case and whole-call costs and logical edge/arithmetic counts'],
        'not_performed': ['Actor or head forward', 'gradient or fit', 'DP value/oracle/occupancy recomputation',
                          'candidate generation', 'policy or checkpoint selection', 'owner mutation',
                          'new data collection', 'Q147 common-parameter feasibility solve'],
        'all177_previously_exposed': True, 'new_test_or_holdout_claimed': False,
        'historical_guard_overlap_preserved': True,
        'task_value_only': True, 'NDU_price_or_offline_amortization_assumed': False,
        'positive_state_advantage_does_not_imply_root_gain_or_realizable_shared_Q147': True,
        'budget': {'CPU_seconds_hard': 120, 'CPU_signal_at': 118, 'wall_seconds_max': 180,
                   'wall_signal_at': 178, 'signal_cleanup_grace_seconds': 2,
                   'cooperative_CPU_cutoff': 116, 'cooperative_wall_cutoff': 176},
        'integer_decimal_digit_limit': 50000,
        'input_file_byte_cap': 16*1024*1024, 'expanded_JSON_byte_cap': 64*1024*1024,
        'source_dependencies': 'stdlib only; original source is pinned and read for semantics, never imported by diagnostic',
        'execution': 'one reviewed actual run at run_v1; root review binds SOURCE_FROZEN SHA before execution',
        'failure': 'stop, retain FAILED and partial outputs/costs; no silent source fix or replacement execution',
        'real_advantage_rows_processed_before_review': 0,
    }
    protocol_pin = save(ROOT/'PROTOCOL_FROZEN.json', protocol)
    qualification_path = ROOT/'SYNTHETIC_QUALIFICATION.json'
    qualification = decode(qualification_path.read_bytes())
    need(qualification['status'] == 'PASS' and qualification['actual_world_advantage_rows'] == 0,
         'synthetic-only qualification must precede freeze')
    source_files = [{'relative_path': 'source/'+p.name, **pin(p.read_bytes())}
                    for p in sorted((ROOT/'source').glob('*.py'))]
    need(source_files == qualification['source_files'], 'qualified source bytes unchanged')
    files = source_files + [input_pin, protocol_pin,
                            {'relative_path': qualification_path.name, **pin(qualification_path.read_bytes())}]
    frozen = save(ROOT/'SOURCE_FROZEN.json', {
        'schema': 'hepta.e6-safe-actions.source-freeze.v1', 'files': files,
        'root_review_required_before_actual': True, 'actual_diagnostic_executed': False,
        'no_actual_world_advantages_computed': True})
    print(json.dumps({'source_freeze': frozen, 'input_files': len(inputs),
                      'input_bytes': manifest['input_bytes'], 'cases': len(cases),
                      'actual_world_advantage_rows': 0}))

if __name__ == '__main__':
    main()

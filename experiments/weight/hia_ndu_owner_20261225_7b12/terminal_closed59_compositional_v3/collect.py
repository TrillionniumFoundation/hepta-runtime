"""Read-only final evidence collection; no Z3, solver, model or native replay."""
from pathlib import Path
import hashlib
import json
import os
import time

ROOT = Path(__file__).resolve().parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    cpu, wall = time.process_time(), time.monotonic()
    freeze = json.loads((ROOT / 'SOURCE_FREEZE.json').read_bytes())
    for name, expected in freeze['files'].items():
        if pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('frozen source differs')
    receipt = json.loads((ROOT / 'EXECUTION_RECEIPT.json').read_bytes())
    raw = (ROOT / 'run/RESULT.json').read_bytes()
    if raw != (ROOT / 'run/SUMMARY.json').read_bytes():
        raise ValueError('final summary differs')
    report = json.loads(raw)
    for name, expected in receipt['artifacts'].items():
        if expected is None or pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('outer-collected artifact missing/different')
    records = {}
    for path in sorted((ROOT / 'run').glob('*.RESULT.json')):
        record = json.loads(path.read_bytes())
        query = record['query']
        if pin((ROOT / 'run' / query['name']).read_bytes()) != {k: query[k] for k in ('bytes', 'sha256')}:
            raise ValueError('solver query bytes differ')
        intent = json.loads((ROOT / 'run' / (record['name'] + '.INTENT.json')).read_bytes())
        for key in ('name', 'kind', 'query', 'goal_sha256', 'assumption_sha256', 'timeout_ms', 'strategy'):
            if intent[key] != record[key]:
                raise ValueError('stored check intent/result differs')
        records[record['name']] = record
    if (len(records) != 21 or report['solver_checks_started'] != 21 or report['solver_checks_completed'] != 21
            or len(report['lemmas']) != 18 or receipt['returncode'] != 0
            or not report['round_completed'] or not receipt['round_completed']
            or not report['positive_refinement_proved'] or not report['expected_outcomes_all_match']
            or report['active'] is not None or report['active_solver_check_bound'] != [0, 0]):
        raise ValueError('completed fixed inventory differs')
    authorized = {}
    for lemma in report['lemmas']:
        if records[lemma['name']] != lemma or lemma['result'] != 'unsat' or lemma['assumption_sha256']:
            raise ValueError('unconditional UNSAT lemma differs')
        authorized[lemma['query']['sha256']] = lemma
    if len(authorized) != 18:
        raise ValueError('eighteen distinct lemma queries required')
    previous, instances = None, 0
    for step in report['transformations']:
        if previous is not None and previous != step['before']:
            raise ValueError('stored complete-goal chain is discontinuous')
        for rule in step['rules']:
            if rule['proof_query'] not in authorized or rule['AST_occurrences_before_step'] < 1:
                raise ValueError('unproved or absent recorded instance')
            instances += 1
        previous = step['after']
    if [c['result'] for c in report['cases']] != ['unsat', 'sat', 'sat']:
        raise ValueError('fixed case outcomes differ')
    positive = report['cases'][0]
    if (previous != positive['transformed_goal_sha256']
            or report['transformations'][0]['before'] != positive['original_goal_sha256']
            or positive['goal_sha256'] != positive['transformed_goal_sha256']
            or positive['ABI_assertions_unchanged'] is not True):
        raise ValueError('original-to-final query chain differs')
    witnesses = []
    for case in report['cases']:
        record = records[case['name']]
        if any(case[k] != value for k, value in record.items()):
            raise ValueError('case summary differs from check record')
        source = ROOT / 'subjects' / (case['case'] + '_queries') / '04-core_to_final_image_return_abort_and_caller_bytes.smt2'
        if pin(source.read_bytes())['sha256'] != case['original_query_sha256']:
            raise ValueError('complete original case query differs')
        if case['case'] == 'positive':
            continue
        info = case['original_query_witness']
        witness_raw = (ROOT / 'run' / info['name']).read_bytes()
        if pin(witness_raw) != {k: info[k] for k in ('bytes', 'sha256')}:
            raise ValueError('original witness bytes differ')
        witness = json.loads(witness_raw)
        if (witness['original_four_assertions_true'] != [True] * 4
                or witness['fixed_words_unsigned'] != case['fixed_existing_words']
                or witness['original_core_return'] == witness['original_machine_return']):
            raise ValueError('original-query witness incomplete')
        witnesses.append({k: v for k, v in witness.items() if k != 'model_smt2'})
    outcome = {'schema': 'hepta-closed59-v3-integrity-collection',
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()), 'result': pin(raw),
        'execution_receipt': pin((ROOT / 'EXECUTION_RECEIPT.json').read_bytes()),
        'frozen_files_verified': len(freeze['files']), 'returned_check_records_verified': len(records),
        'unconditional_UNSAT_lemmas': len(authorized),
        'congruence_steps': len(report['transformations']), 'recorded_rule_instances': instances,
        'final_and_witness_checks': [1, 2], 'recorded_outcomes': ['unsat', 'sat', 'sat'],
        'original_query_witnesses': witnesses,
        'check_CPU_seconds_sum': sum(r['CPU_seconds'] for r in records.values()),
        'scope': 'Stored bytes, inventory and authorization-chain integrity; no independent solver/AST or kernel replay.',
        'new_Z3_imports_solver_checks_compiler_native_model_DP_gradient_world_calls': [0] * 8,
        'collection_CPU_seconds': time.process_time() - cpu,
        'collection_wall_seconds': time.monotonic() - wall}
    raw = (json.dumps(outcome, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    with (ROOT / 'COLLECTION_RECEIPT.json').open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    print(json.dumps(outcome, sort_keys=True))


if __name__ == '__main__':
    main()

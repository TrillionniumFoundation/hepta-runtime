"""Read-only stored-evidence collection; no solver/AST/native evaluation."""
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
        raise ValueError('final snapshot differs')
    report = json.loads(raw)
    for name, expected in receipt['artifacts'].items():
        if expected is not None and pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('collected artifact differs')
    records = []
    for path in sorted((ROOT / 'run').glob('*.RESULT.json')):
        record = json.loads(path.read_bytes())
        query = record['query']
        if pin((ROOT / 'run' / query['name']).read_bytes()) != {k: query[k] for k in ('bytes', 'sha256')}:
            raise ValueError('query bytes differ')
        intent = json.loads((ROOT / 'run' / (record['name'] + '.INTENT.json')).read_bytes())
        for key in ('name', 'kind', 'query', 'goal_sha256', 'assumption_sha256', 'timeout_ms', 'strategy'):
            if intent[key] != record[key]:
                raise ValueError('intent/result differs')
        records.append(record)
    if len(records) != report['solver_checks_completed']:
        raise ValueError('returned record count differs')
    for lemma in report['lemmas']:
        if lemma not in records or lemma['assumption_sha256']:
            raise ValueError('stored unconditional lemma differs')
    authorized = {r['query']['sha256'] for r in report['lemmas'] if r['result'] == 'unsat'}
    previous = None
    instances = 0
    for step in report['transformations']:
        if previous is not None and step['before'] != previous:
            raise ValueError('recorded congruence chain discontinuous')
        for rule in step['rules']:
            if rule['proof_query'] not in authorized or rule['AST_occurrences_before_step'] < 1:
                raise ValueError('unproved/absent recorded rewrite')
            instances += 1
        previous = step['after']
    if report['round_completed'] or receipt['round_completed']:
        raise ValueError('this collection freezes the actual incomplete v2 result only')
    if (report['solver_checks_started'] != 18 or len(records) != 18 or len(authorized) != 18
            or report['final_checks_started'] != 0 or report['witness_checks_started'] != 0
            or report['active'] is not None or report['active_solver_check_bound'] != [0, 0]):
        raise ValueError('observed incomplete prefix differs')
    outcome = {'schema': 'hepta-closed59-v2-failed-prefix-collection',
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'result': pin(raw), 'execution_receipt': pin((ROOT / 'EXECUTION_RECEIPT.json').read_bytes()),
        'frozen_files_verified': len(freeze['files']),
        'returned_check_records_verified': len(records), 'unconditional_UNSAT_lemmas': len(authorized),
        'congruence_steps': len(report['transformations']), 'recorded_rule_instances': instances,
        'final_and_witness_checks': [0, 0], 'complete_original_mismatch_proved': False,
        'check_CPU_seconds_sum': sum(r['CPU_seconds'] for r in records),
        'failure': report['failure'],
        'scope': 'Stored hash/inventory/authorization-chain checks only; no AST or solver replay.',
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
